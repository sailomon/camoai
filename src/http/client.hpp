// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include "app/config.hpp"
#include "core/errors.hpp"
#include "api/gateway.hpp"
#include "api/jobs.hpp"
#include "ops/management.hpp"
#include "api/responses_socket.hpp"

#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/write.hpp>
#include <boost/beast/core.hpp>
#include <boost/beast/http.hpp>
#include <boost/beast/http/write.hpp>

#include <sys/socket.h>
#include <poll.h>
#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cstring>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <string_view>

namespace camo {

class Observation;

class Client {
    boost::asio::io_context io_;
public:
    explicit Client(const ServerSettings& settings) : server(settings), stream(io_) {}
    ~Client() { release_job(); release_connection(); }
    RequestEvent event;
    // Only the request worker accesses this flag. After handoff the stream owns event.
    bool handed_off = false;
    bool keep_alive = false;
    unsigned keep_alive_requests = 0;
    bool overloaded_retry_after = false;
    std::atomic_uint* processing = nullptr;
    bool keep_alive_allowed() {
        if (!server.keep_alive_max_requests) return true;
        ++keep_alive_requests;
        return keep_alive_requests < server.keep_alive_max_requests;
    }
    std::atomic_uint* connection_counter = nullptr;
    void hold_connection(std::atomic_uint* counter) { connection_counter = counter; }
    void release_connection() {
        if (connection_counter) {
            --*connection_counter;
            connection_counter = nullptr;
        }
    }
    void finish_processing() {
        if (processing) { --*processing; processing = nullptr; }
    }
    std::shared_ptr<Observation> observer;
    std::shared_ptr<Jobs> jobs;
    Jobs::Handle job;
    Jobs::Handle shadow_job;
    bool job_claimed = false;
    std::string project;
    GatewayLease gateway_lease;

    const ServerSettings& server;

    void release_job() {
        if (job && job_claimed) jobs->release(job);
        job_claimed = false;
    }

    void reset_request() {
        event = RequestEvent{};
        handed_off = false;
        keep_alive = false;
        overloaded_retry_after = false;
        processing = nullptr;
        observer.reset();
        release_job();
        jobs.reset();
        job.reset();
        shadow_job.reset();
        project.clear();
        gateway_lease.reset();
        version = 11;
        emit = {};
        stop = {};
        socket.reset();
        no_sigpipe_ = false;
        deferred_stream = false;
        pending_stream.clear();
        pending_offset = 0;
    }

    void reset_for_reuse() {
        boost::system::error_code ec;
        if (stream.socket().is_open()) {
            stream.socket().shutdown(boost::asio::ip::tcp::socket::shutdown_both, ec);
            stream.socket().close(ec);
        }
        release_connection();
        reset_request();
        buffer.consume(buffer.size());
        trim_buffer();
    }

    // Keep-alive clients can stay parked in the hub between requests. Do not
    // retain the capacity of a large body buffer for the lifetime of the socket.
    void trim_buffer() {
        constexpr std::size_t retained_limit = 64 * 1024;
        if (buffer.capacity() <= retained_limit) return;
        boost::beast::flat_buffer fresh;
        const auto unread = buffer.size();
        if (unread) {
            const auto* source = static_cast<const char*>(buffer.data().data());
            auto* target = static_cast<char*>(fresh.prepare(unread).data());
            std::memcpy(target, source, unread);
            fresh.commit(unread);
        }
        buffer = std::move(fresh);
    }

    boost::beast::tcp_stream stream;
    boost::beast::flat_buffer buffer;
    unsigned version = 11;
    ResponsesSocket::Emit emit;
    std::stop_token stop;
    std::unique_ptr<ResponsesSocket> socket;
    bool no_sigpipe_ = false;
    // Async stream workers buffer unwritable bytes instead of blocking their
    // shared io_context thread.
    bool deferred_stream = false;
    std::string pending_stream;
    std::size_t pending_offset = 0;

#ifdef MSG_NOSIGNAL
    static constexpr int stream_send_flags = MSG_DONTWAIT | MSG_NOSIGNAL;
#else
    static constexpr int stream_send_flags = MSG_DONTWAIT;
#endif

    bool drain_stream() {
        const auto fd = stream.socket().native_handle();
        while (pending_offset < pending_stream.size()) {
            const auto written = ::send(fd, pending_stream.data() + pending_offset,
                                        pending_stream.size() - pending_offset, stream_send_flags);
            if (written > 0) {
                pending_offset += static_cast<std::size_t>(written);
                continue;
            }
            if (written < 0 && errno == EINTR) continue;
            if (written < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return true;
            pending_stream.clear();
            pending_offset = 0;
            if (event.error_code.empty()) event.error_code = errors::client_write_failed;
            return false;
        }
        pending_stream.clear();
        pending_offset = 0;
        return true;
    }

    bool stream_pending() const { return pending_offset < pending_stream.size(); }
    void upgrade(const boost::beast::http::request<boost::beast::http::string_body>& request) {
        socket = std::make_unique<ResponsesSocket>(stream, io_, server, request);
    }

    template<class Operation>
    boost::beast::error_code run_io(Operation operation) {
        boost::beast::error_code error;
        operation([&error](boost::beast::error_code code, std::size_t) { error = code; });
        io_.restart();
        io_.run();
        return error;
    }

    template<class Operation>
    boost::beast::error_code run(Operation operation) {
        stream.expires_after(server.client_timeout);
        return run_io(std::move(operation));
    }

    void reply_body(boost::beast::http::status status, std::string payload, const char* type) {
        event.status = static_cast<unsigned>(status);
        // Release a failed background job before the caller can observe the error and retry.
        if (job) jobs->remove_if_no_upstream(job);
        // Do not hold the job claim until the handler unwinds: the client may
        // already have observed the response and started the next poll.
        release_job();
        boost::beast::http::response<boost::beast::http::string_body> response{status, version};
        response.keep_alive(keep_alive);
        response.set(boost::beast::http::field::content_type, type);
        response.set(boost::beast::http::field::cache_control, "no-store");
        if (overloaded_retry_after) {
            response.set("Retry-After", std::to_string(server.overload_retry_after_seconds));
            overloaded_retry_after = false;
        }
        response.body() = std::move(payload);
        response.prepare_payload();
        // A sequential client can submit its next request before async_write returns.
        const auto write_failed = run([&](auto done) {
            boost::beast::http::async_write(stream, response, done);
        });
        finish_processing();
        if (write_failed) {
            keep_alive = false;
            if (event.error_code.empty()) event.error_code = errors::client_write_failed;
        }
    }

    void reply(boost::beast::http::status status, const Json& payload) {
        reply_body(status, payload.dump(), "application/json");
    }

    void error(const RequestError& failure) {
        event.error_code = failure.code;
        event.blocked = event.blocked || failure.blocked;
        event.status = static_cast<unsigned>(failure.status);
        if (emit) {
            return emit({{"type","error"},{"status",event.status},
                         {"error",{{"code",failure.code},{"message",failure.message},{"type","camoai_error"}}}});
        }
        if (socket) return socket->fail(failure);
        overloaded_retry_after = failure.code == errors::overloaded.code &&
            failure.status == errors::overloaded.status && server.overload_retry_after_seconds > 0;
        reply(failure.status, {{"error", {{"code",failure.code},{"message",failure.message},{"type", "camoai_error"}}}});
    }

    void write_stream(std::string_view bytes) {
        const auto fd = stream.socket().native_handle();
#ifdef SO_NOSIGPIPE
        if (!no_sigpipe_) {
            const int one = 1;
            (void)::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
            no_sigpipe_ = true;
        }
#endif
        if (deferred_stream) {
            if (pending_offset == pending_stream.size()) {
                pending_stream.clear();
                pending_offset = 0;
            } else if (pending_offset > 0 &&
                       (pending_offset >= 64 * 1024 || pending_offset * 2 >= pending_stream.size())) {
                pending_stream.erase(0, pending_offset);
                pending_offset = 0;
            }
            pending_stream.append(bytes);
            const auto limit = std::max<std::size_t>(server.max_sse_event_bytes * 2 + 4096, 1024 * 1024);
            if (pending_stream.size() - pending_offset > limit || !drain_stream()) {
                pending_stream.clear();
                pending_offset = 0;
                if (event.error_code.empty()) event.error_code = errors::client_write_failed;
                throw std::runtime_error("Client disconnected");
            }
            return;
        }
        const auto deadline = std::chrono::steady_clock::now() + server.client_timeout;
        while (!bytes.empty()) {
            const auto written = ::send(fd, bytes.data(), bytes.size(), stream_send_flags);
            if (written > 0) {
                bytes.remove_prefix(static_cast<std::size_t>(written));
                continue;
            }
            if (written < 0 && errno == EINTR) continue;
            if (written < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
                    deadline - std::chrono::steady_clock::now()).count();
                if (remaining > 0) {
                    pollfd pending{fd, POLLOUT, 0};
                    const int ready = ::poll(&pending, 1, static_cast<int>(std::min<long long>(remaining, 1000)));
                    if (ready > 0 && (pending.revents & POLLOUT) &&
                        !(pending.revents & (POLLERR | POLLHUP | POLLNVAL)))
                        continue;
                    if (ready == 0 || (ready < 0 && errno == EINTR)) continue;
                }
            }
            if (event.error_code.empty()) event.error_code = errors::client_write_failed;
            throw std::runtime_error("Client disconnected");
        }
    }

    bool peer_disconnected() {
        if (!stream.socket().is_open()) return false;
        char byte{};
        const auto peek = ::recv(stream.socket().native_handle(), &byte, 1, MSG_PEEK | MSG_DONTWAIT);
        // A zero peek is a FIN: the peer may have only half-closed its write side
        // and still be waiting for the response, so it is not treated as gone.
        if (peek >= 0) return false;
        return errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR;
    }

    void begin_sse() {
        event.status = 200;
        keep_alive = false;
        if (emit || socket) return;
        write_stream("HTTP/1.1 200 OK\r\n"
                     "Content-Type: text/event-stream; charset=utf-8\r\n"
                     "Cache-Control: no-store\r\n"
                     "Transfer-Encoding: chunked\r\n"
                     "Connection: close\r\n\r\n");
    }

    void chunk(std::string_view bytes) {
        if (emit) {
            auto offset = bytes.starts_with("data: ") ? 0 : bytes.find("\ndata: ");
            if (offset != bytes.npos) emit(parse_json(bytes.substr(offset + (offset ? 7 : 6))));
            return;
        }
        std::array<char, 24> size{};
        auto [end, error] = std::to_chars(size.data(), size.data() + size.size(), bytes.size(), 16);
        std::string header(size.data(), end);
        header += "\r\n";
        write_stream(header);
        write_stream(bytes);
        write_stream("\r\n");
    }

    void end_sse() {
        if (emit || socket) return;
        write_stream("0\r\n\r\n");
    }
};

} // namespace camo
