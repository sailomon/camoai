// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "http/async_transport.hpp"
#include "core/errors.hpp"
#include "detection/observation.hpp"
#include "api/protocol.hpp"
#include "http/routing.hpp"

#include <boost/asio/bind_executor.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/experimental/concurrent_channel.hpp>
#include <boost/asio/posix/stream_descriptor.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/strand.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <curl/curl.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>

namespace camo {
namespace {

namespace asio = boost::asio;
namespace beast = boost::beast;
namespace http = beast::http;

class AsyncStreamState {
public:
    AsyncStreamState(Client& client, Masking& masking, Api api, std::stop_token stop)
        : client_(client), api_(api), stop_(stop), raw_(masking.shadow()),
          sse_(masking, [&client](std::string_view frame) { client.chunk(frame); }, api, client.server.max_sse_event_bytes) {
        client_.deferred_stream = true;
    }
    ~AsyncStreamState() { if (headers_) curl_slist_free_all(headers_); }

    bool flush_pending() {
        const auto before = client_.pending_offset;
        if (!client_.drain_stream()) return false;
        if (!client_.stream_pending()) {
            pending_deadline_ = {};
            return true;
        }
        const auto now = std::chrono::steady_clock::now();
        if (client_.pending_offset != before || pending_deadline_ == std::chrono::steady_clock::time_point{})
            pending_deadline_ = now + client_.server.client_timeout;
        if (now >= pending_deadline_) {
            if (client_.event.error_code.empty()) client_.event.error_code = errors::client_write_failed;
            return false;
        }
        return true;
    }

    bool has_pending() const { return client_.stream_pending(); }

    static std::size_t receive(char* data, std::size_t size, std::size_t count, void* context) noexcept {
        auto& state = *static_cast<AsyncStreamState*>(context);
        try {
            if (size * count != 0) {
                state.consume({data, size * count});
                // Once [DONE] is forwarded, abort the upstream transfer so the
                // request slot is released without waiting for the provider close.
                if (state.completed()) return 0;
            }
            return size * count;
        } catch (const std::length_error& error) {
            state.callback_failed_ = true;
            state.frame_limit_ = std::string_view(error.what()).starts_with("SSE ");
            if (state.frame_limit_ && state.client_.event.error_code.empty())
                state.client_.event.error_code = errors::invalid_upstream_response.code;
            else if (!state.frame_limit_ && state.client_.event.error_code.empty())
                state.client_.event.error_code = errors::stream_interrupted;
            return 0;
        } catch (...) {
            state.callback_failed_ = true;
            if (state.client_.event.error_code.empty())
                state.client_.event.error_code = errors::stream_interrupted;
            return 0;
        }
    }


    static int progress(void* data, curl_off_t, curl_off_t, curl_off_t, curl_off_t) {
        auto& state = *static_cast<AsyncStreamState*>(data);
        if (state.stop_.stop_requested() || state.client_.peer_disconnected()) return 1;
        return state.flush_pending() ? 0 : 1;
    }

    void consume(std::string_view bytes) {
        long status = 0;
        curl_easy_getinfo(curl_, CURLINFO_RESPONSE_CODE, &status);
        if (status != 200) return;
        if (!started_) {
            if (!has_media("text/event-stream")) throw std::invalid_argument("Upstream did not return SSE");
            started_ = true;
            client_.begin_sse();
        }
        if (raw_) {
            raw_usage_.feed(bytes);
            client_.chunk(bytes);
            return;
        }
        if (!sse_.done()) {
            sse_.feed(bytes);
            if (sse_.done()) client_.end_sse();
        }
    }

    void set_curl(CURL* curl) { curl_ = curl; }
    void set_headers(curl_slist* headers) { headers_ = headers; }
    bool completed() const { return !raw_ && sse_.done(); }

    void finish(CURLcode result) {
        client_.event.input_tokens = raw_ ? raw_usage_.input_tokens : sse_.input_tokens;
        client_.event.output_tokens = raw_ ? raw_usage_.output_tokens : sse_.output_tokens;
        if (result == CURLE_ABORTED_BY_CALLBACK && client_.peer_disconnected()) {
            if (client_.event.error_code.empty()) client_.event.error_code = errors::client_write_failed;
            return;
        }
        if (started_) {
            if (raw_) {
                if (result != CURLE_OK && result != CURLE_ABORTED_BY_CALLBACK &&
                    client_.event.error_code.empty())
                    client_.event.error_code = errors::stream_interrupted;
                client_.end_sse();
                return;
            }
            if (sse_.done()) {
                if (callback_failed_ && client_.event.error_code.empty())
                    client_.event.error_code = errors::stream_interrupted;
                return;
            }
            if (api_ == Api::gemini && result == CURLE_OK) return client_.end_sse();
            if (client_.event.error_code.empty()) client_.event.error_code = errors::stream_interrupted;
            try {
                if (frame_limit_)
                    client_.chunk(interrupted_stream_frame(api_, "Upstream SSE event exceeds configured limit"));
                else
                    client_.chunk(interrupted_stream_frame(api_));
            } catch (...) {
                return;
            }
            client_.end_sse();
            return;
        }
        long status = 0;
        curl_easy_getinfo(curl_, CURLINFO_RESPONSE_CODE, &status);
        if (status >= 400 && status <= 599) {
            client_.error(errors::upstream_http(static_cast<http::status>(status)));
        } else if (result == CURLE_OPERATION_TIMEDOUT) {
            client_.error(errors::upstream_timeout);
        } else if (stop_.stop_requested()) {
            client_.error(errors::cancelled_request);
        } else if (result != CURLE_OK && result != CURLE_WRITE_ERROR) {
            client_.error(errors::upstream_transport);
        } else {
            client_.error(errors::invalid_upstream_response);
        }
    }

private:
    bool has_media(std::string_view expected) const {
        char* content_type = nullptr;
        return curl_easy_getinfo(curl_, CURLINFO_CONTENT_TYPE, &content_type) == CURLE_OK &&
               content_type && routing::media_is(content_type, expected);
    }

    CURL* curl_ = nullptr;
    curl_slist* headers_ = nullptr;
    Client& client_;
    Api api_;
    std::stop_token stop_;
    bool raw_;
    bool started_ = false;
    bool callback_failed_ = false;
    bool frame_limit_ = false;
    std::chrono::steady_clock::time_point pending_deadline_{};
    SseResponse sse_;
    ShadowUsageParser raw_usage_;
};

CURL* make_easy(CURL* curl, AsyncStreamState& state, const ServerSettings& settings, const Provider& config,
                std::string& payload, const ForwardHeaders& headers) {
    if (!curl) throw std::runtime_error("Cannot create upstream");
    curl_easy_reset(curl);
    std::unique_ptr<curl_slist, decltype(&curl_slist_free_all)> list(
        build_forward_headers(config, headers, true), curl_slist_free_all);
    configure_upstream(curl, config, settings, list.get());
    state.set_headers(list.release());
    const auto option = [curl](CURLoption name, auto value) { set_upstream_option(curl, name, value); };
    option(CURLOPT_POSTFIELDSIZE_LARGE, static_cast<curl_off_t>(payload.size()));
    option(CURLOPT_POSTFIELDS, payload.data());
    option(CURLOPT_WRITEFUNCTION, &AsyncStreamState::receive);
    option(CURLOPT_WRITEDATA, &state);
    option(CURLOPT_NOPROGRESS, 0L);
    option(CURLOPT_XFERINFODATA, &state);
    option(CURLOPT_XFERINFOFUNCTION, &AsyncStreamState::progress);
    return curl;
}

struct CurlEvent {
    enum class Type { socket, timeout, stop, flush };
    Type type;
    curl_socket_t fd = 0;
    int revents = 0;
    std::uint64_t generation = 0;
};

struct OwnedDescriptor {
    asio::posix::stream_descriptor desc;
    curl_socket_t fd;
    bool in_armed = false;
    bool out_armed = false;
    std::uint64_t generation = 0;
    std::uint64_t token = 0;
    OwnedDescriptor(asio::any_io_executor executor, curl_socket_t socket)
        : desc(std::move(executor), socket), fd(socket) {}
    ~OwnedDescriptor() {
        if (desc.is_open()) desc.release();
    }
};

struct MultiWaitState;
struct Watcher {
    curl_socket_t fd;
    bool want_in = false;
    bool want_out = false;
    std::shared_ptr<OwnedDescriptor> descriptor;
    explicit Watcher(curl_socket_t socket) : fd(socket) {}
};

struct MultiWaitState : std::enable_shared_from_this<MultiWaitState> {
    using Channel = asio::experimental::concurrent_channel<void(boost::system::error_code, CurlEvent)>;

    asio::any_io_executor executor;
    Channel events;
    asio::steady_timer timer;
    CURLM* multi;
    std::unordered_map<curl_socket_t, std::shared_ptr<Watcher>> watchers;
    std::uint64_t timer_generation = 0;
    std::uint64_t descriptor_token = 0;
    std::atomic_bool stop_flag{false};

    MultiWaitState(asio::any_io_executor ex, CURLM* handle)
        : executor(std::move(ex)), events(executor, 256), timer(executor), multi(handle) {}

    static int socket_callback(CURL*, curl_socket_t socket, int what, void* userdata, void*) {
        static_cast<MultiWaitState*>(userdata)->on_socket(socket, what);
        return 0;
    }

    static int timer_callback(CURLM*, long timeout_ms, void* userdata) {
        static_cast<MultiWaitState*>(userdata)->schedule_timer(timeout_ms);
        return 0;
    }

    void install() {
        curl_multi_setopt(multi, CURLMOPT_SOCKETFUNCTION, &MultiWaitState::socket_callback);
        curl_multi_setopt(multi, CURLMOPT_SOCKETDATA, this);
        curl_multi_setopt(multi, CURLMOPT_TIMERFUNCTION, &MultiWaitState::timer_callback);
        curl_multi_setopt(multi, CURLMOPT_TIMERDATA, this);
    }

    void stop_descriptor(std::shared_ptr<OwnedDescriptor>& descriptor) {
        if (!descriptor) return;
        ++descriptor->generation;
        descriptor->in_armed = false;
        descriptor->out_armed = false;
        boost::system::error_code ignored;
        descriptor->desc.cancel(ignored);
        if (descriptor->desc.is_open()) descriptor->desc.release();
        descriptor.reset();
    }

    void arm_watcher(Watcher& watcher, bool want_in, bool want_out) {
        if (watcher.want_in == want_in && watcher.want_out == want_out &&
            (watcher.descriptor || (!want_in && !want_out)))
            return;
        watcher.want_in = want_in;
        watcher.want_out = want_out;
        stop_descriptor(watcher.descriptor);
        if (want_in || want_out) {
            watcher.descriptor = std::make_shared<OwnedDescriptor>(executor, watcher.fd);
            watcher.descriptor->token = ++descriptor_token;
        }
    }

    void on_socket(curl_socket_t socket, int what) {
        if (what == CURL_POLL_REMOVE) {
            if (auto found = watchers.find(socket); found != watchers.end()) {
                stop_descriptor(found->second->descriptor);
                watchers.erase(found);
            }
            return;
        }
        auto& watcher = watchers[socket];
        if (!watcher) watcher = std::make_shared<Watcher>(socket);
        arm_watcher(*watcher, what == CURL_POLL_IN || what == CURL_POLL_INOUT,
                    what == CURL_POLL_OUT || what == CURL_POLL_INOUT);
    }

    void start_wait(const std::shared_ptr<Watcher>& watcher, bool read) {
        auto& descriptor = watcher->descriptor;
        if (!descriptor) return;
        auto& armed = read ? descriptor->in_armed : descriptor->out_armed;
        if (armed) return;
        armed = true;
        const auto generation = descriptor->generation;
        const auto token = descriptor->token;
        const auto fd = descriptor->fd;
        const int revents = read ? CURL_CSELECT_IN : CURL_CSELECT_OUT;
        auto weak = weak_from_this();
        const auto type = read ? asio::posix::stream_descriptor::wait_read
                               : asio::posix::stream_descriptor::wait_write;
        descriptor->desc.async_wait(type, [weak, descriptor, generation, revents, fd, read, token](boost::system::error_code error) {
            if (error || descriptor->generation != generation) return;
            if (read) descriptor->in_armed = false;
            else descriptor->out_armed = false;
            if (auto state = weak.lock())
                state->events.try_send(boost::system::error_code{},
                    CurlEvent{CurlEvent::Type::socket, fd, revents, token});
        });
    }

    void ensure_armed() {
        for (auto& [fd, watcher] : watchers) {
            (void)fd;
            if (!watcher->descriptor) continue;
            if (watcher->want_in) start_wait(watcher, true);
            if (watcher->want_out) start_wait(watcher, false);
        }
    }

    void schedule_timer(long timeout_ms) {
        timer.cancel();
        const auto generation = ++timer_generation;
        if (timeout_ms < 0) return;
        timer.expires_after(std::chrono::milliseconds(timeout_ms));
        auto weak = weak_from_this();
        timer.async_wait([weak, generation](boost::system::error_code error) {
            if (error) return;
            if (auto state = weak.lock(); state && state->timer_generation == generation)
                state->events.try_send(boost::system::error_code{},
                    CurlEvent{CurlEvent::Type::timeout, 0, 0, generation});
        });
    }

    void shutdown() {
        ++timer_generation;
        timer.cancel();
        for (auto& [fd, watcher] : watchers) {
            (void)fd;
            stop_descriptor(watcher->descriptor);
        }
        watchers.clear();
    }
};

asio::awaitable<CURLcode> perform_multi(CURL* easy, CURLM* multi, std::stop_token stop, AsyncStreamState& stream) {
    const auto strand = asio::make_strand(co_await asio::this_coro::executor);
    co_await asio::post(strand, asio::use_awaitable);
    auto state = std::make_shared<MultiWaitState>(strand, multi);
    state->install();
    int running = 0;
    CURLcode result = CURLE_OK;
    const auto added = curl_multi_add_handle(multi, easy);
    struct Cleanup {
        std::shared_ptr<MultiWaitState> state;
        CURLM* multi;
        CURL* easy;
        bool added;
        ~Cleanup() {
            if (added) curl_multi_remove_handle(multi, easy);
            curl_multi_setopt(multi, CURLMOPT_SOCKETFUNCTION, nullptr);
            curl_multi_setopt(multi, CURLMOPT_TIMERFUNCTION, nullptr);
            state->shutdown();
        }
    } cleanup{state, multi, easy, added == CURLM_OK};
    if (added != CURLM_OK) co_return CURLE_FAILED_INIT;
    std::stop_callback on_stop(stop, [state] {
        state->stop_flag.store(true, std::memory_order_relaxed);
        state->events.try_send(boost::system::error_code{}, CurlEvent{CurlEvent::Type::stop});
    });
    asio::steady_timer flush_timer(strand);
    const auto schedule_flush = [&] {
        flush_timer.expires_after(std::chrono::milliseconds(10));
        auto weak = std::weak_ptr<MultiWaitState>(state);
        flush_timer.async_wait([weak](boost::system::error_code error) {
            if (error) return;
            if (auto locked = weak.lock())
                locked->events.try_send(boost::system::error_code{}, CurlEvent{CurlEvent::Type::flush});
        });
    };
    if (curl_multi_socket_action(multi, CURL_SOCKET_TIMEOUT, 0, &running) != CURLM_OK)
        co_return CURLE_FAILED_INIT;
    for (;;) {
        int queued = 0;
        bool done = false;
        while (auto* message = curl_multi_info_read(multi, &queued)) {
            if (message->msg == CURLMSG_DONE && message->easy_handle == easy) {
                result = message->data.result;
                done = true;
            }
        }
        if (done || !running) break;
        if (stop.stop_requested() || state->stop_flag.load(std::memory_order_relaxed)) {
            result = CURLE_ABORTED_BY_CALLBACK;
            break;
        }
        if (!stream.flush_pending()) {
            result = CURLE_WRITE_ERROR;
            break;
        }
        if (stream.has_pending()) schedule_flush();
        state->ensure_armed();
        auto event = co_await state->events.async_receive(
            asio::bind_executor(strand, asio::use_awaitable));
        if (event.type == CurlEvent::Type::stop) {
            result = CURLE_ABORTED_BY_CALLBACK;
            break;
        }
        if (event.type == CurlEvent::Type::flush) continue;
        CURLMcode status = CURLM_OK;
        if (event.type == CurlEvent::Type::timeout) {
            if (event.generation != state->timer_generation) continue;
            status = curl_multi_socket_action(multi, CURL_SOCKET_TIMEOUT, 0, &running);
        } else {
            const auto found = state->watchers.find(event.fd);
            if (found == state->watchers.end() || !found->second->descriptor ||
                found->second->descriptor->token != event.generation)
                continue;
            status = curl_multi_socket_action(multi, event.fd, event.revents, &running);
        }
        if (status == CURLM_BAD_SOCKET) continue;
        if (status != CURLM_OK) {
            result = CURLE_FAILED_INIT;
            break;
        }
    }
    co_return result;
}

} // namespace

StreamPool::StreamPool(unsigned threads, unsigned max_active)
    : work_(boost::asio::make_work_guard(io_)), limit_(max_active) {
    if (!threads || !max_active) throw std::invalid_argument("Invalid stream pool settings");
    workers_.reserve(threads);
    for (unsigned i = 0; i < threads; ++i) workers_.emplace_back([this] { io_.run(); });
}

StreamPool::~StreamPool() {
    stop_.request_stop();
    work_.reset();
    workers_.clear();
    std::lock_guard lock(handles_mutex_);
    for (auto* multi : idle_multis_) curl_multi_cleanup(multi);
    idle_multis_.clear();
    for (auto* easy : idle_easies_) curl_easy_cleanup(easy);
    idle_easies_.clear();
}

CURLM* StreamPool::acquire_multi() {
    {
        std::lock_guard lock(handles_mutex_);
        if (!idle_multis_.empty()) {
            auto* multi = idle_multis_.back();
            idle_multis_.pop_back();
            return multi;
        }
    }
    auto* multi = curl_multi_init();
    if (!multi) throw std::runtime_error("Cannot create upstream handles");
    // Each leased multi carries one connection cache. Keep a small pool of
    // upstream connections per multi so sequential streams to the same
    // provider can reuse them.
    curl_multi_setopt(multi, CURLMOPT_MAXCONNECTS, 8L);
    return multi;
}

void StreamPool::release_multi(CURLM* multi) {
    if (!multi) return;
    std::lock_guard lock(handles_mutex_);
    if (idle_multis_.size() < 64) idle_multis_.push_back(multi);
    else curl_multi_cleanup(multi);
}

CURL* StreamPool::acquire_easy() {
    {
        std::lock_guard lock(handles_mutex_);
        if (!idle_easies_.empty()) {
            auto* easy = idle_easies_.back();
            idle_easies_.pop_back();
            return easy;
        }
    }
    return curl_easy_init();
}

void StreamPool::release_easy(CURL* easy) {
    if (!easy) return;
    std::lock_guard lock(handles_mutex_);
    if (idle_easies_.size() < 64) idle_easies_.push_back(easy);
    else curl_easy_cleanup(easy);
}

bool StreamPool::submit(Job job) {
    const auto previous = active_.fetch_add(1);
    if (previous >= limit_ || stop_.stop_requested()) {
        active_.fetch_sub(1);
        return false;
    }
    struct Done {
        StreamPool* pool;
        std::atomic_bool released{false};
        void release() {
            if (!released.exchange(true)) pool->active_.fetch_sub(1);
        }
        ~Done() { release(); }
    };
    auto done = std::make_shared<Done>(this);
    asio::co_spawn(io_, [job = std::move(job), token = stop_.get_token(), done = std::move(done)]() mutable
                              -> asio::awaitable<void> {
        try {
            co_await job(token, [done] { done->release(); });
        } catch (...) {
        }
        co_return;
    }, asio::detached);
    return true;
}

asio::awaitable<void> forward_stream(Client& client, StreamPool& pool,
                                     std::shared_ptr<const Provider> provider,
                                     std::string payload, Masking masking,
                                     ForwardHeaders headers, std::stop_token stop) {
    AsyncStreamState state(client, masking, provider->api, stop);
    struct Lease {
        StreamPool& pool;
        CURLM* multi = nullptr;
        CURL* easy = nullptr;
        ~Lease() {
            if (easy) pool.release_easy(easy);
            if (multi) pool.release_multi(multi);
        }
    } lease{pool};
    try {
        lease.multi = pool.acquire_multi();
        lease.easy = pool.acquire_easy();
        if (!lease.easy) throw std::runtime_error("Cannot create upstream");
        CURL* curl = make_easy(lease.easy, state, client.server, *provider, payload, headers);
        state.set_curl(curl);
        const auto start = std::chrono::steady_clock::now();
        ++client.event.upstream_attempts;
        const auto result = co_await perform_multi(curl, lease.multi, stop, state);
        client.event.upstream_ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - start).count();
        observe_upstream_upload(client, curl, *provider, payload);
        state.finish(result);
        if (client.event.status == 200 && client.event.error_code.empty() &&
            masking.restore_enabled() && !masking.shadow())
            client.event.restore_applied = true;
        if (state.has_pending()) {
            const auto executor = co_await asio::this_coro::executor;
            while (state.has_pending() && state.flush_pending()) {
                asio::steady_timer timer(executor, std::chrono::milliseconds(10));
                co_await timer.async_wait(asio::use_awaitable);
            }
            if (state.has_pending() && client.event.error_code.empty())
                client.event.error_code = errors::client_write_failed;
        }
    } catch (...) {
        if (client.event.status != 200) {
            if (client.event.error_code.empty()) client.event.error_code = errors::upstream_transport.code;
            client.error(errors::upstream_transport);
        } else if (client.event.error_code.empty()) {
            client.event.error_code = errors::stream_interrupted;
        }
    }
    co_return;
}

} // namespace camo
