// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "app/server.hpp"
#include "http/async_transport.hpp"
#include "http/client.hpp"
#include "detection/detection_cache.hpp"
#include "core/errors.hpp"
#include "http/handler.hpp"
#include "app/config.hpp"
#include "ops/management.hpp"
#include "detection/work_sharing.hpp"
#include "detection/adaptive_scheduler.hpp"
#include "core/constants.hpp"

#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/signal_set.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/beast/core.hpp>

#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#include <fcntl.h>
#include <algorithm>
#include <cerrno>
#include <csignal>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <functional>
#include <iostream>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace camo {
namespace {

namespace net = boost::asio;
namespace beast = boost::beast;
using tcp = net::ip::tcp;
using Clock = std::chrono::steady_clock;

bool peer_closed_after_response(int fd) noexcept {
    char byte{};
    const auto peek = ::recv(fd, &byte, 1, MSG_PEEK | MSG_DONTWAIT);
    if (peek == 0) return true;
    return peek < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR;
}

class KeepAliveHub {
    struct Idle {
        std::shared_ptr<Client> client;
        Clock::time_point deadline;
        Clock::time_point trim_deadline;
    };
    static void make_pipe(int fds[2]) {
        if (::pipe(fds) == 0) {
            for (int fd : {fds[0], fds[1]}) {
                const int flags = ::fcntl(fd, F_GETFL, 0);
                if (flags >= 0) ::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
            }
        } else {
            fds[0] = fds[1] = -1;
        }
    }
    static void wake(int fd) {
        if (fd < 0) return;
        const char byte = 1;
        while (::write(fd, &byte, 1) < 0 && errno == EINTR) {}
    }
    static void drain(int fd) {
        if (fd < 0) return;
        char buffer[128];
        for (;;) {
            const auto got = ::read(fd, buffer, sizeof buffer);
            if (got > 0) continue;
            if (got < 0 && errno == EINTR) continue;
            return;
        }
    }
    void run() {
        while (!stopping_.load(std::memory_order_relaxed)) {
            std::vector<Idle> evicted;
            std::uint64_t eviction_target = 0;
            bool eviction = false;
            {
                std::lock_guard lock(mutex_);
                if (stopping_.load(std::memory_order_relaxed)) break;
                if (evict_requested_ != evict_done_) {
                    evicted.swap(idle_);
                    eviction_target = evict_requested_;
                    eviction = true;
                }
            }
            if (eviction) {
                evicted.clear();
                {
                    std::lock_guard lock(mutex_);
                    evict_done_ = std::max(evict_done_, eviction_target);
                }
                evict_ready_.notify_all();
                continue;
            }
            std::vector<Idle> snapshot;
            {
                std::lock_guard lock(mutex_);
                if (stopping_.load(std::memory_order_relaxed)) break;
                snapshot = idle_;
            }
            std::vector<pollfd> fds;
            fds.reserve(snapshot.size() + 1);
            for (const auto& entry : snapshot)
                fds.push_back({entry.client->stream.socket().native_handle(), POLLIN, 0});
            fds.push_back({notify_read_, POLLIN, 0});
            int timeout = -1;
            if (!snapshot.empty()) {
                auto earliest = snapshot.front().deadline;
                for (const auto& entry : snapshot) {
                    earliest = std::min(earliest, entry.deadline);
                    if (entry.trim_deadline != Clock::time_point{})
                        earliest = std::min(earliest, entry.trim_deadline);
                }
                const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
                    earliest - Clock::now()).count();
                timeout = remaining <= 0 ? 0 : static_cast<int>(std::min<long long>(remaining, 1000));
            }
            const int ready = ::poll(fds.data(), fds.size(), timeout);
            if (stopping_.load(std::memory_order_relaxed)) break;
            if (ready < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (fds.back().revents & POLLIN) drain(notify_read_);
            const auto now = Clock::now();
            std::vector<std::shared_ptr<Client>> expired;
            {
                std::lock_guard lock(mutex_);
                if (stopping_.load(std::memory_order_relaxed)) break;
                std::vector<Idle> remaining;
                remaining.reserve(idle_.size());
                bool added = false;
                for (std::size_t i = 0; i < idle_.size(); ++i) {
                    auto& entry = idle_[i];
                    if (i < snapshot.size() && (fds[i].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL))) {
                        char byte{};
                        const auto peek = ::recv(entry.client->stream.socket().native_handle(), &byte, 1,
                                                 MSG_PEEK | MSG_DONTWAIT);
                        if (peek > 0) {
                            ready_.push_back(std::move(entry.client));
                            added = true;
                            continue;
                        }
                        if (peek < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                            if (entry.trim_deadline != Clock::time_point{} &&
                                entry.trim_deadline <= now) {
                                entry.client->trim_buffer();
                                entry.trim_deadline = {};
                            }
                            remaining.push_back(std::move(entry));
                            continue;
                        }
                        expired.push_back(std::move(entry.client));
                        continue;
                    }
                    if (entry.deadline <= now) {
                        expired.push_back(std::move(entry.client));
                        continue;
                    }
                    if (entry.trim_deadline != Clock::time_point{} &&
                        entry.trim_deadline <= now) {
                        entry.client->trim_buffer();
                        entry.trim_deadline = {};
                    }
                    remaining.push_back(std::move(entry));
                }
                idle_.swap(remaining);
                if (added) wake(worker_write_);
            }
        }
    }
public:
    KeepAliveHub() {
        int notify[2], worker[2];
        make_pipe(notify);
        make_pipe(worker);
        notify_read_ = notify[0];
        notify_write_ = notify[1];
        worker_read_ = worker[0];
        worker_write_ = worker[1];
        if (notify_read_ < 0 || worker_read_ < 0) {
            for (int fd : {notify_read_, notify_write_, worker_read_, worker_write_})
                if (fd >= 0) ::close(fd);
            throw std::runtime_error("Cannot create keep-alive wake pipes");
        }
        thread_ = std::jthread([this] { run(); });
    }
    ~KeepAliveHub() {
        stop();
        for (int fd : {notify_read_, notify_write_, worker_read_, worker_write_})
            if (fd >= 0) ::close(fd);
    }
    static bool has_pending_request(const std::shared_ptr<Client>& client) {
        if (client->buffer.size() != 0) return true;
        char byte{};
        return ::recv(client->stream.socket().native_handle(), &byte, 1,
                      MSG_PEEK | MSG_DONTWAIT) > 0;
    }
    // A request written just before shutdown may still be in flight through the
    // kernel loopback path. Give parked sockets a short bounded settle window
    // before classifying them as truly idle and closing them.
    static void settle_pending(const std::vector<Idle>& idle) {
        if (idle.empty()) return;
        std::vector<pollfd> fds;
        fds.reserve(idle.size());
        for (const auto& entry : idle)
            fds.push_back({entry.client->stream.socket().native_handle(), POLLIN, 0});
        const auto deadline = Clock::now() + std::chrono::milliseconds(50);
        for (;;) {
            for (const auto& entry : idle)
                if (has_pending_request(entry.client)) return;
            const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
                deadline - Clock::now()).count();
            if (remaining <= 0) return;
            const int ready = ::poll(fds.data(), fds.size(), static_cast<int>(remaining));
            if (ready < 0 && errno == EINTR) continue;
            if (ready <= 0) return;
            bool readable = false;
            for (const auto& fd : fds)
                if (fd.revents & POLLIN) readable = true;
            if (!readable) return;
        }
    }
    static bool wait_pending(const std::shared_ptr<Client>& client) {
        if (has_pending_request(client)) return true;
        const auto deadline = Clock::now() + std::chrono::milliseconds(50);
        for (;;) {
            const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
                deadline - Clock::now()).count();
            if (remaining <= 0) return false;
            pollfd pending{client->stream.socket().native_handle(), POLLIN, 0};
            const int ready = ::poll(&pending, 1, static_cast<int>(remaining));
            if (ready < 0 && errno == EINTR) continue;
            if (ready <= 0) return false;
            if (has_pending_request(client)) return true;
            if (pending.revents & (POLLHUP | POLLERR | POLLNVAL)) return false;
        }
    }
    void stop(bool keep_ready = false) {
        {
            std::lock_guard lock(mutex_);
            keep_ready_ = keep_ready;
        }
        if (!stopping_.exchange(true)) wake(notify_write_);
        if (thread_.joinable()) thread_.join();
        std::vector<Idle> idle;
        std::deque<std::shared_ptr<Client>> ready;
        bool added = false;
        {
            std::lock_guard lock(mutex_);
            idle.swap(idle_);
            if (!keep_ready) ready.swap(ready_);
        }
        if (keep_ready) {
            settle_pending(idle);
            std::lock_guard lock(mutex_);
            for (auto& entry : idle) {
                if (has_pending_request(entry.client)) {
                    ready_.push_back(std::move(entry.client));
                    added = true;
                }
            }
        }
        if (added) wake(worker_write_);
    }
    bool has_ready() const {
        std::lock_guard lock(mutex_);
        return !ready_.empty();
    }
    bool add(std::shared_ptr<Client> client) {
        const auto timeout = client->server.keep_alive_timeout;
        const bool pipelined = client->buffer.size() != 0;
        const auto now = Clock::now();
        // Keep a large request buffer warm briefly so a hot keep-alive client
        // can reuse its capacity, then release it while the socket is parked.
        const auto trim_deadline = client->buffer.capacity() > 64 * 1024
            ? now + std::chrono::milliseconds(250) : Clock::time_point{};
        bool stopping = false;
        bool keep_ready = false;
        {
            std::lock_guard lock(mutex_);
            stopping = stopping_.load(std::memory_order_relaxed);
            keep_ready = keep_ready_;
            if (!stopping) {
                if (pipelined) ready_.push_back(std::move(client));
                else idle_.push_back({std::move(client), now + timeout, trim_deadline});
            }
        }
        if (stopping) {
            if (!keep_ready || !wait_pending(client)) return false;
            std::lock_guard lock(mutex_);
            ready_.push_back(std::move(client));
            wake(worker_write_);
            return true;
        }
        if (pipelined) wake(worker_write_);
        else wake(notify_write_);
        return true;
    }
    void evict_idle() {
        std::unique_lock lock(mutex_);
        if (stopping_.load(std::memory_order_relaxed)) return;
        const auto target = ++evict_requested_;
        lock.unlock();
        wake(notify_write_);
        lock.lock();
        evict_ready_.wait_for(lock, std::chrono::milliseconds(100),
                              [&] { return evict_done_ >= target || stopping_.load(std::memory_order_relaxed); });
    }
    std::shared_ptr<Client> try_pop() {
        std::lock_guard lock(mutex_);
        if (ready_.empty()) return {};
        auto client = std::move(ready_.front());
        ready_.pop_front();
        return client;
    }
    int worker_fd() const { return worker_read_; }
    void drain_worker() { drain(worker_read_); }
    ConnectionStats snapshot() const {
        std::size_t buffer_bytes = 0;
        std::lock_guard lock(mutex_);
        for (const auto& entry : idle_) buffer_bytes += entry.client->buffer.capacity();
        return {0, static_cast<unsigned>(idle_.size()), buffer_bytes};
    }
private:
    mutable std::mutex mutex_;
    std::vector<Idle> idle_;
    std::deque<std::shared_ptr<Client>> ready_;
    int notify_read_ = -1, notify_write_ = -1;
    int worker_read_ = -1, worker_write_ = -1;
    std::uint64_t evict_requested_ = 0, evict_done_ = 0;
    std::condition_variable evict_ready_;
    bool keep_ready_ = false;
    std::atomic_bool stopping_{false};
    std::jthread thread_;
};

} // namespace

void serve(Config& config) {
    net::io_context listener;
    tcp::acceptor acceptor(listener, {net::ip::make_address_v4(config.server.listen_address), config.server.port});
    const auto requested = config.server;
    config.server.port = acceptor.local_endpoint().port();
    const auto settings = config.server;
    const auto admin = config.management;
    const auto parallelism = config.parallelism;
    const auto pseudonym_key = config.pseudonym_key;
    std::atomic_uint active{0};
    std::atomic_uint draining{0};
    std::atomic_bool stop_accepting{false};
    std::atomic_bool finalizing{false};
    struct DrainGuard {
        std::atomic_uint& count;
        ~DrainGuard() { count.fetch_sub(1); }
    };
    std::atomic_uint connections{0};
    auto scheduler = config.detection.workers;
    Management management(admin);
    StreamPool streams(settings.stream_workers, std::max(settings.stream_workers, settings.max_concurrent_requests));
    std::mutex snapshot_mutex;
    std::shared_ptr<const Config> snapshot = std::make_shared<Config>(std::move(config));
    std::mutex reload_mutex;
    const auto reload_config = [&] {
        const std::lock_guard reload_lock(reload_mutex);
        std::shared_ptr<AdaptiveWeights> weights;
        {
            std::lock_guard lock(snapshot_mutex);
            for (const auto& pattern : snapshot->detection.patterns) {
                if (pattern.adaptive_scheduler && pattern.adaptive_scheduler->weights()) {
                    weights = pattern.adaptive_scheduler->weights();
                    break;
                }
            }
        }
        auto next = std::make_shared<Config>(config_from_env(scheduler, std::move(weights)));
        if (const auto changes = restart_required_changes(requested, admin, parallelism, pseudonym_key, *next);
            !changes.empty()) {
            std::string fields;
            for (const auto& field : changes) fields += (fields.empty() ? "" : ", ") + field;
            throw std::invalid_argument("Restart required: " + fields);
        }
        next->server = settings;
        {
            std::lock_guard lock(snapshot_mutex);
            snapshot = std::shared_ptr<const Config>(std::move(next));
        }
        ++management.reloads;
        std::cerr << "CamoAI configuration reloaded\n";
    };
    const ConfigReloadCallback reload_for_settings = [&] {
        try {
            reload_config();
        } catch (const std::exception&) {
            ++management.reload_failures;
            std::cerr << "CamoAI reload rejected, previous configuration retained\n";
            throw;
        }
    };
    net::signal_set reload(listener, SIGHUP);
    net::signal_set shutdown_signals(listener, SIGINT, SIGTERM);
    KeepAliveHub hub;
    std::stop_source shutdown;
    std::function<void(boost::system::error_code)> wait_for_drain;
    const auto in_flight_done = [&] {
        return draining.load(std::memory_order_seq_cst) == 0 &&
               active.load(std::memory_order_relaxed) == 0 &&
               streams.active() == 0 && !hub.has_ready();
    };
    const auto finalize_stop = [&] {
        if (finalizing.exchange(true)) return;
        scheduler->stop();
        streams.stop();
        management.stop_streams();
        if (snapshot->detection.cache) snapshot->detection.cache->shutdown();
        shutdown.request_stop();
        listener.stop();
    };
    const auto begin_shutdown = [&] {
        const auto grace = snapshot->server.shutdown_grace_seconds;
        // Stop the hub before workers observe stop_accepting so requests found
        // during the settle window cannot be stranded by an exited worker.
        hub.stop(grace > 0);
        if (stop_accepting.exchange(true)) {
            finalize_stop();
            return;
        }
        if (grace == 0 || in_flight_done()) {
            finalize_stop();
            return;
        }
        auto timer = std::make_shared<net::steady_timer>(listener);
        const auto deadline = Clock::now() + std::chrono::seconds(grace);
        wait_for_drain = [&, timer, deadline](beast::error_code ec) {
            if (ec) return;
            if (in_flight_done() || Clock::now() >= deadline) {
                finalize_stop();
                return;
            }
            timer->expires_after(std::chrono::milliseconds(10));
            timer->async_wait(wait_for_drain);
        };
        timer->expires_after(std::chrono::milliseconds(10));
        timer->async_wait(wait_for_drain);
    };
    std::function<void()> arm_shutdown;
    arm_shutdown = [&] {
        shutdown_signals.async_wait([&](beast::error_code ec, int) {
            if (ec) return;
            begin_shutdown();
            if (!finalizing.load(std::memory_order_relaxed)) arm_shutdown();
        });
    };
    arm_shutdown();
    acceptor.non_blocking(true);
    std::function<void()> arm;
    arm = [&] {
        reload.async_wait([&](beast::error_code ec, int) {
            if (ec) return;
            arm();
            try {
                reload_config();
            } catch (const std::exception&) {
                ++management.reload_failures;
                std::cerr << "CamoAI reload rejected, previous configuration retained\n";
            }
        });
    };
    arm();
    auto reserve_connection = [&]() -> bool {
        for (;;) {
            auto current = connections.load();
            if (current >= settings.max_connections) {
                hub.evict_idle();
                if (connections.load() >= settings.max_connections) return false;
                continue;
            }
            if (connections.compare_exchange_weak(current, current + 1)) return true;
        }
    };
    std::mutex startup;
    bool ready = false;
    std::vector<std::jthread> workers;
    std::unique_lock starting(startup);
    for (unsigned i = 0; i < settings.workers; ++i) {
        workers.emplace_back([&](std::stop_token stop) {
            {
                const std::lock_guard lock(startup);
                if (!ready) return;
            }

            const std::unique_ptr<CURL, decltype(&curl_easy_cleanup)> curl(curl_easy_init(), curl_easy_cleanup);
            if (!curl) return;
            std::shared_ptr<Client> reusable;
            const auto run_client = [&](const std::shared_ptr<Client>& client, bool fresh) {
                // Pin the descriptor while interrupting reads. Completed HTTP requests can still write their replies.
                struct ReadHandle {
                    int fd;
                    ~ReadHandle() { if (fd >= 0) ::close(fd); }
                } handle_fd{::dup(client->stream.socket().native_handle())};
                std::stop_callback interrupt(shutdown.get_token(), [&] {
                    if (handle_fd.fd >= 0) ::shutdown(handle_fd.fd, SHUT_RD);
                });
                if (fresh) {
                    beast::error_code error;
                    client->stream.socket().set_option(tcp::no_delay(true), error);
                    client->keep_alive_requests = 0;
                }
                client->stop = shutdown.get_token();
                auto current = [&] {
                    std::lock_guard lock(snapshot_mutex);
                    return snapshot;
                }();
                try {
                    const auto connection_stats = [&] {
                        auto parked = hub.snapshot();
                        parked.active = connections.load(std::memory_order_relaxed);
                        return parked;
                    };
                    handle_request(client, current, curl.get(), active, management, streams,
                                   connection_stats, reload_for_settings);
                } catch (const std::exception&) {
                    // Never record exception text, which can carry request data.
                    if (!client->handed_off && client->event.error_code.empty())
                        client->event.error_code = errors::internal_error;
                }
                if (!client->handed_off) management.record(client->event);
                if (client->handed_off || client->socket) return false;
                if (client->keep_alive && client->event.status != 0 &&
                    client->event.error_code != errors::client_write_failed &&
                    !peer_closed_after_response(client->stream.socket().native_handle())) {
                    client->reset_request();
                    if (hub.add(client)) return false;
                }
                client->reset_for_reuse();
                return true;
            };
            const auto pop_ready = [&] {
                draining.fetch_add(1);
                auto client = hub.try_pop();
                if (!client) draining.fetch_sub(1);
                return client;
            };
            const auto resume = [&](std::shared_ptr<Client> client) {
                DrainGuard guard{draining};
                client->reset_request();
                client->event.start = Clock::now();
                if (run_client(client, false)) reusable = std::move(client);
            };
            while (!stop.stop_requested()) {
                if (auto resumed = pop_ready()) {
                    resume(std::move(resumed));
                    continue;
                }
                if (stop_accepting.load(std::memory_order_relaxed)) break;
                if (!reusable) reusable = std::make_shared<Client>(settings);
                auto client = reusable;
                beast::error_code error;
                if (!scheduler->acquire_accept()) {
                    reusable.reset();
                    return;
                }
                if (auto resumed = pop_ready()) {
                    scheduler->release_accept();
                    resume(std::move(resumed));
                    continue;
                }
                pollfd pending[2]{{acceptor.native_handle(), POLLIN, 0}, {hub.worker_fd(), POLLIN, 0}};
                bool hub_ready = false;
                bool accept_ready = false;
                while (!shutdown.stop_requested() && !accept_ready && !hub_ready &&
                       !stop_accepting.load(std::memory_order_relaxed)) {
                    const int ready = ::poll(pending, 2, 100);
                    if (ready <= 0) continue;
                    if (pending[1].revents != 0) {
                        hub.drain_worker();
                        hub_ready = true;
                    }
                    if (pending[0].revents != 0) accept_ready = true;
                }
                if (shutdown.stop_requested()) {
                    reusable.reset();
                    scheduler->release_accept();
                    return;
                }
                if (stop_accepting.load(std::memory_order_relaxed)) {
                    reusable.reset();
                    scheduler->release_accept();
                    continue;
                }
                if (hub_ready) {
                    if (auto resumed = pop_ready()) {
                        scheduler->release_accept();
                        resume(std::move(resumed));
                        continue;
                    }
                    if (!accept_ready) {
                        scheduler->release_accept();
                        continue;
                    }
                }
                acceptor.accept(client->stream.socket(), error);
                scheduler->release_accept();
                if (error == net::error::would_block || error == net::error::try_again ||
                    error == net::error::interrupted || error == net::error::connection_aborted) continue;
                if (error) {
                    reusable.reset();
                    return;
                }
                // Cover the connection from accept through overload rejection and response write.
                draining.fetch_add(1);
                DrainGuard guard{draining};
                if (stop_accepting.load()) {
                    client->reset_for_reuse();
                    reusable.reset();
                    continue;
                }
                client->event.start = Clock::now();
                if (!reserve_connection()) {
                    client->event.ingress = true;
                    client->error(errors::overloaded);
                    management.record(client->event);
                    client->reset_for_reuse();
                    continue;
                }
                client->hold_connection(&connections);
                client->reset_request();
                client->event.start = Clock::now();
                if (!run_client(client, true)) reusable.reset();
            }
            reusable.reset();
        });
    }
    ready = true;
    starting.unlock();
    std::cout << "CamoAI listening on http://" << settings.listen_address << ":" << settings.port << std::endl;
    listener.run();
    if (snapshot->detection.cache) snapshot->detection.cache->shutdown();
    hub.stop();
    for (auto& worker : workers) worker.join();
    management.join_streams();
    // Management destruction now drains AsyncLog after the final producer exits.
}

} // namespace camo
