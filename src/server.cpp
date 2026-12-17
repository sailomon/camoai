#include "server.hpp"
#include "async_transport.hpp"
#include "client.hpp"
#include "detection_cache.hpp"
#include "errors.hpp"
#include "handler.hpp"
#include "config.hpp"
#include "management.hpp"
#include "work_sharing.hpp"
#include "constants.hpp"

#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/signal_set.hpp>
#include <boost/beast/core.hpp>

#include <poll.h>
#include <unistd.h>
#include <algorithm>
#include <csignal>
#include <atomic>
#include <chrono>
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

} // namespace

void serve(Config& config) {
    net::io_context listener;
    tcp::acceptor acceptor(listener, {net::ip::make_address_v4(defaults::loopback_address), config.server.port});
    const auto requested = config.server;
    config.server.port = acceptor.local_endpoint().port();
    const auto settings = config.server;
    const auto admin = config.management;
    const auto parallelism = config.parallelism;
    auto scheduler = config.detection.workers;
    Management management(admin);
    StreamPool streams(settings.stream_workers, std::max(settings.stream_workers, settings.max_concurrent_requests));
    std::shared_ptr<const Config> snapshot = std::make_shared<Config>(std::move(config));
    net::signal_set reload(listener, SIGHUP);
    net::signal_set shutdown_signals(listener, SIGINT, SIGTERM);
    std::stop_source shutdown;
    shutdown_signals.async_wait([&](beast::error_code ec, int) {
        if (ec) return;
        scheduler->stop();
        streams.stop();
        management.stop_streams();
        shutdown.request_stop();
        listener.stop();
    });
    acceptor.non_blocking(true);
    std::function<void()> arm;
    arm = [&] {
        reload.async_wait([&](beast::error_code ec, int) {
            if (ec) return;
            arm();
            try {
                auto next = std::make_shared<Config>(config_from_env(scheduler));
                if (const auto changes = restart_required_changes(requested, admin, parallelism, *next); !changes.empty()) {
                    std::string fields;
                    for (const auto& field : changes) fields += (fields.empty() ? "" : ", ") + field;
                    throw std::invalid_argument("Restart required: " + fields);
                }
                next->server = settings;
                std::atomic_store(&snapshot, std::shared_ptr<const Config>(std::move(next)));
                ++management.reloads;
                std::cerr << "CamoAI configuration reloaded\n";
            } catch (const std::exception&) {
                ++management.reload_failures;
                std::cerr << "CamoAI reload rejected, previous configuration retained\n";
            }
        });
    };
    arm();
    std::atomic_uint active{0};
    std::atomic_uint connections{0};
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
            while (!stop.stop_requested()) {
                if (!reusable) reusable = std::make_shared<Client>(settings);
                auto client = reusable;
                beast::error_code error;
                if (!scheduler->acquire_accept()) return;
                pollfd pending{acceptor.native_handle(), POLLIN, 0};
                while (!shutdown.stop_requested() && ::poll(&pending,1,100) <= 0) {}
                if (shutdown.stop_requested()) { scheduler->release_accept(); return; }
                acceptor.accept(client->stream.socket(), error);
                scheduler->release_accept();
                if (error == net::error::would_block || error == net::error::try_again ||
                    error == net::error::interrupted || error == net::error::connection_aborted) continue;
                if (error) return;
                struct ConnectionSlot {
                    std::atomic_uint& count;
                    ~ConnectionSlot() { --count; }
                } connection_slot{connections};
                client->event.start = Clock::now();
                if (connections.fetch_add(1) >= settings.max_connections) {
                    client->event.ingress = true;
                    client->error(errors::overloaded);
                    management.record(client->event);
                    client->reset_for_reuse();
                    continue;
                }
                // Pin the descriptor while interrupting reads. Completed HTTP requests can still write their replies.
                struct ReadHandle {
                    int fd;
                    ~ReadHandle() { if (fd >= 0) ::close(fd); }
                } handle_fd{::dup(client->stream.socket().native_handle())};
                std::stop_callback interrupt(shutdown.get_token(), [&] {
                    if (handle_fd.fd >= 0) ::shutdown(handle_fd.fd, SHUT_RD);
                });
                client->stream.socket().set_option(tcp::no_delay(true), error);
                auto current = std::atomic_load(&snapshot);
                try {
                    handle_request(client, current, curl.get(), active, management, streams);
                } catch (const std::exception&) {
                    // Never record exception text, which can carry request data.
                    if (!client->handed_off && client->event.provider && client->event.error_code.empty())
                        client->event.error_code = errors::internal_error;
                }
                if (!client->handed_off) management.record(client->event);
                if (client->handed_off || client->socket) reusable.reset();
                else client->reset_for_reuse();
            }
        });
    }
    ready = true;
    starting.unlock();
    std::cout << "CamoAI listening on http://" << defaults::loopback_address << ":" << settings.port << std::endl;
    listener.run();
    for (auto& worker : workers) worker.join();
    management.join_streams();
    // Management destruction now drains AsyncLog after the final producer exits.
}

} // namespace camo
