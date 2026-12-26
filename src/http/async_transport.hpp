// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include "http/client.hpp"
#include "app/config.hpp"
#include "masking/masking.hpp"
#include "http/transport.hpp"

#include <boost/asio/awaitable.hpp>
#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/beast/http.hpp>

#include <atomic>
#include <functional>
#include <memory>
#include <mutex>
#include <stop_token>
#include <utility>
#include <thread>
#include <vector>

namespace camo {

class StreamPool {
public:
    using Job = std::function<boost::asio::awaitable<void>(std::stop_token, std::function<void()>)>;

    StreamPool(unsigned threads, unsigned max_active);
    ~StreamPool();
    StreamPool(const StreamPool&) = delete;
    StreamPool& operator=(const StreamPool&) = delete;

    bool submit(Job job);
    unsigned active() const { return active_.load(); }
    CURLM* acquire_multi();
    void release_multi(CURLM* multi);
    CURL* acquire_easy();
    void release_easy(CURL* easy);
    void stop() { stop_.request_stop(); }
private:
    boost::asio::io_context io_;
    boost::asio::executor_work_guard<boost::asio::io_context::executor_type> work_;
    std::stop_source stop_;
    std::vector<std::jthread> workers_;
    std::atomic_uint active_{0};
    unsigned limit_;
    std::mutex handles_mutex_;
    std::vector<CURLM*> idle_multis_;
    std::vector<CURL*> idle_easies_;
};

boost::asio::awaitable<void> forward_stream(
    Client& client, StreamPool& pool, std::shared_ptr<const Provider> provider, std::string payload,
    Masking masking, ForwardHeaders headers, std::stop_token stop);

} // namespace camo
