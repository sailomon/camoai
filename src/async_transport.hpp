#pragma once

#include "client.hpp"
#include "config.hpp"
#include "masking.hpp"
#include "transport.hpp"

#include <boost/asio/awaitable.hpp>
#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/beast/http.hpp>

#include <atomic>
#include <functional>
#include <memory>
#include <stop_token>
#include <thread>
#include <vector>

namespace camo {

class StreamPool {
public:
    using Job = std::function<boost::asio::awaitable<void>(std::stop_token)>;

    StreamPool(unsigned threads, unsigned max_active);
    ~StreamPool();
    StreamPool(const StreamPool&) = delete;
    StreamPool& operator=(const StreamPool&) = delete;

    bool submit(Job job);
    std::stop_token stop_token() const { return stop_.get_token(); }
    void stop() { stop_.request_stop(); }
private:
    boost::asio::io_context io_;
    boost::asio::executor_work_guard<boost::asio::io_context::executor_type> work_;
    std::stop_source stop_;
    std::vector<std::jthread> workers_;
    std::atomic_uint active_{0};
    unsigned limit_;
};

boost::asio::awaitable<void> forward_stream(
    Client& client, std::shared_ptr<const Provider> provider, std::string payload, Masking masking,
    bool streaming, ForwardHeaders headers, std::stop_token stop);

} // namespace camo
