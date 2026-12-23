// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include "app/config.hpp"
#include "core/errors.hpp"
#include <atomic>
#include <stop_token>
#include <boost/beast/core.hpp>
#include <boost/beast/http.hpp>

namespace camo {

// Only the connection owner touches Beast. Upstream workers enqueue decoded events.
class ResponsesSocket {
public:
    ResponsesSocket(boost::beast::tcp_stream& stream, boost::asio::io_context& io,
                    const ServerSettings& settings,
                    const boost::beast::http::request<boost::beast::http::string_body>& request);
    ~ResponsesSocket();
    using Emit = std::function<void(Json)>;
    using Process = std::function<void(std::string, bool, std::stop_token, Emit)>;
    void serve(const Process& process, std::atomic_uint& active);
    void fail(const RequestError& error);
private:
    struct State;
    std::unique_ptr<State> state_;
};

} // namespace camo
