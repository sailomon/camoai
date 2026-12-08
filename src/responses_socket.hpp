#pragma once

#include "config.hpp"
#include <boost/beast/core.hpp>
#include <boost/beast/http.hpp>

namespace camo {

// Serial Responses turns over a local WebSocket. The upstream stays HTTP/SSE.
class ResponsesSocket {
public:
    ResponsesSocket(boost::beast::tcp_stream& stream, boost::asio::io_context& io,
                    const ServerSettings& settings,
                    const boost::beast::http::request<boost::beast::http::string_body>& request);
    ~ResponsesSocket();
    bool read(std::string& payload, bool& warmup);
    void event(std::string_view frame);
    void fail(unsigned status, std::string_view code, std::string_view message);
    void warmup();
private:
    struct State;
    std::unique_ptr<State> state_;
};

} // namespace camo
