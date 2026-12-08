#include "responses_socket.hpp"
#include <boost/beast/websocket.hpp>

namespace camo {
namespace beast = boost::beast;
namespace net = boost::asio;
namespace ws = beast::websocket;
namespace http = beast::http;

struct ResponsesSocket::State {
    ws::stream<beast::tcp_stream&> socket;
    net::io_context& io;
    const ServerSettings& settings;
    Json history = Json::array();
    Json current;
    std::string previous;
    unsigned sequence = 0;

    template<class Operation>
    beast::error_code run(Operation op) {
        socket.next_layer().expires_after(settings.client_timeout);
        beast::error_code error;
        bool complete = false;
        op([&](beast::error_code ec, auto...) { error = ec; complete = true; });
        io.restart();
        while (!complete) io.run_one();
        return error;
    }

    void write(const Json& frame) {
        const auto text = frame.dump();
        auto ec = run([&](auto done) { socket.async_write(net::buffer(text), done); });
        if (ec) throw beast::system_error(ec);
    }

    void remember(const Json& response) {
        previous.clear();
        history.clear();
        if (!response.contains("id") || !response.contains("output") || !response.at("output").is_array()) return;
        auto& output = response.at("output");
        current.insert(current.end(), output.begin(), output.end());
        if (current.dump().size() > settings.max_request_bytes) return;
        history = std::move(current);
        previous = response.at("id").get<std::string>();
    }
};

ResponsesSocket::ResponsesSocket(beast::tcp_stream& stream, net::io_context& io,
        const ServerSettings& settings, const http::request<http::string_body>& request)
    : state_(new State{ws::stream<beast::tcp_stream&>(stream), io, settings}) {
    auto& s = *state_;
    s.socket.read_message_max(settings.max_request_bytes);
    s.socket.text(true);
    if (auto ec = s.run([&](auto done) { s.socket.async_accept(request, done); }))
        throw beast::system_error(ec);
}

ResponsesSocket::~ResponsesSocket() = default;

bool ResponsesSocket::read(std::string& payload, bool& warmup) {
    auto& s = *state_;
    beast::flat_buffer data;
    if (s.run([&](auto done) { s.socket.async_read(data, done); })) return false;
    if (!s.socket.got_text()) throw std::invalid_argument("Expected text");
    auto body = parse_json(beast::buffers_to_string(data.data()));
    if (body.at("type") != "response.create" || body.contains("stream_id"))
        throw std::invalid_argument("Unsupported Responses event");
    body.erase("type");
    warmup = !body.value("generate", true);
    body.erase("generate");
    body.erase("client_metadata");
    body["stream"] = true;
    if (!body.contains("input")) body["input"] = Json::array();
    auto& input = body.at("input");
    if (input.is_string()) input = Json::array({{{"role","user"},{"content",input}}});
    if (!input.is_array()) throw std::invalid_argument("Invalid input");
    if (body.contains("previous_response_id") && !body.at("previous_response_id").is_null()) {
        if (s.previous.empty() || body.at("previous_response_id") != s.previous)
            throw std::invalid_argument("Unknown continuation");
        input.insert(input.begin(), s.history.begin(), s.history.end());
    }
    body.erase("previous_response_id");
    payload = body.dump();
    if (payload.size() > s.settings.max_request_bytes) throw std::length_error("Context limit");
    s.current = std::move(input);
    return true;
}

void ResponsesSocket::event(std::string_view frame) {
    const auto offset = frame.starts_with("data: ") ? 0 : frame.find("\ndata: ");
    if (offset == frame.npos) return;
    auto value = parse_json(frame.substr(offset + (offset ? 7 : 6)));
    if (value.at("type") == "response.completed" && value.contains("response"))
        state_->remember(value.at("response"));
    state_->write(value);
}

void ResponsesSocket::warmup() {
    Json response{{"id", "resp_camoai_" + std::to_string(++state_->sequence)}, {"object","response"},
                  {"output", Json::array()}, {"status","completed"}};
    state_->remember(response);
    state_->write({{"type","response.completed"},{"response",response},{"sequence_number",0}});
}

void ResponsesSocket::fail(unsigned status, std::string_view code, std::string_view message) {
    state_->write({{"type","error"},{"status",status},{"error",{{"code",code},{"message",message},{"type","camoai_error"}}}});
}
} // namespace camo
