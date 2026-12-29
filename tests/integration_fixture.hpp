// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#pragma once
#include "proxy_process.hpp"
#include "ner/ner.hpp"
#include "ner/ner_context.hpp"
#include "masking/masking.hpp"

#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/write.hpp>
#include <boost/asio/read_until.hpp>
#include <boost/beast/core.hpp>
#include <boost/beast/http.hpp>

#include <filesystem>
#include <fstream>
#include <chrono>
#include <regex>
#include <poll.h>
#include <tuple>
#include <thread>
#include <unistd.h>
#include <zlib.h>
#include <zstd.h>
#include <sstream>

namespace {
namespace net = boost::asio;
namespace beast = boost::beast;
namespace http = beast::http;
using tcp = net::ip::tcp;
using Json = camo::Json;
using Response = http::response<http::string_body>;
using Request = http::request<http::string_body>;

const std::string secret = "ala+integration@intranet.corp.example";
const std::string chat = "/v1/chat/completions";
const std::string first_key = "Bearer synthetic-upstream-key";

template <typename Ready, typename State>
void wait_until(const std::string& label, Ready&& ready, State&& state,
                std::chrono::milliseconds timeout = std::chrono::seconds(5)) {
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    auto step = std::chrono::milliseconds(10);
    unsigned attempts = 0;
    for (;;) {
        ++attempts;
        if (ready()) return;
        if (std::chrono::steady_clock::now() >= deadline) {
            std::ostringstream message;
            message << "Timed out after " << timeout.count() << "ms and " << attempts
                    << " checks waiting for " << label << "; last state: " << state();
            BOOST_FAIL(message.str());
        }
        std::this_thread::sleep_for(step);
        if (step < std::chrono::milliseconds(100)) step *= 2;
    }
}

Json prompt(std::string model = "mock", bool streaming = false) {
    return {{"model", model}, {"stream", streaming}, {"messages", Json::array({
        {{"role", "user"}, {"content", "Contact " + secret + ", again " + secret}},
        {{"role", "user"}, {"content", "CUST-123456 AKIA0000000000000000"}}
    })}};
}

std::size_t default_builtin_count() {
    std::size_t count = 0;
    for (const auto& pattern : camo::default_patterns()) count += pattern.builtin_count;
    return count;
}

struct Exchange {
    tcp::socket socket;
    Request request;
    Json body;

    explicit Exchange(tcp::acceptor& listener, http::verb method = http::verb::post) : socket(test::accept(listener)) {
        test::ReadDeadline deadline(socket.native_handle());
        beast::flat_buffer buffer;
        http::read(socket, buffer, request);
        BOOST_REQUIRE(request.method() == method);
        if (method == http::verb::get) return;
        BOOST_CHECK(request.body().find(secret) == std::string::npos);
        BOOST_CHECK(request.body().find("CUST-123456") == std::string::npos);
        body = Json::parse(request.body());
    }

    std::string token(const std::string& path = chat, const std::string& key = first_key) const {
        BOOST_CHECK(request.target() == path);
        BOOST_CHECK(request[http::field::authorization] == key);
        BOOST_CHECK(request.count("x-api-key") == 0);
        const auto text = body.at("messages")[0].at("content").get<std::string>();
        std::smatch match;
        const std::regex token_pattern("CAMO_[A-Za-z0-9_]+");
        BOOST_REQUIRE(std::regex_search(text, match, token_pattern));
        const auto id = match.str();
        BOOST_TEST(text == "Contact " + id + ", again " + id);
        const auto second = body.at("messages")[1].at("content").get<std::string>();
        std::smatch other_match;
        BOOST_REQUIRE(std::regex_search(second, other_match, token_pattern));
        const auto other = other_match.str();
        BOOST_TEST(id != other);
        BOOST_CHECK(second == other + " AKIA0000000000000000");
        return id;
    }

    void reply(std::string data, unsigned status = 200, std::string type = "application/json") {
        Response response{static_cast<http::status>(status), 11};
        response.keep_alive(false);
        response.set(http::field::content_type, type);
        if (status == 307) response.set(http::field::location, "/redirect-target");
        response.body() = std::move(data);
        response.prepare_payload();
        http::write(socket, response);
    }

    void complete(const std::string& id) {
        Json message{{"role", "assistant"}, {"content", "Result: " + id + " and " + id + "."}};
        reply(Json{{"choices", Json::array({{{"message", message}}})}}.dump());
    }

    void write(const std::string& bytes) {
        net::write(socket, net::buffer(bytes));
    }
};

Response receive(tcp::socket& socket) {
    test::ReadDeadline deadline(socket.native_handle());
    beast::flat_buffer buffer;
    Response result;
    http::read(socket, buffer, result);
    return result;
}

Response receive(tcp::socket&& socket) {
    return receive(socket);
}

struct Fixture {
    net::io_context io;
    tcp::acceptor listener{io, {net::ip::address_v4::loopback(), 0}};
    test::ProxyProcess proxy;
    tcp::endpoint endpoint;

    void start(bool multi, bool gateway = false) {
        const auto root = "http://127.0.0.1:" + std::to_string(listener.local_endpoint().port());
        Json config = Json::parse(R"({
            "disabled":["aws"],
            "patterns":{"customer":"CUST-[0-9]{6}","domain":"intranet[.]corp[.]example"},
            "pseudonyms":{"enabled":false}
        })");
        if (multi) {
            config["patterns"]["restricted"] = {{"literal", "Project [A]+"}, {"action", "block"}};
            config["providers"] = {
                {"first", {{"base_url", root + "/v1"}, {"api_key_env", "FIRST_KEY"}}},
                {"second", {{"base_url", root + "/second"}, {"api_key_env", "SECOND_KEY"}}},
                {"local", {{"base_url", root + "/local"}}}
            };
            config["default_provider"] = "first";
            config["fallback_provider"] = "first";
            if (gateway) config["providers"]["first"]["auth"] = "bearer";
            else config["messages"] = "second";
        } else {
            config["server"] = {{"workers", 3}, {"max_connections", 16},
                {"max_concurrent_requests", 2}, {"max_request_bytes", 1024},
                {"max_response_bytes", 1024}, {"upstream_timeout_seconds", 2}};
        }
        config["management"] = {{"enabled",true}};
        proxy.launch(config, root);
        endpoint = {net::ip::address_v4::loopback(), proxy.port()};
    }

    tcp::socket send(Json body = prompt(), std::string path = chat, std::string origin = "",
                     std::string type = "application/json", http::verb method = http::verb::post,
                     bool close = false) {
        tcp::socket socket(io);
        socket.connect(endpoint);
        Request request{method, path, 11};
        request.set(http::field::host, "127.0.0.1:" + std::to_string(endpoint.port()));
        request.set(http::field::authorization, "Bearer ignored");
        request.set(http::field::content_type, type);
        if (close) request.set(http::field::connection, "close");
        if (!origin.empty()) request.set(http::field::origin, origin);
        if (method == http::verb::post) request.body() = body.dump();
        request.prepare_payload();
        http::write(socket, request);
        return socket;
    }

    Response local(tcp::socket socket) {
        return receive(socket);
    }

    Json recorded(std::string code, std::string path = "/audit") {
        Json events = Json::array();
        unsigned status = 0;
        wait_until("audit event " + code, [&] {
            tcp::socket socket(io);
            socket.connect(endpoint);
            Request request{http::verb::get, path + "?error_code=" + code, 11};
            request.set(http::field::host, "localhost");
            request.set(http::field::authorization, "Bearer admin-key");
            http::write(socket, request);
            auto response = receive(socket);
            status = response.result_int();
            BOOST_REQUIRE_EQUAL(status, 200u);
            events = Json::parse(response.body()).at("events");
            return !events.empty();
        }, [&] {
            return "status=" + std::to_string(status) + " events=" + events.dump();
        });
        BOOST_REQUIRE(events.back().at("error_code") == code);
        return events.back();
    }

    Json admin_events(std::string target) {
        tcp::socket socket(io);
        socket.connect(endpoint);
        Request request{http::verb::get, target, 11};
        request.set(http::field::host, "localhost");
        request.set(http::field::authorization, "Bearer admin-key");
        http::write(socket, request);
        const auto response = receive(socket);
        BOOST_REQUIRE_EQUAL(response.result_int(), 200u);
        return Json::parse(response.body()).at("events");
    }

    void check_chat() {
        auto first = send();
        Exchange a(listener);
        const std::string distinct = "second@example.org";
        auto input = prompt();
        input["messages"][0]["content"] = "Contact " + distinct + ", again " + distinct;
        auto second = send(input);
        Exchange b(listener);
        BOOST_CHECK(!b.request.body().contains(distinct));
        const auto id = a.token();
        const auto other = b.token();
        BOOST_TEST(id != other);
        auto check = [&](auto& socket, const auto& expected) {
            const auto response = receive(socket);
            BOOST_REQUIRE_EQUAL(response.result_int(), 200u);
            const auto json = Json::parse(response.body());
            BOOST_CHECK(json.at("choices")[0]["message"]["content"] == "Result: " + expected + " and " + expected + ".");
        };
        b.complete(other);
        check(second,distinct);
        a.complete(id);
        check(first,secret);
    }

    static std::string frame(std::string text, Json finish = nullptr) {
        Json choice{{"index", 0}, {"delta", {{"content", text}}}, {"finish_reason", finish}};
        return "data: " + Json{{"choices", Json::array({choice})}}.dump() + "\r\n\r\n";
    }

    void check_stream(bool check_limit) {
        auto body = prompt("mock", true);
        body["stream_options"] = {{"include_usage", true}};
        auto socket = send(body);
        Exchange provider(listener);
        const auto id = provider.token();
        const std::string headers = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nConnection: close\r\n\r\n";
        provider.write(headers + frame("Result: " + id.substr(0, 15)));
        beast::flat_buffer buffer;
        http::response_parser<http::string_body> parser;
        test::ReadDeadline read_deadline(socket.native_handle());
        const auto& response = parser.get();
        while (!parser.is_done() && response.body().find("\n\n") == std::string::npos) {
            http::read_some(socket, buffer, parser);
        }
        BOOST_REQUIRE_EQUAL(response.result_int(), 200u);
        BOOST_CHECK(response[http::field::content_type].starts_with("text/event-stream"));
        BOOST_CHECK(response.body().find("Result: ") != std::string::npos);
        BOOST_CHECK(response.body().find("CAMO_") == std::string::npos);
        if (check_limit) {
            auto second = send(body);
            Exchange held(listener);
            held.write(headers + frame(held.token()));
            BOOST_CHECK_EQUAL(local(send()).result_int(), 503u);
            const auto rejected = recorded("overloaded");
            BOOST_CHECK(rejected.at("status") == 503);
            BOOST_CHECK(rejected.at("decision") == "failed");
            const auto builtin = default_builtin_count() - 1; // Fixture disables aws.
            const Json expected{{"builtin", builtin}, {"custom", 2}, {"ner", 0}, {"total", builtin + 2}};
            BOOST_CHECK(rejected.at("rules") == expected);
            BOOST_CHECK(recorded("overloaded", "/logs").at("request_id") == rejected.at("request_id"));
            BOOST_CHECK_EQUAL(local(send({}, "/healthz", "", "application/json", http::verb::get)).result_int(), 200u);
            held.write("data: [DONE]\n\n");
            BOOST_CHECK_EQUAL(receive(second).result_int(), 200u);
        }
        const auto next = frame(id.substr(15) + "!");
        provider.write(next.substr(0, 9));
        provider.write(next.substr(9) + frame("", "stop") +
                       "data: {\"choices\":[],\"usage\":{\"total_tokens\":12}}\n\ndata: [DONE]\n\n");
        // The proxy must finish the client response before the upstream socket closes.
        http::read(socket, buffer, parser);
        BOOST_CHECK(response.body().ends_with("data: [DONE]\n\n"));
        BOOST_CHECK(response.body().find("CAMO_") == std::string::npos);
        std::istringstream lines(response.body());
        std::string content;
        Json last;
        for (std::string line; std::getline(lines, line);) {
            if (line.empty() || line == "data: [DONE]") continue;
            last = Json::parse(line.substr(6));
            for (const auto& choice : last.at("choices")) content += choice.at("delta").value("content", "");
        }
        BOOST_TEST(content == "Result: " + secret + "!");
        BOOST_CHECK(last.at("usage").at("total_tokens") == 12);
    }

    void check_truncated_event() {
        auto client = send(prompt("partial",true));
        Exchange provider(listener);
        auto id = provider.token();
        provider.reply(frame("before "+id.substr(0,12))+"data: {\"choices\":[",200,"text/event-stream");
        auto response = receive(client);
        BOOST_CHECK(response.body().contains("Upstream stream interrupted"));
        BOOST_CHECK(!response.body().contains("[DONE]"));
        BOOST_CHECK(!response.body().contains("CAMO_"));
        BOOST_CHECK(recorded("stream_interrupted").at("decision") == "failed");
    }

    void check_errors() {
        auto leaks = [&](const std::string& text) {
            for (auto value : {secret, first_key, std::string("admin-key"), std::string("CAMO_")})
                if (text.find(value) != std::string::npos) return true;
            return text.find("provider detail") != std::string::npos;
        };
        auto check_error = [&](const Response& response, unsigned status, const char* code, const char* message) {
            BOOST_CHECK_EQUAL(response.result_int(), status);
            const auto error = Json::parse(response.body()).at("error");
            BOOST_CHECK_EQUAL(error.at("code").get<std::string>(), code);
            BOOST_CHECK_EQUAL(error.at("message").get<std::string>(), message);
            BOOST_CHECK(!leaks(response.body()));
        };
        check_truncated_event();
        const std::string provider_error = "provider detail " + secret + " " + first_key;
        for (const unsigned status : {401u, 403u, 429u, 500u}) {
            auto request = send(prompt("upstream-error"));
            Exchange(listener).reply(Json{{"error", {{"message", provider_error}}}}.dump(), status);
            check_error(receive(request), status, "upstream_http", "Upstream rejected the request");
        }
        auto empty = send();
        Exchange(listener).reply("", 200, "application/json");
        check_error(receive(empty), 502u, "invalid_upstream_response", "Invalid upstream response");
        auto malformed = send();
        Exchange(listener).reply(R"({"choices":[)", 200, "application/json");
        check_error(receive(malformed), 502u, "invalid_upstream_response", "Invalid upstream response");
        auto dropped = send(prompt("mock", true));
        {
            Exchange upstream(listener);
            boost::system::error_code ignored;
            upstream.socket.shutdown(tcp::socket::shutdown_both, ignored);
            upstream.socket.close(ignored);
        }
        check_error(receive(dropped), 502u, "upstream_transport",
                    "Upstream connection or transfer failed");
        auto stream_drop = send(prompt("mock", true));
        {
            Exchange upstream(listener);
            const auto id = upstream.token();
            const std::string headers =
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nConnection: close\r\n\r\n";
            upstream.write(headers + frame("before " + id.substr(0, 12)));
            boost::system::error_code ignored;
            upstream.socket.shutdown(tcp::socket::shutdown_both, ignored);
            upstream.socket.close(ignored);
        }
        const auto truncated = receive(stream_drop);
        BOOST_CHECK_EQUAL(truncated.result_int(), 200u);
        BOOST_CHECK(truncated.body().find("Upstream stream interrupted") != std::string::npos);
        BOOST_CHECK(truncated.body().find("[DONE]") == std::string::npos);
        BOOST_CHECK(!leaks(truncated.body()));
        auto redirect = send(prompt("redirect"));
        Exchange(listener).reply("", 307);
        check_error(receive(redirect), 502u, "invalid_upstream_response", "Invalid upstream response");
        auto broken = send(prompt("broken", true));
        Exchange(listener).reply(frame("fragment"), 200, "text/event-stream");
        const auto partial = receive(broken);
        BOOST_CHECK(partial.body().find("Upstream stream interrupted") != std::string::npos);
        BOOST_CHECK(partial.body().find("[DONE]") == std::string::npos);
        BOOST_CHECK(!leaks(partial.body()));
        Json audit_errors;
        wait_until("upstream http audit events", [&] {
            audit_errors = admin_events("/audit?error_code=upstream_http&limit=100");
            return audit_errors.size() >= 4;
        }, [&] { return "events=" + audit_errors.dump(); });
        Json log_errors;
        wait_until("upstream http log events", [&] {
            log_errors = admin_events("/logs?error_code=upstream_http&limit=100");
            return log_errors.size() >= 4;
        }, [&] { return "events=" + log_errors.dump(); });
        for (const auto* events : {&audit_errors, &log_errors}) {
            for (const auto& event : *events) BOOST_CHECK(!leaks(event.dump()));
        }
        for (const auto& event : audit_errors) BOOST_CHECK(event.at("decision") == "failed");
        for (const auto& event : log_errors) {
            BOOST_CHECK(event.at("level") == "warn");
            BOOST_CHECK(event.at("message") == "Request failed");
        }
        const auto failure = recorded("upstream_http");
        const auto failure_log = recorded("upstream_http", "/logs");
        BOOST_CHECK_EQUAL(failure_log.at("request_id"), failure.at("request_id"));
        BOOST_CHECK(!leaks(failure.dump()));
        BOOST_CHECK(!leaks(failure_log.dump()));
    }

    void check_providers(bool gateway) {
        start(true, gateway);
        for (const bool claude : {false, true}) {
            Json messages = Json::array({{{"role", "user"}, {"content", "Project [A]+"}}});
            Json input{{"model", "mock"}, {claude ? "messages" : "input", messages}};
            BOOST_CHECK_EQUAL(local(send(input, claude ? "/v1/messages" : "/v1/responses")).result_int(), 403u);
        }
        pollfd blocked_connection{listener.native_handle(),POLLIN,0};
        BOOST_CHECK_EQUAL(::poll(&blocked_connection,1,100),0);
        BOOST_CHECK(recorded("policy_blocked").at("decision") == "blocked");
        const auto catalog = local(send({}, "/v1/models?client_version=0.178.0", "", "", http::verb::get));
        BOOST_CHECK(Json::parse(catalog.body()).at("models").is_array());
        auto models = send({}, "/v1/models?limit=20&after_id=claude", "", "", http::verb::get);
        Exchange discovery(listener, http::verb::get);
        BOOST_CHECK(discovery.request.target() == (gateway ? "/v1/models?limit=20&after_id=claude" :
                                                           "/second/models?limit=20&after_id=claude"));
        discovery.reply(R"({"data":[{"id":"claude-test","type":"model"}],"has_more":false})");
        BOOST_CHECK_EQUAL(receive(models).result_int(), 200u);
        BOOST_CHECK_EQUAL(local(send({}, "/v1/models?secret=123", "", "", http::verb::get)).result_int(), 400u);
        for (const std::string suffix : {"/responses/compact", "/responses/input_tokens", "/messages/count_tokens"}) {
            const bool claude = suffix.starts_with("/messages");
            auto body = prompt();
            body.erase("stream");
            if (!claude) {
                body["input"] = body.at("messages");
                body.erase("messages");
            }
            const auto path = "/v1" + suffix + (claude ? "?beta=true" : "");
            auto streaming = body;
            streaming["stream"] = true;
            BOOST_REQUIRE_EQUAL(local(send(streaming, path)).result_int(), 400u);
            auto client = send(body, path);
            Exchange operation(listener);
            BOOST_CHECK(operation.request.target() == (claude && !gateway ? "/second" : "/v1") + suffix);
            const auto& input = operation.body.at(claude ? "messages" : "input");
            if (suffix == "/responses/compact") {
                operation.reply(Json{{"output", input}}.dump());
                BOOST_CHECK(receive(client).body().find(secret) != std::string::npos);
            } else {
                operation.reply(R"({"input_tokens":42})");
                BOOST_CHECK(Json::parse(receive(client).body()).at("input_tokens") == 42);
            }
        }
        std::vector<tcp::socket> clients;
        for (bool claude : {false, true}) {
            for (bool stream : {false, true}) {
                Json block{{"type", claude ? "text" : "input_text"}, {"text", secret}};
                Json message{{"role", "user"}, {"content", Json::array({block})}};
                clients.push_back(send({{"model", "company-alias"}, {"stream", stream},
                    {claude ? "messages" : "input", Json::array({message})}},
                    claude ? "/v1/messages?beta=true" : "/v1/responses"));
            }
        }
        for (unsigned i = 0; i < clients.size(); ++i) {
            Exchange upstream(listener);
            const auto& request = upstream.request;
            const auto& body = upstream.body;
            const bool claude = body.contains("messages");
            const bool api_key = claude && !gateway;
            BOOST_CHECK(request.target() == (claude ? (gateway ? "/v1/messages" : "/second/messages") : "/v1/responses"));
            BOOST_CHECK(request[http::field::authorization] == (api_key ? "" : first_key));
            BOOST_CHECK(request["x-api-key"] == (api_key ? "second-key" : ""));
            if (claude) BOOST_CHECK(request["anthropic-version"] == "2023-06-01");
            const auto id = body.at(claude ? "messages" : "input")[0]["content"][0]["text"].get<std::string>();
            BOOST_REQUIRE(id.starts_with("CAMO_"));
            if (!body.at("stream").get<bool>()) {
                upstream.reply(Json{{claude ? "content" : "output", Json::array({{{"text", id}}})}}.dump());
                continue;
            }
            std::string wire;
            auto event = [&](std::string type, Json data = Json::object()) {
                data["type"] = type;
                wire += "event: " + type + "\ndata: " + data.dump() + "\n\n";
            };
            for (const auto& text : {id.substr(0, 10), id.substr(10) + " C"}) {
                if (claude) event("content_block_delta", {{"index", 0}, {"delta", {{"type", "text_delta"}, {"text", text}}}});
                else event("response.output_text.delta", {{"output_index", 0}, {"delta", text}});
            }
            if (claude) event("content_block_stop", {{"index", 0}});
            else event("response.output_text.done", {{"output_index", 0}, {"text", id + " C"}});
            event(claude ? "message_stop" : "response.completed");
            upstream.reply(wire, 200, "text/event-stream");
        }
        for (auto& client : clients) {
            const auto result = receive(client);
            BOOST_REQUIRE_EQUAL(result.result_int(), 200u);
            const auto& data = result.body();
            BOOST_CHECK(data.find(secret) != std::string::npos);
            BOOST_CHECK(data.find("CAMO_") == std::string::npos);
            if (data.starts_with("event:")) {
                BOOST_CHECK(data.find("\"C\"") != std::string::npos);
                BOOST_CHECK(data.find("event: message_stop") != std::string::npos ||
                            data.find("event: response.completed") != std::string::npos);
            }
        }
        for (const std::string name : {"second", "local", "first"}) {
            auto client = send(prompt(), "/" + name + chat);
            Exchange upstream(listener);
            const auto path = name == "first" ? chat : "/" + name + "/chat/completions";
            const auto key = name == "first" ? first_key : (name == "second" ? "Bearer second-key" : "");
            upstream.complete(upstream.token(path, key));
            BOOST_CHECK_EQUAL(receive(client).result_int(), 200u);
        }
        BOOST_CHECK_EQUAL(local(send(prompt(), "/unknown" + chat)).result_int(), 404u);
        check_chat();
        check_stream(false);
        check_errors();
    }
};

} // namespace
