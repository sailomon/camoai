// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#define BOOST_TEST_MODULE CamoAI_Provider_Contracts
#include "proxy_process.hpp"

#include <boost/asio/ip/tcp.hpp>
#include <boost/beast/core.hpp>
#include <boost/beast/http.hpp>

#include <fstream>
#include <regex>
#include <string>
#include <utility>
#include <vector>

namespace {
namespace net = boost::asio;
namespace beast = boost::beast;
namespace http = beast::http;
using tcp = net::ip::tcp;
using Json = camo::Json;
using Request = http::request<http::string_body>;
using Response = http::response<http::string_body>;

std::string substitute(std::string value, const std::string& token) {
    for (std::size_t pos = 0; (pos = value.find("{{TOKEN", pos)) != std::string::npos;) {
        const auto end = value.find("}}", pos);
        if (end == std::string::npos) break;
        const auto spec = value.substr(pos + 7, end - pos - 7);
        std::string replacement = token;
        if (!spec.empty() && spec.front() == ':') {
            const auto second = spec.find(':', 1);
            const auto start = std::stoull(spec.substr(1, second == std::string::npos ? std::string::npos : second - 1));
            const auto finish = second == std::string::npos ? token.size()
                                                            : std::stoull(spec.substr(second + 1));
            replacement = token.substr(start, finish - start);
        }
        value.replace(pos, end + 2 - pos, replacement);
        pos += replacement.size();
    }
    return value;
}

void replace_tokens(Json& value, const std::string& token) {
    if (value.is_string()) {
        value = substitute(value.get_ref<const std::string&>(), token);
    } else if (value.is_structured()) {
        for (auto& child : value) replace_tokens(child, token);
    }
}

std::string find_token(const Json& value) {
    if (value.is_string()) {
        const auto& text = value.get_ref<const std::string&>();
        std::smatch match;
        if (std::regex_search(text, match, std::regex("CAMO_[A-Za-z0-9_]+"))) return match.str();
    } else if (value.is_structured()) {
        for (const auto& child : value) {
            if (auto found = find_token(child); !found.empty()) return found;
        }
    }
    return {};
}

struct Upstream {
    tcp::socket socket;
    Request request;
    Json body;
    explicit Upstream(tcp::acceptor& listener) : socket(test::accept(listener)) {
        test::ReadDeadline deadline(socket.native_handle());
        beast::flat_buffer buffer;
        http::read(socket, buffer, request);
        body = Json::parse(request.body());
    }
    void reply(const Json& payload, const char* type = "application/json", http::status status = http::status::ok) {
        Response response{status, 11};
        response.keep_alive(false);
        response.set(http::field::content_type, type);
        response.body() = payload.dump();
        response.prepare_payload();
        http::write(socket, response);
    }
    void reply_text(std::string body, const char* type) {
        Response response{http::status::ok, 11};
        response.keep_alive(false);
        response.set(http::field::content_type, type);
        response.body() = std::move(body);
        response.prepare_payload();
        http::write(socket, response);
    }
};

struct Fixture {
    net::io_context io;
    tcp::acceptor listener{io, {net::ip::address_v4::loopback(), 0}};
    test::ProxyProcess proxy;
    tcp::endpoint endpoint;

    Fixture(const Json& privacy = Json()) {
        const auto root = "http://127.0.0.1:" + std::to_string(listener.local_endpoint().port());
        Json config = {
            {"providers", {
                {"openai", {{"base_url", root + "/openai/v1"}, {"api_key_env", "FIRST_KEY"}}},
                {"anthropic", {{"base_url", root + "/anthropic/v1"}, {"api_key_env", "SECOND_KEY"}}},
                {"google", {{"base_url", root + "/google/v1beta"}, {"api_key_env", "FIRST_KEY"}}}
            }},
            {"default_provider", "openai"},
            {"responses", "openai"},
            {"messages", "anthropic"},
            {"gemini", "google"},
            {"mcp_servers", {{"tools", {{"base_url", root + "/tools"}, {"api_key_env", "FIRST_KEY"}}}}}
        };
        if (!privacy.is_null()) config["privacy"] = privacy;
        proxy.launch(config, root);
        endpoint = {net::ip::address_v4::loopback(), proxy.port()};
    }

    tcp::socket send(const std::string& path, const Json& body,
                     const std::vector<std::pair<std::string, std::string>>& headers = {}) {
        tcp::socket socket(io);
        socket.connect(endpoint);
        Request request{http::verb::post, path, 11};
        request.set(http::field::host, "localhost");
        request.set(http::field::content_type, "application/json");
        for (const auto& [name, value] : headers) request.set(name, value);
        request.body() = body.dump();
        request.prepare_payload();
        http::write(socket, request);
        return socket;
    }
};

Response receive(tcp::socket& socket) {
    test::ReadDeadline deadline(socket.native_handle());
    beast::flat_buffer buffer;
    Response response;
    http::read(socket, buffer, response);
    return response;
}

BOOST_AUTO_TEST_CASE(provider_forwarded_headers) {
    Fixture proxy;
    Json messages{{"model", "mock"}, {"max_tokens", 10},
                  {"messages", Json::array({{{"role", "user"}, {"content", "hello"}}})}};
    auto client = proxy.send("/v1/messages", messages,
                             {{"anthropic-version", "2030-01-01"}, {"anthropic-beta", "test-beta"},
                              {"X-Client-Secret", "leak"}, {"Cookie", "session=leak"}});
    Upstream upstream(proxy.listener);
    BOOST_CHECK_EQUAL(upstream.request["anthropic-version"], "2030-01-01");
    BOOST_CHECK_EQUAL(upstream.request["anthropic-beta"], "test-beta");
    BOOST_CHECK_EQUAL(upstream.request.count("X-Client-Secret"), 0u);
    BOOST_CHECK_EQUAL(upstream.request.count("Cookie"), 0u);
    upstream.reply(Json{{"content", Json::array({{{"type", "text"}, {"text", "ok"}}})}});
    BOOST_CHECK_EQUAL(receive(client).result_int(), 200u);
    Json mcp{{"jsonrpc", "2.0"}, {"id", 1}, {"method", "ping"}};
    client = proxy.send("/mcp/tools", mcp, {{"MCP-Protocol-Version", "2025-06-18"}});
    Upstream mcp_upstream(proxy.listener);
    BOOST_CHECK_EQUAL(mcp_upstream.request["MCP-Protocol-Version"], "2025-06-18");
    mcp_upstream.reply(Json{{"jsonrpc", "2.0"}, {"id", 1}, {"result", Json::object()}});
    BOOST_CHECK_EQUAL(receive(client).result_int(), 200u);
    auto invalid = proxy.send("/mcp/tools", mcp, {{"MCP-Protocol-Version", "bad"}});
    BOOST_CHECK_EQUAL(receive(invalid).result_int(), 400u);
    proxy.proxy.terminate_cleanly();
}

BOOST_AUTO_TEST_CASE(provider_contract_fixtures) {
    const auto path = std::string(CAMO_TEST_CONTRACTS_DIR) + "/provider_contracts.json";
    std::ifstream input(path);
    BOOST_REQUIRE_MESSAGE(input.good(), "Missing provider contract fixtures");
    const auto fixtures = Json::parse(input);
    const auto secret = fixtures.at("secret").get<std::string>();
    Fixture proxy;
    for (const auto& provider : fixtures.at("fixtures")) {
        for (const auto& contract : provider.at("cases")) {
            BOOST_TEST_CONTEXT(provider.at("name").dump() + " " + contract.at("mode").dump()) {
                const auto target = contract.value("path", provider.at("path").get<std::string>());
                const auto upstream_target = contract.value("upstream", provider.at("upstream").get<std::string>());
                auto client = proxy.send(target, contract.at("request"));
                Upstream upstream(proxy.listener);
                BOOST_CHECK_EQUAL(upstream.request.target(), upstream_target);
                BOOST_CHECK(upstream.request.body().find(secret) == std::string::npos);
                BOOST_CHECK(upstream.request.body().contains("CAMO_"));
                const auto token = find_token(upstream.body);
                BOOST_REQUIRE(!token.empty());

                auto expected = contract.at("response");
                replace_tokens(expected, token);
                if (contract.at("mode") == "sse")
                    upstream.reply_text(expected.get<std::string>(), "text/event-stream");
                else
                    upstream.reply(expected);

                const auto response = receive(client);
                BOOST_REQUIRE_EQUAL(response.result_int(), 200u);
                const auto restored = contract.value("restored", true);
                if (restored) {
                    BOOST_CHECK(response.body().contains(secret));
                    BOOST_CHECK(!response.body().contains("CAMO_"));
                } else {
                    BOOST_CHECK(!response.body().contains(secret));
                    BOOST_CHECK(response.body().contains("CAMO_"));
                }
            }
        }
    }
    proxy.proxy.terminate_cleanly();
}

BOOST_AUTO_TEST_CASE(mcp_request_and_result_edges) {
    Fixture proxy;
    Json embedded{{"jsonrpc", "2.0"}, {"id", 1}, {"method", "ping"},
                  {"params", {{"arguments", " {\"email\":\"alice@example.org\"}"}}}};
    auto client = proxy.send("/mcp/tools", embedded);
    Upstream embedded_upstream(proxy.listener);
    BOOST_CHECK(embedded_upstream.request.body().find("alice@example.org") == std::string::npos);
    BOOST_CHECK(embedded_upstream.request.body().contains("CAMO_"));
    embedded_upstream.reply(Json{{"jsonrpc", "2.0"}, {"id", 1}, {"result", Json::object()}});
    BOOST_CHECK_EQUAL(receive(client).result_int(), 200u);

    Json rich_result{{"jsonrpc", "2.0"}, {"id", 2}, {"method", "ping"}};
    client = proxy.send("/mcp/tools", rich_result);
    Upstream result_upstream(proxy.listener);
    result_upstream.reply(Json{
        {"jsonrpc", "2.0"}, {"id", 2},
        {"result", {
            {"record_id", "CUST-123456"},
            {"password", Json::array({"supersecret123", 123456789012345})},
            {"content", Json::array({{{"type", "image"}, {"data", "aGVsbG8="}}})},
            {"image", {{"type", "image"}, {"data", "aGVsbG8="}}}
        }}
    });
    auto response = receive(client);
    BOOST_REQUIRE_EQUAL(response.result_int(), 200u);
    BOOST_CHECK(!response.body().contains("CUST-123456"));
    BOOST_CHECK(!response.body().contains("supersecret123"));
    BOOST_CHECK(!response.body().contains("123456789012345"));
    BOOST_CHECK(response.body().contains("CAMO_"));

    Json unknown_method{{"jsonrpc", "2.0"}, {"id", 3}, {"method", "tools/unused"}};
    auto unknown_client = proxy.send("/mcp/tools", unknown_method);
    BOOST_CHECK_EQUAL(receive(unknown_client).result_int(), 400u);
    Json notification_with_id{{"jsonrpc", "2.0"}, {"id", 4}, {"method", "notifications/initialized"}};
    auto notification_client = proxy.send("/mcp/tools", notification_with_id);
    BOOST_CHECK_EQUAL(receive(notification_client).result_int(), 400u);
    Json invalid_call{{"jsonrpc", "2.0"}, {"id", 5}, {"method", "tools/call"},
                      {"params", {{"name", 5}}}};
    auto call_client = proxy.send("/mcp/tools", invalid_call);
    BOOST_CHECK_EQUAL(receive(call_client).result_int(), 400u);
    Json broken_embedded{{"jsonrpc", "2.0"}, {"id", 6}, {"method", "ping"},
                         {"params", {{"arguments", "{broken"}}}};
    auto broken_client = proxy.send("/mcp/tools", broken_embedded);
    BOOST_CHECK_EQUAL(receive(broken_client).result_int(), 400u);
    proxy.proxy.terminate_cleanly();
}

BOOST_AUTO_TEST_CASE(mcp_privacy_reject_edges) {
    Fixture proxy(Json{{"unknown_fields", "reject"}, {"media", "reject"}});
    Json unknown_field{{"jsonrpc", "2.0"}, {"id", 1}, {"method", "ping"},
                       {"params", {{"bogus", "x"}}}};
    auto unknown_client = proxy.send("/mcp/tools", unknown_field);
    BOOST_CHECK_EQUAL(receive(unknown_client).result_int(), 400u);

    Json media_request{{"jsonrpc", "2.0"}, {"id", 2}, {"method", "ping"},
                       {"params", {{"image", {{"type", "image"}, {"data", "AAAA"}}}}}};
    auto media_client = proxy.send("/mcp/tools", media_request);
    BOOST_CHECK_EQUAL(receive(media_client).result_int(), 400u);

    Json ping{{"jsonrpc", "2.0"}, {"id", 3}, {"method", "ping"}};
    auto client = proxy.send("/mcp/tools", ping);
    Upstream upstream(proxy.listener);
    upstream.reply(Json{{"jsonrpc", "2.0"}, {"id", 3},
                        {"result", {{"image", {{"type", "image"}, {"data", "aGVsbG8="}}}}}});
    BOOST_CHECK_EQUAL(receive(client).result_int(), 502u);
    proxy.proxy.terminate_cleanly();
}

} // namespace
