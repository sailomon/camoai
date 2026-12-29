// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "integration_fixture.hpp"
#include "core/credential_fingerprint.hpp"

#include <boost/beast/websocket.hpp>

#include <set>

BOOST_AUTO_TEST_SUITE(integration)

namespace {

struct GatewayContext {
    net::io_context io;
    tcp::acceptor listener{io, {net::ip::address_v4::loopback(), 0}};
    test::ProxyProcess proxy;
    tcp::endpoint endpoint;

    std::string root() const {
        return "http://127.0.0.1:" + std::to_string(listener.local_endpoint().port());
    }

    void launch(const Json& config) {
        proxy.launch(config, root());
        endpoint = {net::ip::address_v4::loopback(), proxy.port()};
    }

    tcp::socket send(Json body, std::string path, std::vector<std::pair<std::string, std::string>> headers = {},
                     http::verb method = http::verb::post) {
        tcp::socket socket(io);
        socket.connect(endpoint);
        Request request{method, path, 11};
        request.set(http::field::host, "127.0.0.1:" + std::to_string(endpoint.port()));
        request.set(http::field::content_type, "application/json");
        for (const auto& [name, value] : headers) request.insert(name, value);
        if (!body.is_null()) request.body() = body.dump();
        request.prepare_payload();
        http::write(socket, request);
        return socket;
    }
};

Json provider_config(const GatewayContext& ctx) {
    return {
        {"disabled", Json::array({"aws"})},
        {"patterns", {{"customer", "CUST-[0-9]{6}"}, {"domain", "intranet[.]corp[.]example"}}},
        {"server", {{"workers", 4}, {"max_concurrent_requests", 4}, {"max_connections", 16},
                    {"upstream_timeout_seconds", 5}, {"client_timeout_seconds", 5}}},
        {"default_provider", "mock"},
        {"providers", {{"mock", {{"base_url", ctx.root() + "/v1"}, {"api_key_env", "FIRST_KEY"}, {"auth", "bearer"}}}}}
    };
}

void expect_error(const Response& response, unsigned status, const std::string& code) {
    BOOST_REQUIRE_EQUAL(response.result_int(), status);
    BOOST_CHECK(Json::parse(response.body()).at("error").at("code") == code);
}

void complete_ok(GatewayContext& ctx, tcp::socket& client) {
    Exchange provider(ctx.listener);
    const auto id = provider.token();
    provider.complete(id);
    BOOST_REQUIRE_EQUAL(receive(client).result_int(), 200u);
}

Json admin_get(GatewayContext& ctx, const std::string& path) {
    auto socket = ctx.send(Json{}, path, {{"Authorization", "Bearer admin-key"}}, http::verb::get);
    const auto response = receive(socket);
    BOOST_REQUIRE_EQUAL(response.result_int(), 200u);
    return Json::parse(response.body());
}

void wait_for_reloads(GatewayContext& ctx, unsigned expected) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(120);
    for (;;) {
        const auto reloads = admin_get(ctx, "/stats").at("reloads").get<unsigned>();
        if (reloads == expected) return;
        BOOST_REQUIRE_MESSAGE(std::chrono::steady_clock::now() < deadline,
                              "Timed out waiting for configuration reload");
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
}

tcp::socket send_busy_until_admitted(GatewayContext& ctx, const Json& body) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(120);
    for (;;) {
        BOOST_REQUIRE_MESSAGE(std::chrono::steady_clock::now() < deadline,
                              "Gateway concurrency slot was not released");
        auto socket = ctx.send(body, chat, {{"x-api-key", "busy-key"}});
        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
            deadline - std::chrono::steady_clock::now()).count();
        pollfd pending[2]{{ctx.listener.native_handle(), POLLIN, 0},
                          {socket.native_handle(), POLLIN, 0}};
        const int ready = remaining > 0 ? ::poll(pending, 2, static_cast<int>(remaining)) : 0;
        if (ready > 0 && (pending[0].revents & POLLIN)) return socket;
        if (ready > 0 && (pending[1].revents & POLLIN)) {
            expect_error(receive(socket), 503, "overloaded");
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
            continue;
        }
        BOOST_REQUIRE_MESSAGE(ready > 0, "Gateway did not respond");
    }
}

void busy_request_until_released(GatewayContext& ctx) {
    auto socket = send_busy_until_admitted(ctx, prompt());
    Exchange provider(ctx.listener);
    const auto id = provider.token();
    provider.complete(id);
    BOOST_REQUIRE_EQUAL(receive(socket).result_int(), 200u);
}

} // namespace

BOOST_AUTO_TEST_CASE(gateway_auth_scopes_and_management) {
    GatewayContext ctx;
    auto config = provider_config(ctx);
    config["project_rules"] = {{"demo", {{"demo_id", "DEMO-[0-9]+"}}}};
    config["application_rules"] = {{"ide", {{"app_id", "APP-[0-9]+"}}}};
    config["gateway"] = {{"credentials", {
        {"open", {{"api_key_env", "CAMOAI_INSTALL_KEY"}}},
        {"scoped", {{"api_key_env", "CAMOAI_INSTALL_OTHER_KEY"},
                    {"projects", Json::array({"demo"})},
                    {"applications", Json::array({"ide"})}}}
    }}};
    config["management"] = {{"enabled", true}};
    ctx.launch(config);

    for (const auto& header : std::vector<std::pair<std::string, std::string>>{
             {"Authorization", "Bearer install-key"}, {"x-api-key", "install-key"}, {"x-goog-api-key", "install-key"}}) {
        auto client = ctx.send(prompt(), chat, {header});
        Exchange provider(ctx.listener);
        const auto id = provider.token();
        provider.complete(id);
        BOOST_REQUIRE_EQUAL(receive(client).result_int(), 200u);
    }

    for (const auto& headers : std::vector<std::vector<std::pair<std::string, std::string>>>{
             {},
             {{"Authorization", "Bearer wrong-key"}},
             {{"Authorization", "Basic install-key"}},
             {{"Authorization", "Bearer install-key"}, {"Authorization", "Bearer install-key"}},
             {{"Authorization", "Bearer install-key"}, {"x-api-key", "install-key"}},
             {{"x-api-key", "install-key"}, {"x-goog-api-key", "install-key"}}}) {
        auto client = ctx.send(prompt(), chat, headers);
        expect_error(receive(client), 401, "authentication_failed");
    }
    pollfd untouched{ctx.listener.native_handle(), POLLIN, 0};
    BOOST_CHECK_EQUAL(::poll(&untouched, 1, 50), 0);

    expect_error(receive(ctx.send(prompt(), chat, {{"x-api-key", "other-key"}})), 403, "gateway_scope_denied");
    expect_error(receive(ctx.send(prompt(), "/projects/demo" + chat, {{"x-api-key", "other-key"}})),
                 403, "gateway_scope_denied");
    expect_error(receive(ctx.send(prompt(), "/apps/ide" + chat, {{"x-api-key", "other-key"}})),
                 403, "gateway_scope_denied");
    auto scoped = ctx.send(prompt(), "/projects/demo/apps/ide" + chat, {{"x-api-key", "other-key"}});
    Exchange provider(ctx.listener);
    BOOST_CHECK(provider.request.target() == chat);
    const auto id = provider.token();
    provider.complete(id);
    BOOST_CHECK_EQUAL(receive(scoped).result_int(), 200u);

    expect_error(receive(ctx.send(Json{}, "/stats", {{"Authorization", "Bearer install-key"}}, http::verb::get)),
                 401, "authentication_failed");
    expect_error(receive(ctx.send(Json{}, "/stats", {}, http::verb::get)), 401, "authentication_failed");
    BOOST_CHECK(admin_get(ctx, "/stats").contains("reloads"));
    BOOST_CHECK_EQUAL(receive(ctx.send(Json{}, "/healthz", {}, http::verb::get)).result_int(), 200u);

    std::set<std::string> recorded;
    const auto recorded_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(120);
    for (;;) {
        const auto audit = admin_get(ctx, "/audit");
        for (const auto& event : audit.at("events")) {
            if (!event.contains("gateway_credential")) continue;
            recorded.insert(event.at("gateway_credential").get<std::string>());
        }
        if (recorded.size() >= 2) break;
        if (std::chrono::steady_clock::now() >= recorded_deadline) break;
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    BOOST_REQUIRE_EQUAL(recorded.size(), 2u);
    BOOST_CHECK(!recorded.contains("open"));
    BOOST_CHECK(!recorded.contains("scoped"));
    for (const auto& fingerprint : recorded) {
        BOOST_REQUIRE_EQUAL(fingerprint.size(), 64u);
        BOOST_CHECK(fingerprint.find_first_not_of("0123456789abcdef") == std::string::npos);
    }
}

BOOST_AUTO_TEST_CASE(gateway_credential_fingerprint_uses_configured_key) {
    GatewayContext ctx;
    auto config = provider_config(ctx);
    config["gateway"] = {{"credentials", {{"open", {{"api_key_env", "CAMOAI_INSTALL_KEY"}}}}}};
    config["management"] = {{"enabled", true}};
    config["pseudonyms"] = {{"key_env", "TEST_PSEUDONYM_KEY"}};
    ctx.launch(config);

    auto client = ctx.send(prompt(), chat, {{"x-api-key", "install-key"}});
    Exchange provider(ctx.listener);
    provider.reply(R"({"choices":[{"message":{"role":"assistant","content":"plain"}}]})");
    BOOST_REQUIRE_EQUAL(receive(client).result_int(), 200u);

    const auto key = camo::parse_pseudonym_key(std::string(64, 'a'));
    const auto expected = camo::gateway_credential_fingerprint("open", key);
    bool recorded = false;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(120);
    for (;;) {
        const auto audit = admin_get(ctx, "/audit");
        for (const auto& event : audit.at("events"))
            recorded |= event.value("gateway_credential", "") == expected;
        if (recorded || std::chrono::steady_clock::now() >= deadline) break;
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    BOOST_CHECK(recorded);
}

BOOST_AUTO_TEST_CASE(gateway_credential_fingerprint_uses_ephemeral_key) {
    GatewayContext ctx;
    auto config = provider_config(ctx);
    config["gateway"] = {{"credentials", {{"open", {{"api_key_env", "CAMOAI_INSTALL_KEY"}}}}}};
    config["management"] = {{"enabled", true}};
    config["pseudonyms"] = {{"enabled", false}};

    const auto configured_key = camo::parse_pseudonym_key(std::string(64, 'a'));
    const auto configured = camo::gateway_credential_fingerprint("open", configured_key);
    auto send_one = [&] {
        auto client = ctx.send(prompt(), chat, {{"x-api-key", "install-key"}});
        Exchange provider(ctx.listener);
        provider.reply(R"({"choices":[{"message":{"role":"assistant","content":"plain"}}]})");
        BOOST_REQUIRE_EQUAL(receive(client).result_int(), 200u);
    };
    auto collect = [&](std::size_t expected) {
        std::set<std::string> recorded;
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(120);
        for (;;) {
            recorded.clear();
            std::size_t events = 0;
            const auto audit = admin_get(ctx, "/audit");
            for (const auto& event : audit.at("events")) {
                if (!event.contains("gateway_credential")) continue;
                ++events;
                recorded.insert(event.at("gateway_credential").get<std::string>());
            }
            if (events >= expected) return recorded;
            BOOST_REQUIRE_MESSAGE(std::chrono::steady_clock::now() < deadline,
                                  "Timed out waiting for gateway credential fingerprints");
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
    };
    auto check_fingerprint = [&](const std::string& fingerprint) {
        BOOST_CHECK_EQUAL(fingerprint.size(), 64u);
        BOOST_CHECK(fingerprint.find_first_not_of("0123456789abcdef") == std::string::npos);
        BOOST_CHECK(fingerprint != configured);
        BOOST_CHECK(fingerprint != "open");
    };

    ctx.launch(config);
    send_one();
    send_one();
    const auto first = collect(2);
    BOOST_REQUIRE_EQUAL(first.size(), 1u);
    const auto first_fingerprint = *first.begin();
    check_fingerprint(first_fingerprint);

    ctx.proxy.reload(config);
    wait_for_reloads(ctx, 1);
    send_one();
    const auto reloaded = collect(3);
    BOOST_REQUIRE_EQUAL(reloaded.size(), 1u);
    BOOST_CHECK_EQUAL(*reloaded.begin(), first_fingerprint);

    ctx.proxy.terminate_cleanly();
    ctx.launch(config);
    send_one();
    send_one();
    const auto restarted = collect(2);
    BOOST_REQUIRE_EQUAL(restarted.size(), 1u);
    const auto restarted_fingerprint = *restarted.begin();
    check_fingerprint(restarted_fingerprint);
    BOOST_CHECK(restarted_fingerprint != first_fingerprint);
}

BOOST_AUTO_TEST_CASE(gateway_rotation_and_reload) {
    GatewayContext ctx;
    auto config = provider_config(ctx);
    config["gateway"] = {{"credentials", {{"laptop", {
        {"api_key_env", "CAMOAI_INSTALL_KEY"}, {"previous_api_key_env", "CAMOAI_INSTALL_PREVIOUS_KEY"}}}}}};
    config["management"] = {{"enabled", true}};
    ctx.launch(config);

    auto previous = ctx.send(prompt(), chat, {{"x-api-key", "previous-key"}});
    complete_ok(ctx, previous);

    auto rotated = config;
    rotated["gateway"] = {{"credentials", {{"laptop", {{"api_key_env", "CAMOAI_INSTALL_ROTATED_KEY"}}}}}};
    ctx.proxy.reload(rotated);
    wait_for_reloads(ctx, 1);

    expect_error(receive(ctx.send(prompt(), chat, {{"x-api-key", "install-key"}})),
                 401, "authentication_failed");
    expect_error(receive(ctx.send(prompt(), chat, {{"x-api-key", "previous-key"}})),
                 401, "authentication_failed");
    auto active = ctx.send(prompt(), chat, {{"x-api-key", "rotated-key"}});
    complete_ok(ctx, active);

    auto disabled = rotated;
    disabled["gateway"] = {{"credentials", Json::object()}};
    ctx.proxy.reload(disabled);
    wait_for_reloads(ctx, 2);
    auto unauthenticated = ctx.send(prompt(), chat);
    complete_ok(ctx, unauthenticated);
}

BOOST_AUTO_TEST_CASE(gateway_limits_and_leases) {
    GatewayContext ctx;
    auto config = provider_config(ctx);
    config["gateway"] = {{"credentials", {
        {"rate", {{"api_key_env", "CAMOAI_INSTALL_LIMITED_KEY"}, {"requests_per_minute", 1}}},
        {"busy", {{"api_key_env", "CAMOAI_INSTALL_BUSY_KEY"}, {"max_concurrent_requests", 1}}}
    }}};
    ctx.launch(config);

    auto first = ctx.send(prompt(), chat, {{"x-api-key", "limited-key"}});
    complete_ok(ctx, first);
    expect_error(receive(ctx.send(prompt(), chat, {{"x-api-key", "limited-key"}})), 429, "rate_limited");

    auto held = send_busy_until_admitted(ctx, prompt());
    Exchange provider(ctx.listener);
    const auto id = provider.token();
    expect_error(receive(ctx.send(prompt(), chat, {{"x-api-key", "busy-key"}})), 503, "overloaded");
    provider.complete(id);
    BOOST_REQUIRE_EQUAL(receive(held).result_int(), 200u);
    busy_request_until_released(ctx);

    auto streaming = send_busy_until_admitted(ctx, prompt("mock", true));
    Exchange stream_provider(ctx.listener);
    const auto stream_id = stream_provider.token();
    const std::string headers = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nConnection: close\r\n\r\n";
    stream_provider.write(headers + Fixture::frame("Result: " + stream_id.substr(0, 15)));
    beast::flat_buffer buffer;
    http::response_parser<http::string_body> parser;
    test::ReadDeadline read_deadline(streaming.native_handle());
    while (!parser.is_done() && parser.get().body().find("\n\n") == std::string::npos)
        http::read_some(streaming, buffer, parser);
    BOOST_REQUIRE_EQUAL(parser.get().result_int(), 200u);
    expect_error(receive(ctx.send(prompt(), chat, {{"x-api-key", "busy-key"}})), 503, "overloaded");
    const auto next = Fixture::frame(stream_id.substr(15) + "!");
    stream_provider.write(next.substr(0, 9));
    stream_provider.write(next.substr(9) + Fixture::frame("", "stop") +
                          "data: {\"choices\":[],\"usage\":{\"total_tokens\":12}}\n\ndata: [DONE]\n\n");
    http::read(streaming, buffer, parser);
    BOOST_CHECK(parser.get().body().ends_with("data: [DONE]\n\n"));
    busy_request_until_released(ctx);
}

BOOST_AUTO_TEST_CASE(gateway_websocket_and_background_jobs) {
    {
        GatewayContext ctx;
        auto config = provider_config(ctx);
        config["responses"] = "mock";
        config["gateway"] = {{"credentials", {
            {"busy", {{"api_key_env", "CAMOAI_INSTALL_BUSY_KEY"}, {"max_concurrent_requests", 1}}}
        }}};
        ctx.launch(config);

        auto rejected = ctx.send(Json{}, "/v1/responses", {
            {"Upgrade", "websocket"}, {"Connection", "Upgrade"},
            {"Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ=="}, {"Sec-WebSocket-Version", "13"}}, http::verb::get);
        expect_error(receive(rejected), 401, "authentication_failed");

        beast::websocket::stream<tcp::socket> socket(ctx.io);
        socket.set_option(beast::websocket::stream_base::decorator([](beast::websocket::request_type& request) {
            request.set(http::field::authorization, "Bearer busy-key");
        }));
        socket.next_layer().connect(ctx.endpoint);
        socket.handshake("localhost", "/v1/responses");
        expect_error(receive(ctx.send(prompt(), chat, {{"x-api-key", "busy-key"}})), 503, "overloaded");
        socket.next_layer().close();
        busy_request_until_released(ctx);
    }
    {
        GatewayContext ctx;
        auto config = provider_config(ctx);
        config["responses"] = "mock";
        config["jobs"] = {{"enabled", true}, {"capacity", 1}, {"ttl_seconds", 5}};
        config["project_rules"] = {{"demo", {{"demo_id", "DEMO-[0-9]+"}}}};
        config["pseudonyms"] = {{"key_env", "TEST_PSEUDONYM_KEY"}};
        config["gateway"] = {{"credentials", {
            {"laptop", {{"api_key_env", "CAMOAI_INSTALL_KEY"}, {"projects", Json::array({"demo"})}}},
            {"other", {{"api_key_env", "CAMOAI_INSTALL_OTHER_KEY"}, {"projects", Json::array({"demo"})}}}
        }}};
        config["management"] = {{"enabled", true}};
        ctx.launch(config);

        const std::string route = "/projects/demo/v1/responses";
        Json body{{"background", true}, {"model", "mock"}, {"input", "hello"}};
        auto start = ctx.send(body, route, {{"x-api-key", "install-key"}});
        Exchange provider(ctx.listener);
        provider.reply(R"({"id":"resp_abc","status":"queued"})");
        const auto response = receive(start);
        BOOST_REQUIRE_EQUAL(response.result_int(), 200u);
        const auto ticket = Json::parse(response.body()).at("id").get<std::string>();
        BOOST_REQUIRE(ticket.starts_with("job_"));

        expect_error(receive(ctx.send(Json{}, route + "/" + ticket,
                                      {{"x-api-key", "other-key"}}, http::verb::get)), 404, "not_found");
        expect_error(receive(ctx.send(Json{}, route + "/" + ticket, {}, http::verb::get)),
                     401, "authentication_failed");
        auto poll = ctx.send(Json{}, route + "/" + ticket, {{"x-api-key", "install-key"}}, http::verb::get);
        Exchange result(ctx.listener, http::verb::get);
        BOOST_CHECK(result.request.target() == "/v1/responses/resp_abc");
        result.reply(R"({"id":"resp_abc","status":"completed"})");
        BOOST_CHECK_EQUAL(receive(poll).result_int(), 200u);

        const auto key = camo::parse_pseudonym_key(std::string(64, 'a'));
        const auto laptop_fp = camo::gateway_credential_fingerprint("laptop", key);
        const auto other_fp = camo::gateway_credential_fingerprint("other", key);
        BOOST_REQUIRE_NE(laptop_fp, other_fp);
        std::set<std::string> recorded;
        Json audit;
        const auto recorded_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(120);
        for (;;) {
            audit = admin_get(ctx, "/audit");
            recorded.clear();
            for (const auto& event : audit.at("events")) {
                if (!event.contains("gateway_credential")) continue;
                recorded.insert(event.at("gateway_credential").get<std::string>());
            }
            if (recorded.contains(laptop_fp) && recorded.contains(other_fp)) break;
            BOOST_REQUIRE_MESSAGE(std::chrono::steady_clock::now() < recorded_deadline,
                                  "Timed out waiting for both gateway credential fingerprints");
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        BOOST_CHECK_EQUAL(recorded.size(), 2u);
        BOOST_CHECK(recorded == (std::set<std::string>{laptop_fp, other_fp}));
        BOOST_CHECK(!recorded.contains("laptop"));
        BOOST_CHECK(!recorded.contains("other"));
        for (const auto& fingerprint : recorded) {
            BOOST_REQUIRE_EQUAL(fingerprint.size(), 64u);
            BOOST_CHECK(fingerprint.find_first_not_of("0123456789abcdef") == std::string::npos);
        }
        bool saw_laptop = false;
        bool saw_other = false;
        for (const auto& event : audit.at("events")) {
            if (!event.contains("gateway_credential")) continue;
            const auto& fingerprint = event.at("gateway_credential").get<std::string>();
            if (fingerprint == laptop_fp) {
                saw_laptop = true;
                BOOST_CHECK_EQUAL(event.at("status"), 200u);
                BOOST_CHECK(!event.contains("error_code"));
            } else if (fingerprint == other_fp) {
                saw_other = true;
                BOOST_CHECK_EQUAL(event.at("status"), 404u);
                BOOST_CHECK_EQUAL(event.at("error_code"), "not_found");
            } else {
                BOOST_ERROR("Unexpected gateway credential fingerprint");
            }
        }
        BOOST_CHECK(saw_laptop);
        BOOST_CHECK(saw_other);
    }
}

BOOST_AUTO_TEST_SUITE_END()
