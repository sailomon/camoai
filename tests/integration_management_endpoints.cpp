// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "integration_fixture.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <initializer_list>
#include <set>
#include <thread>

namespace {

struct InvalidConfig {
    const char* json;
    const char* expected_error;
};

void expect_invalid_settings(std::initializer_list<InvalidConfig> configs) {
    for (const auto& entry : configs) {
        BOOST_TEST_CONTEXT(entry.json) {
            test::ProxyProcess process;
            process.launch(Json::parse(entry.json), "http://127.0.0.1:1");
            process.expect_failure(entry.expected_error);
        }
    }
}

} // namespace

BOOST_AUTO_TEST_SUITE(integration)
BOOST_FIXTURE_TEST_CASE(management_endpoints, Fixture) {
    Json config = {{"management", {{"enabled", true}, {"buffer_size", 2}, {"max_streams", 2},
                                   {"retention_minutes", 1}, {"api_key_env", "CAMOAI_ADMIN_KEY"}}},
                   {"server", {{"workers", 1}, {"max_connections", 4}}}, {"cache", {{"min_fragment_bytes", 0}}}};
    proxy.launch(config, "http://127.0.0.1:" + std::to_string(listener.local_endpoint().port()));
    endpoint = {net::ip::address_v4::loopback(), proxy.port()};
    auto get = [&](std::string target, std::string auth = "Bearer admin-key") {
        tcp::socket socket(io);
        socket.connect(endpoint);
        Request request{http::verb::get, target, 11};
        request.set(http::field::host, "localhost");
        if (!auth.empty()) request.set(http::field::authorization, auth);
        http::write(socket, request);
        return socket;
    };
    for (auto path : {"/logs","/audit","/traces","/logs/stream","/audit/stream","/traces/stream","/version","/stats"}) {
        BOOST_CHECK_EQUAL(local(get(path, "")).result_int(), 401u);
        BOOST_CHECK_EQUAL(local(get(path, "Bearer other-key")).result_int(), 401u);
    }
    for (auto path : {"/logs?limit=0","/audit?limit=1001","/logs?since=x","/logs?bad",
                      "/audit?level=info","/stats?q=x","/logs?limit=1&limit=2",
                      "/traces?limit=0","/traces?request_id=a&request_id=b","/traces?provider=default"})
        BOOST_CHECK_EQUAL(local(get(path)).result_int(), 400u);
    auto json = [&](std::string path) {
        auto response = local(get(path));
        BOOST_REQUIRE_EQUAL(response.result_int(), 200u);
        for (auto value : {secret, first_key, std::string("admin-key"), std::string("CAMO_")})
            BOOST_CHECK(response.body().find(value) == std::string::npos);
        return Json::parse(response.body());
    };
    BOOST_CHECK(json("/version").at("name") == "CamoAI");
    BOOST_CHECK(json("/logs").at("events").empty());
    auto logs = get("/logs/stream?level=info");
    auto audit = get("/audit/stream?decision=redacted");
    BOOST_CHECK_EQUAL(local(get("/audit/stream")).result_int(), 503u);
    const auto stats_before = json("/stats");
    BOOST_CHECK_EQUAL(stats_before.at("streams"), 2);
    for (int i = 0; i < 2; ++i) {
        auto body = prompt();
        body["messages"][1]["content"] = "AKIA0000000000000000";
        auto socket = send(body);
        Exchange upstream(listener);
        upstream.complete("safe");
        BOOST_REQUIRE_EQUAL(receive(socket).result_int(), 200u);
    }
    const auto stats_after = json("/stats");
    const auto completed_delta = stats_after.at("completed").get<std::uint64_t>() -
                                stats_before.at("completed").get<std::uint64_t>();
    const auto masked_delta = stats_after.at("masked").get<std::uint64_t>() -
                              stats_before.at("masked").get<std::uint64_t>();
    const auto redacted_delta = stats_after.at("redacted").get<std::uint64_t>() -
                                stats_before.at("redacted").get<std::uint64_t>();
    BOOST_CHECK_GE(completed_delta, 2u);
    BOOST_CHECK_GT(masked_delta, 0u);
    BOOST_CHECK_GT(redacted_delta, 0u);
    for (auto* socket : {&logs, &audit}) {
        beast::flat_buffer buffer;
        http::response_parser<http::string_body> parser;
        test::ReadDeadline read_deadline(socket->native_handle());
        const auto& bytes = parser.get().body();
        std::size_t offset, end;
        do {
            http::read_some(*socket,buffer,parser);
            offset = bytes.find("data: ");
            end = bytes.find("\n\n",offset);
        } while (!parser.is_done() && end == std::string::npos);
        BOOST_REQUIRE(end != std::string::npos);
        BOOST_CHECK(parser.get()[http::field::content_type].starts_with("text/event-stream"));
        const auto data = Json::parse(bytes.substr(offset+6,end-offset-6));
        BOOST_CHECK(data.at(socket == &logs ? "level" : "decision") == (socket == &logs ? "info" : "redacted"));
        for (auto value : {secret, first_key, std::string("admin-key"), std::string("CAMO_")})
            BOOST_CHECK(!data.dump().contains(value));
    }
    BOOST_CHECK(json("/audit?since=9999999999999").at("events").empty());
    auto events = json("/audit?provider=default&since=0&limit=1").at("events");
    BOOST_REQUIRE_EQUAL(events.size(), 1u);
    const auto request_id = events[0].at("request_id").get<std::string>();
    BOOST_CHECK(!request_id.empty());
    const auto audit_ids = json("/audit?provider=default&since=0&limit=100").at("events");
    BOOST_REQUIRE_GE(audit_ids.size(), 2u);
    std::set<std::string> seen_audit_ids;
    for (const auto& entry : audit_ids) {
        const auto id = entry.at("request_id").get<std::string>();
        BOOST_CHECK(!id.empty());
        BOOST_CHECK(seen_audit_ids.insert(id).second);
    }
    BOOST_CHECK(seen_audit_ids.contains(request_id));
    BOOST_CHECK(events[0].at("rules").at("total") == default_builtin_count());
    BOOST_CHECK(!events[0].contains("error_code"));
    BOOST_CHECK_GE(events[0].at("cache_hits").get<std::uint64_t>(), 1u);
    const auto& detections = events[0].at("detections");
    BOOST_CHECK_GT(detections.at("email").get<std::uint64_t>(), 0u);
    BOOST_CHECK_GT(detections.at("aws").get<std::uint64_t>(), 0u);
    const auto& actions = events[0].at("actions");
    BOOST_CHECK_GT(actions.at("masked").get<std::uint64_t>(), 0u);
    BOOST_CHECK_GT(actions.at("redacted").get<std::uint64_t>(), 0u);
    const auto log_entries = json("/logs").at("events");
    BOOST_REQUIRE_GE(log_entries.size(), 1u);
    std::set<std::string> seen_log_ids;
    for (const auto& entry : log_entries) {
        const auto id = entry.at("request_id").get<std::string>();
        BOOST_CHECK(!id.empty());
        BOOST_CHECK(seen_log_ids.insert(id).second);
    }
    const auto oldest_log_id = log_entries.front().at("request_id").get<std::string>();
    BOOST_CHECK_EQUAL(json("/logs?component=proxy&request_id=" + oldest_log_id).at("events").size(), 1);
    BOOST_CHECK_EQUAL(local(send(Json::object())).result_int(), 400u);
    BOOST_CHECK(json("/logs?request_id=" + oldest_log_id).at("events").empty());
    const auto failed_logs = json("/logs?level=warn").at("events");
    BOOST_REQUIRE(!failed_logs.empty());
    const auto failed_log_id = failed_logs[0].at("request_id").get<std::string>();
    BOOST_CHECK(!failed_log_id.empty());
    BOOST_CHECK(!seen_log_ids.contains(failed_log_id));
    BOOST_CHECK(json("/audit?decision=failed").at("events").size() == 1);
    BOOST_CHECK(json("/stats").at("failed") == 1);
    BOOST_CHECK(json("/stats").at("uptime_seconds").get<long long>() >= 0);
    const auto audit_first = json("/audit?limit=1&page=1&since=0");
    const auto audit_page = json("/audit?limit=1&page=2&since=0");
    BOOST_CHECK(audit_first.at("total") >= 2);
    BOOST_CHECK_EQUAL(audit_first.at("pages"), audit_first.at("total"));
    BOOST_CHECK_EQUAL(audit_first.at("events").size(), 1u);
    BOOST_CHECK_EQUAL(audit_first.at("has_more"), true);
    BOOST_CHECK_EQUAL(audit_page.at("total"), audit_first.at("total"));
    BOOST_CHECK_EQUAL(audit_page.at("events").size(), 1u);
    BOOST_CHECK(audit_page.at("events")[0].at("request_id") != audit_first.at("events")[0].at("request_id"));
    BOOST_CHECK(audit_page.at("facets").contains("provider"));
    BOOST_CHECK_EQUAL(json("/audit?limit=1&page=1&decision=redacted").at("total"),
                      json("/audit?decision=redacted").at("events").size());
    const auto trace_list = json("/traces");
    const auto& trace_events = trace_list.at("events");
    BOOST_REQUIRE(!trace_events.empty());
    BOOST_CHECK_EQUAL(json("/stats").at("traces"), trace_events.size());
    for (const auto& event : trace_events) {
        BOOST_CHECK(!event.at("request_id").get<std::string>().empty());
        BOOST_CHECK(event.contains("timestamp"));
        BOOST_CHECK(event.contains("provider"));
        BOOST_CHECK(event.contains("protocol"));
        BOOST_CHECK(event.contains("transport"));
        BOOST_CHECK(event.contains("mode"));
        BOOST_CHECK(event.contains("decision"));
        BOOST_CHECK(event.contains("rules"));
        BOOST_CHECK(event.contains("cache"));
        BOOST_CHECK(event.contains("restore"));
        BOOST_CHECK(event.contains("stages"));
        BOOST_CHECK(!event.contains("prompt"));
        BOOST_CHECK(!event.contains("messages"));
        BOOST_CHECK(!event.contains("response"));
        for (auto value : {secret, first_key, std::string("admin-key"), std::string("CAMO_")})
            BOOST_CHECK(!event.dump().contains(value));
    }
    const auto trace_id = trace_events.back().at("request_id").get<std::string>();
    const auto filtered = json("/traces?request_id=" + trace_id);
    BOOST_CHECK_EQUAL(filtered.at("total"), 1);
    BOOST_CHECK_EQUAL(filtered.at("events").at(0).at("request_id"), trace_id);
    BOOST_CHECK(json("/traces?request_id=missing").at("events").empty());
    BOOST_CHECK(json("/traces?limit=1&page=1").at("events").size() <= 1u);
    BOOST_CHECK_EQUAL(json("/traces?limit=1&page=1").at("pages"), trace_events.size());
}

BOOST_FIXTURE_TEST_CASE(trace_stream_event, Fixture) {
    const auto root = "http://127.0.0.1:" + std::to_string(listener.local_endpoint().port());
    Json config = {{"management", {{"enabled", true}, {"api_key_env", "CAMOAI_ADMIN_KEY"}, {"max_streams", 2}}},
                   {"disabled", {"aws"}},
                   {"patterns", {{"customer", "CUST-[0-9]{6}"}}},
                   {"server", {{"workers", 1}, {"max_connections", 8}, {"max_request_bytes", 1024}}}};
    proxy.launch(config, root);
    endpoint = {net::ip::address_v4::loopback(), proxy.port()};
    tcp::socket stream(io);
    stream.connect(endpoint);
    Request stream_request{http::verb::get, "/traces/stream?limit=10", 11};
    stream_request.set(http::field::host, "localhost");
    stream_request.set(http::field::authorization, "Bearer admin-key");
    http::write(stream, stream_request);
    auto client = send(prompt());
    Exchange upstream(listener);
    upstream.complete("safe");
    BOOST_REQUIRE_EQUAL(receive(client).result_int(), 200u);
    beast::flat_buffer buffer;
    http::response_parser<http::string_body> parser;
    test::ReadDeadline read_deadline(stream.native_handle());
    const auto& bytes = parser.get().body();
    std::size_t offset = 0, end = std::string::npos;
    do {
        http::read_some(stream, buffer, parser);
        offset = bytes.find("data: ");
        end = bytes.find("\n\n", offset);
    } while (!parser.is_done() && end == std::string::npos);
    BOOST_REQUIRE(end != std::string::npos);
    BOOST_CHECK(parser.get()[http::field::content_type].starts_with("text/event-stream"));
    BOOST_CHECK(bytes.rfind("event: trace", offset) != std::string::npos);
    const auto event = Json::parse(bytes.substr(offset + 6, end - offset - 6));
    BOOST_CHECK_EQUAL(event.at("request_id"), "1");
    BOOST_CHECK_EQUAL(event.at("mode"), "enforce");
    BOOST_CHECK_EQUAL(event.at("decision"), "masked");
    BOOST_CHECK(event.contains("stages"));
    BOOST_CHECK(event.contains("restore"));
    BOOST_CHECK(!event.contains("messages"));
    BOOST_CHECK(!event.contains("prompt"));
    for (auto value : {secret, first_key, std::string("admin-key"), std::string("CAMO_"), std::string("CUST-123456")})
        BOOST_CHECK(!event.dump().contains(value));
}

BOOST_FIXTURE_TEST_CASE(inspect_enrichment_restore_and_validation, Fixture) {
    const auto root = "http://127.0.0.1:" + std::to_string(listener.local_endpoint().port());
    Json config = {
        {"management", {{"enabled", true}, {"dashboard", true}, {"api_key_env", "CAMOAI_ADMIN_KEY"}}},
        {"disabled", {"aws"}},
        {"patterns", {{"customer", "CUST-[0-9]{6}"},
                      {"restricted", {{"literal", "Project [A]+"}, {"action", "block"}}}}},
        {"pseudonyms", {{"enabled", true}, {"key_env", "TEST_PSEUDONYM_KEY"}}},
        {"server", {{"workers", 1}, {"max_connections", 8}, {"max_request_bytes", 1024}}}
    };
    proxy.launch(config, root);
    endpoint = {net::ip::address_v4::loopback(), proxy.port()};
    auto request = [&](http::verb method, const std::string& target, const std::string& body = "",
                       const std::string& type = "application/json", const std::string& auth = "Bearer admin-key",
                       const std::string& origin = "") {
        tcp::socket socket(io);
        socket.connect(endpoint);
        Request req{method, target, 11};
        req.set(http::field::host, "localhost");
        if (!auth.empty()) req.set(http::field::authorization, auth);
        if (!origin.empty()) req.set(http::field::origin, origin);
        if (method == http::verb::post) {
            req.set(http::field::content_type, type);
            req.body() = body;
        }
        req.prepare_payload();
        http::write(socket, req);
        return local(std::move(socket));
    };
    auto inspect = [&](const Json& body) {
        return request(http::verb::post, "/inspect", body.dump());
    };
    auto get_json = [&](const std::string& target) {
        auto response = request(http::verb::get, target);
        BOOST_REQUIRE_EQUAL(response.result_int(), 200u);
        return Json::parse(response.body());
    };
    auto expect_error = [](const Response& response, unsigned status, const char* code, const char* message) {
        BOOST_CHECK_EQUAL(response.result_int(), status);
        const auto error = Json::parse(response.body()).at("error");
        BOOST_CHECK_EQUAL(error.at("code").get<std::string>(), code);
        if (*message) BOOST_CHECK_EQUAL(error.at("message").get<std::string>(), message);
    };
    const auto stats_before = get_json("/stats");
    const auto email = std::string("alice.Example@example.com");
    auto response = inspect({{"text", "Contact " + email}});
    BOOST_REQUIRE_EQUAL(response.result_int(), 200u);
    BOOST_CHECK(!response.body().contains(email));
    auto body = Json::parse(response.body());
    BOOST_CHECK(body.at("blocked") == false);
    BOOST_CHECK(body.at("masked").is_string());
    BOOST_CHECK_GE(body.at("detections").at("email").get<std::size_t>(), 1u);
    BOOST_CHECK_GE(body.at("actions").at("masked").get<std::size_t>(), 1u);
    BOOST_CHECK_EQUAL(body.at("actions").at("redacted"), 0);
    const auto& restore = body.at("restore");
    BOOST_CHECK(restore.at("supported") == true);
    BOOST_CHECK_GE(restore.at("masked_tokens").get<std::size_t>(), 1u);
    BOOST_CHECK_EQUAL(restore.at("redacted_values"), 0);
    BOOST_CHECK(restore.at("irreversible_redactions") == false);
    BOOST_CHECK(restore.at("reversible_verified") == true);
    BOOST_CHECK(restore.at("verified") == true);
    BOOST_CHECK(!restore.contains("reason"));
    BOOST_CHECK(body.at("detector").at("enabled") == false);
    const auto& trace = body.at("trace");
    BOOST_CHECK(trace.at("dry_run") == true);
    BOOST_CHECK_EQUAL(trace.at("mode"), "enforce");
    BOOST_CHECK(trace.contains("duration_ms"));
    BOOST_CHECK(trace.at("stages").contains("mask_ms"));
    BOOST_CHECK(trace.at("stages").contains("restore_ms"));
    BOOST_CHECK(trace.at("cache").contains("hits"));
    BOOST_CHECK(trace.at("cache").contains("misses"));
    BOOST_CHECK(trace.at("cache").contains("waits"));
    BOOST_CHECK_GE(trace.at("actions").at("masked").get<std::size_t>(), 1u);
    BOOST_CHECK_EQUAL(trace.at("actions").at("redacted"), 0);
    BOOST_CHECK(!trace.dump().contains(email));

    const std::string key = "sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz123456";
    response = inspect({{"text", "Contact " + email + " key " + key}});
    BOOST_REQUIRE_EQUAL(response.result_int(), 200u);
    BOOST_CHECK(!response.body().contains(email));
    BOOST_CHECK(!response.body().contains(key));
    body = Json::parse(response.body());
    BOOST_CHECK(response.body().contains("[REDACTED]"));
    BOOST_CHECK(body.at("restore").at("irreversible_redactions") == true);
    BOOST_CHECK_GE(body.at("restore").at("redacted_values").get<std::size_t>(), 1u);
    BOOST_CHECK_GE(body.at("restore").at("masked_tokens").get<std::size_t>(), 1u);
    BOOST_CHECK(body.at("restore").at("reversible_verified") == true);
    BOOST_CHECK(body.at("restore").at("verified") == false);
    BOOST_CHECK_EQUAL(body.at("restore").at("reason"), "irreversible_redactions");

    response = inspect({{"text", "Project [A]+ mail " + email}});
    BOOST_REQUIRE_EQUAL(response.result_int(), 200u);
    BOOST_CHECK(!response.body().contains(email));
    body = Json::parse(response.body());
    BOOST_CHECK(body.at("blocked") == true);
    BOOST_CHECK(body.at("masked").is_null());
    BOOST_CHECK(body.contains("detections"));
    BOOST_CHECK(body.contains("actions"));
    BOOST_CHECK(body.at("restore").at("reversible_verified") == false);
    BOOST_CHECK(body.at("restore").at("verified") == false);
    BOOST_CHECK_EQUAL(body.at("restore").at("reason"), "blocked");
    BOOST_CHECK(body.contains("detector"));
    BOOST_CHECK(body.contains("trace"));
    BOOST_CHECK(body.at("trace").at("dry_run") == true);

    expect_error(inspect({{"protocol", "unknown"}}), 400u, "invalid_request", "Unsupported text request");
    expect_error(request(http::verb::post, "/inspect", "[]"), 400u, "invalid_request", "");
    expect_error(request(http::verb::post, "/inspect", "{"), 400u, "invalid_request", "");
    expect_error(request(http::verb::post, "/inspect", Json{{"text", std::string(1100, 'x')}}.dump()),
                 413u, "body_too_large", "Request body exceeds configured limit");
    expect_error(request(http::verb::post, "/inspect", "{}", "text/plain"), 415u,
                 "unsupported_media_type", "Expected JSON with a supported content encoding");
    expect_error(request(http::verb::get, "/inspect"), 405u, "method_not_allowed", "Unsupported HTTP method");
    expect_error(request(http::verb::post, "/inspect", "{}", "application/json", ""), 401u,
                 "authentication_failed", "Authentication required");
    expect_error(request(http::verb::post, "/inspect", "{}", "application/json", "Bearer admin-key",
                         "http://elsewhere.invalid"), 403u, "access_denied", "");

    const auto stats_after = get_json("/stats");
    BOOST_CHECK_EQUAL(stats_after.at("completed"), stats_before.at("completed"));
    BOOST_CHECK_EQUAL(stats_after.at("traces").get<std::size_t>(),
                      stats_before.at("traces").get<std::size_t>() + 6u);
    BOOST_CHECK(get_json("/logs").at("events").empty());
    BOOST_CHECK(get_json("/audit").at("events").empty());
    const auto traces = get_json("/traces?limit=100").at("events");
    std::size_t inspect_traces = 0;
    for (const auto& event : traces) {
        const auto id = event.at("request_id").get<std::string>();
        if (id.starts_with("inspect-")) ++inspect_traces;
        for (auto value : {email, key, secret, first_key, std::string("admin-key")})
            BOOST_CHECK(!event.dump().contains(value));
    }
    BOOST_CHECK_GE(inspect_traces, 3u);
}

BOOST_FIXTURE_TEST_CASE(doctor_validation_and_configuration, Fixture) {
    const auto root = "http://127.0.0.1:" + std::to_string(listener.local_endpoint().port());
    Json config = {
        {"management", {{"enabled", true}, {"dashboard", true}, {"api_key_env", "CAMOAI_ADMIN_KEY"}}},
        {"disabled", {"aws"}},
        {"pseudonyms", {{"enabled", true}, {"key_env", "TEST_PSEUDONYM_KEY"}}},
        {"server", {{"workers", 1}, {"max_connections", 8}, {"max_request_bytes", 1024}}}
    };
    proxy.launch(config, root);
    endpoint = {net::ip::address_v4::loopback(), proxy.port()};
    auto request = [&](http::verb method, const std::string& target, const std::string& body = "",
                       const std::string& type = "application/json", const std::string& auth = "Bearer admin-key",
                       const std::string& origin = "") {
        tcp::socket socket(io);
        socket.connect(endpoint);
        Request req{method, target, 11};
        req.set(http::field::host, "localhost");
        if (!auth.empty()) req.set(http::field::authorization, auth);
        if (!origin.empty()) req.set(http::field::origin, origin);
        if (method == http::verb::post) {
            req.set(http::field::content_type, type);
            req.body() = body;
        }
        req.prepare_payload();
        http::write(socket, req);
        return local(std::move(socket));
    };
    auto doctor = [&](const std::string& origin = "") {
        auto response = request(http::verb::post, "/doctor", "{}", "application/json", "Bearer admin-key", origin);
        BOOST_REQUIRE_EQUAL(response.result_int(), 200u);
        return Json::parse(response.body());
    };
    auto get_json = [&](const std::string& target) {
        auto response = request(http::verb::get, target);
        BOOST_REQUIRE_EQUAL(response.result_int(), 200u);
        return Json::parse(response.body());
    };
    auto expect_error = [](const Response& response, unsigned status, const char* code, const char* message) {
        BOOST_CHECK_EQUAL(response.result_int(), status);
        const auto error = Json::parse(response.body()).at("error");
        BOOST_CHECK_EQUAL(error.at("code").get<std::string>(), code);
        if (*message) BOOST_CHECK_EQUAL(error.at("message").get<std::string>(), message);
    };
    auto find_result = [](const Json& report, const std::string& id) -> const Json& {
        for (const auto& result : report.at("results"))
            if (result.at("id") == id) return result;
        BOOST_FAIL("Missing doctor result " + id);
        static const Json empty = Json::object();
        return empty;
    };
    const auto stats_before = get_json("/stats");
    auto report = doctor();
    BOOST_REQUIRE_EQUAL(report.at("results").size(), 9u);
    const auto& summary = report.at("summary");
    BOOST_CHECK_EQUAL(summary.at("total"), 9);
    BOOST_CHECK_EQUAL(summary.at("passed"), 8);
    BOOST_CHECK_EQUAL(summary.at("failed"), 0);
    BOOST_CHECK_EQUAL(summary.at("skipped"), 1);
    BOOST_CHECK(summary.at("ok") == true);
    const auto& custom = find_result(report, "custom_policy");
    BOOST_CHECK_EQUAL(custom.at("status"), "skip");
    BOOST_CHECK(custom.at("pass") == true);
    BOOST_CHECK_EQUAL(custom.at("reason"), "No configured custom rule or block policy matched the synthetic probe.");
    const auto& email = find_result(report, "email");
    BOOST_CHECK_EQUAL(email.at("status"), "pass");
    BOOST_CHECK(email.at("pass") == true);
    BOOST_CHECK(email.contains("display"));
    BOOST_CHECK(email.contains("data"));
    BOOST_CHECK(email.contains("restore"));
    BOOST_CHECK(email.contains("trace"));
    BOOST_CHECK(email.at("display").get<std::string>().contains("alice.Example@example.com"));
    BOOST_CHECK(!email.at("data").dump().contains("alice.Example@example.com"));
    BOOST_CHECK(!report.at("trace").dump().contains("alice.Example@example.com"));
    BOOST_CHECK(!report.at("trace").dump().contains("sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz123456"));
    const auto& doctor_trace = report.at("trace");
    BOOST_CHECK(doctor_trace.at("dry_run") == true);
    BOOST_CHECK_EQUAL(doctor_trace.at("mode"), "enforce");
    BOOST_CHECK(doctor_trace.at("stages").contains("prepare_ms"));
    BOOST_CHECK(doctor_trace.at("stages").contains("restore_ms"));
    BOOST_CHECK(doctor_trace.contains("detector"));
    BOOST_CHECK_EQUAL(doctor_trace.at("doctor").at("total"), 9);
    BOOST_CHECK_EQUAL(doctor_trace.at("doctor").at("passed"), 8);
    BOOST_CHECK_EQUAL(doctor_trace.at("doctor").at("failed"), 0);
    BOOST_CHECK_EQUAL(doctor_trace.at("doctor").at("skipped"), 1);
    BOOST_CHECK(report.at("scope").get<std::string>().starts_with("Dry-run synthetic self-test"));
    BOOST_CHECK(doctor("http://localhost").at("summary").at("ok") == true);
    expect_error(request(http::verb::post, "/doctor", "{}", "application/json", "Bearer admin-key",
                         "http://elsewhere.invalid"), 403u, "access_denied", "");
    expect_error(request(http::verb::get, "/doctor"), 405u, "method_not_allowed", "Unsupported HTTP method");
    expect_error(request(http::verb::post, "/doctor", "{}", "application/json", ""), 401u,
                 "authentication_failed", "Authentication required");
    expect_error(request(http::verb::post, "/doctor", "{}", "text/plain"), 415u,
                 "unsupported_media_type", "Expected JSON with a supported content encoding");
    expect_error(request(http::verb::post, "/doctor", "{"), 400u, "invalid_request", "");
    expect_error(request(http::verb::post, "/doctor", "[]"), 400u, "invalid_request", "");
    expect_error(request(http::verb::post, "/doctor", Json{{"pad", std::string(1100, 'x')}}.dump()),
                 413u, "body_too_large", "Request body exceeds configured limit");
    const auto stats_after = get_json("/stats");
    BOOST_CHECK_EQUAL(stats_after.at("completed"), stats_before.at("completed"));
    BOOST_CHECK(get_json("/logs").at("events").empty());
    BOOST_CHECK(get_json("/audit").at("events").empty());
    bool found_doctor_trace = false;
    const auto traces = get_json("/traces?limit=100");
    for (const auto& event : traces.at("events")) {
        const auto id = event.at("request_id").get<std::string>();
        if (!id.starts_with("doctor-")) continue;
        found_doctor_trace = true;
        if (event.at("status") == 200) {
            BOOST_REQUIRE(event.contains("restore"));
            BOOST_CHECK(event.at("restore").contains("applied"));
            BOOST_CHECK(!event.at("restore").contains("verified"));
        }
        for (auto value : {"alice.Example@example.com", "sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz123456",
                           "CUST-123456", "CAMOAI_DOCTOR"})
            BOOST_CHECK(!event.dump().contains(value));
    }
    BOOST_CHECK(found_doctor_trace);

    auto reload = [&](const Json& next) {
        const auto before = get_json("/stats").at("reloads").get<unsigned>();
        proxy.reload(next);
        Json stats;
        wait_until("doctor configuration reload", [&] {
            stats = get_json("/stats");
            return stats.at("reloads").get<unsigned>() > before;
        }, [&] { return stats.dump(); });
    };

    config["disabled"] = Json::array({"aws", "email"});
    reload(config);
    report = doctor();
    BOOST_CHECK_EQUAL(find_result(report, "email").at("status"), "fail");
    BOOST_CHECK(find_result(report, "email").at("pass") == false);
    BOOST_CHECK_GE(report.at("summary").at("failed").get<std::size_t>(), 1u);
    BOOST_CHECK(report.at("summary").at("ok") == false);

    config["disabled"] = Json::array({"aws"});
    config["allowlist"] = {{"builtin", {{"email", Json::array({"alice.Example@example.com"})}}}};
    reload(config);
    report = doctor();
    BOOST_CHECK_EQUAL(find_result(report, "email").at("status"), "skip");
    BOOST_CHECK(find_result(report, "email").at("pass") == true);
    BOOST_CHECK_EQUAL(report.at("summary").at("skipped"), 2);
    BOOST_CHECK_EQUAL(report.at("summary").at("passed"), 7);
    BOOST_CHECK_EQUAL(report.at("summary").at("failed"), 0);
    BOOST_CHECK(report.at("summary").at("ok") == true);

    config.erase("allowlist");
    config["patterns"] = {{"customer", "CUST-[0-9]{6}"}};
    reload(config);
    report = doctor();
    const auto& configured = find_result(report, "custom_policy");
    BOOST_CHECK_EQUAL(configured.at("status"), "pass");
    BOOST_CHECK(configured.at("pass") == true);
    BOOST_CHECK_EQUAL(report.at("summary").at("passed"), 9);
    BOOST_CHECK_EQUAL(report.at("summary").at("skipped"), 0);
    BOOST_CHECK_EQUAL(report.at("summary").at("failed"), 0);
    BOOST_CHECK(report.at("summary").at("ok") == true);

    config["patterns"] = {{"restricted", {{"literal", "CUST-123456"}, {"action", "block"}}}};
    reload(config);
    report = doctor();
    const auto& blocked = find_result(report, "custom_policy");
    BOOST_CHECK_EQUAL(blocked.at("status"), "pass");
    BOOST_CHECK(blocked.at("data").at("blocked") == true);
    BOOST_CHECK_EQUAL(blocked.at("restore").at("reason"), "blocked");
    BOOST_CHECK_EQUAL(report.at("summary").at("failed"), 0);
    BOOST_CHECK(report.at("summary").at("ok") == true);

}

BOOST_FIXTURE_TEST_CASE(doctor_validation_with_detection_counts_disabled, Fixture) {
    const auto root = "http://127.0.0.1:" + std::to_string(listener.local_endpoint().port());
    Json config = {
        {"management", {{"enabled", true}, {"dashboard", true}, {"include_detection_counts", false},
                        {"api_key_env", "CAMOAI_ADMIN_KEY"}}},
        {"disabled", {"aws"}},
        {"pseudonyms", {{"enabled", true}, {"key_env", "TEST_PSEUDONYM_KEY"}}},
        {"server", {{"workers", 1}, {"max_connections", 8}, {"max_request_bytes", 1024}}}
    };
    proxy.launch(config, root);
    endpoint = {net::ip::address_v4::loopback(), proxy.port()};
    tcp::socket socket(io);
    socket.connect(endpoint);
    Request request{http::verb::post, "/doctor", 11};
    request.set(http::field::host, "localhost");
    request.set(http::field::authorization, "Bearer admin-key");
    request.set(http::field::content_type, "application/json");
    request.body() = "{}";
    request.prepare_payload();
    http::write(socket, request);
    const auto response = local(std::move(socket));
    BOOST_REQUIRE_EQUAL(response.result_int(), 200u);
    const auto report = Json::parse(response.body());
    const auto& summary = report.at("summary");
    BOOST_CHECK_EQUAL(summary.at("total"), 9);
    BOOST_CHECK_EQUAL(summary.at("passed"), 8);
    BOOST_CHECK_EQUAL(summary.at("failed"), 0);
    BOOST_CHECK_EQUAL(summary.at("skipped"), 1);
    BOOST_CHECK(summary.at("ok") == true);
    bool email_passed = false;
    for (const auto& result : report.at("results")) {
        if (result.at("id") == "email") {
            BOOST_CHECK_EQUAL(result.at("status"), "pass");
            BOOST_CHECK(result.at("pass") == true);
            email_passed = true;
        }
    }
    BOOST_CHECK(email_passed);
    proxy.terminate_cleanly();
}

BOOST_FIXTURE_TEST_CASE(detection_counts_disabled_hides_trace_counts, Fixture) {
    const auto root = "http://127.0.0.1:" + std::to_string(listener.local_endpoint().port());
    Json config = {
        {"management", {{"enabled", true}, {"dashboard", true}, {"include_detection_counts", false},
                        {"api_key_env", "CAMOAI_ADMIN_KEY"}}},
        {"disabled", {"aws"}},
        {"patterns", {{"customer", "CUST-[0-9]{6}"}}},
        {"server", {{"workers", 1}, {"max_connections", 8}, {"max_request_bytes", 1024}}}
    };
    proxy.launch(config, root);
    endpoint = {net::ip::address_v4::loopback(), proxy.port()};
    auto request = [&](http::verb method, const std::string& target, const std::string& body = "") {
        tcp::socket socket(io);
        socket.connect(endpoint);
        Request req{method, target, 11};
        req.set(http::field::host, "localhost");
        req.set(http::field::authorization, "Bearer admin-key");
        if (method == http::verb::post) {
            req.set(http::field::content_type, "application/json");
            req.body() = body;
        }
        req.prepare_payload();
        http::write(socket, req);
        return local(std::move(socket));
    };
    const auto email = std::string("alice@example.org");
    const auto key = std::string("sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz123456");
    const auto response = request(http::verb::post, "/inspect",
                                  Json{{"text", "Contact " + email + " key " + key}}.dump());
    BOOST_REQUIRE_EQUAL(response.result_int(), 200u);
    const auto traces_response = request(http::verb::get, "/traces?limit=100");
    BOOST_REQUIRE_EQUAL(traces_response.result_int(), 200u);
    const auto events = Json::parse(traces_response.body()).at("events");
    BOOST_REQUIRE(!events.empty());
    const auto& trace = events.back();
    BOOST_CHECK(trace.at("request_id").get<std::string>().starts_with("inspect-"));
    BOOST_CHECK(!trace.contains("detections"));
    BOOST_CHECK(!trace.contains("actions"));
    BOOST_REQUIRE(trace.contains("restore"));
    BOOST_CHECK(trace.at("restore").at("enabled") == true);
    BOOST_CHECK(trace.at("restore").at("applied") == true);
    BOOST_CHECK(!trace.at("restore").contains("masked_tokens"));
    BOOST_CHECK(!trace.at("restore").contains("redacted_values"));
    BOOST_CHECK(!trace.at("restore").contains("irreversible_redactions"));
    BOOST_CHECK(!trace.dump().contains(email));
    BOOST_CHECK(!trace.dump().contains(key));
}

BOOST_FIXTURE_TEST_CASE(inspect_semantic_restore_and_redaction_matching, Fixture) {
    const auto root = "http://127.0.0.1:" + std::to_string(listener.local_endpoint().port());
    Json config = {
        {"management", {{"enabled", true}, {"dashboard", true}, {"api_key_env", "CAMOAI_ADMIN_KEY"}}},
        {"credentials", {{"action", "mask"}}},
        {"disabled", {"aws"}},
        {"server", {{"workers", 1}, {"max_connections", 8}, {"max_request_bytes", 4096}}}
    };
    proxy.launch(config, root);
    endpoint = {net::ip::address_v4::loopback(), proxy.port()};
    auto request = [&](const Json& body) {
        tcp::socket socket(io);
        socket.connect(endpoint);
        Request req{http::verb::post, "/inspect", 11};
        req.set(http::field::host, "localhost");
        req.set(http::field::authorization, "Bearer admin-key");
        req.set(http::field::content_type, "application/json");
        req.body() = body.dump();
        req.prepare_payload();
        http::write(socket, req);
        return local(std::move(socket));
    };
    for (const auto* arguments : {
             R"({"password": "abcdef"})",
             R"({"note": "neutral", "password": "abcdef"})",
             R"({"password": "abcdef", "note": "neutral"})"}) {
        BOOST_TEST_CONTEXT(arguments) {
            const auto response = request(Json{
                {"protocol", "responses"}, {"model", "mock"},
                {"input", Json::array({{{"type", "function_call"}, {"arguments", std::string(arguments)}}})}});
            BOOST_REQUIRE_EQUAL(response.result_int(), 200u);
            BOOST_CHECK(!response.body().contains("abcdef"));
            const auto body = Json::parse(response.body());
            BOOST_CHECK(body.at("blocked") == false);
            BOOST_CHECK(body.at("restore").at("reversible_verified") == true);
            BOOST_CHECK(body.at("restore").at("verified") == true);
        }
    }
    for (const auto* text : {
             R"(alice@example.org password="abc xyz" xyz)",
             R"(alice@example.org password="x y" x y)",
             R"(alice@example.org password="abc xyz" middle password="abc xyz" xyz)",
             R"(alice@example.org password="one two" password="three four")"}) {
        BOOST_TEST_CONTEXT(text) {
            const auto response = request(Json{{"text", text}});
            BOOST_REQUIRE_EQUAL(response.result_int(), 200u);
            const auto body = Json::parse(response.body());
            BOOST_CHECK(body.at("blocked") == false);
            BOOST_CHECK(body.at("restore").at("reversible_verified") == true);
            BOOST_CHECK(body.at("restore").at("verified") == false);
            BOOST_CHECK_EQUAL(body.at("restore").at("reason"), "irreversible_redactions");
        }
    }
}

BOOST_FIXTURE_TEST_CASE(inspect_credential_fields_keep_stronger_actions, Fixture) {
    const auto root = "http://127.0.0.1:" + std::to_string(listener.local_endpoint().port());
    Json config = {
        {"management", {{"enabled", true}, {"dashboard", true}, {"api_key_env", "CAMOAI_ADMIN_KEY"}}},
        {"credentials", {{"action", "mask"}}},
        {"patterns", {{"restricted", {{"literal", "Project [A]+"}, {"action", "block"}}}}},
        {"server", {{"workers", 1}, {"max_connections", 8}, {"max_request_bytes", 4096}}}
    };
    proxy.launch(config, root);
    endpoint = {net::ip::address_v4::loopback(), proxy.port()};
    auto inspect = [&](const Json& body) {
        tcp::socket socket(io);
        socket.connect(endpoint);
        Request req{http::verb::post, "/inspect", 11};
        req.set(http::field::host, "localhost");
        req.set(http::field::authorization, "Bearer admin-key");
        req.set(http::field::content_type, "application/json");
        req.body() = body.dump();
        req.prepare_payload();
        http::write(socket, req);
        const auto response = local(std::move(socket));
        BOOST_REQUIRE_EQUAL(response.result_int(), 200u);
        return Json::parse(response.body());
    };
    auto response_request = [](const std::string& arguments) {
        return Json{{"protocol", "responses"}, {"model", "mock"},
                    {"input", Json::array({{{"type", "function_call"}, {"arguments", arguments}}})}};
    };
    for (const auto* arguments : {
             R"({"note":"Project [A]+"})",
             R"({"password":"Project [A]+"})",
             R"({"password":["safe","Project [A]+"]})"}) {
        const auto body = inspect(response_request(arguments));
        BOOST_CHECK_EQUAL(body.at("blocked"), true);
    }
    const std::string aws = "AKIA0000000000000000";
    auto body = inspect(response_request(Json{{"password", aws}}.dump()));
    BOOST_CHECK(body.at("blocked") == false);
    BOOST_CHECK(body.at("masked").dump().contains("[REDACTED]"));
    BOOST_CHECK(!body.at("masked").dump().contains(aws));
    BOOST_CHECK_GE(body.at("detections").at("aws").get<std::size_t>(), 1u);
    BOOST_CHECK_GE(body.at("actions").at("redacted").get<std::size_t>(), 1u);
    BOOST_CHECK_EQUAL(body.at("restore").at("reason"), "irreversible_redactions");
    body = inspect(response_request(Json{{"password", Json::array({aws, "abcdef"})}}.dump()));
    BOOST_CHECK(body.at("blocked") == false);
    BOOST_CHECK(body.at("masked").dump().contains("[REDACTED]"));
    BOOST_CHECK(!body.at("masked").dump().contains(aws));
    BOOST_CHECK_GE(body.at("actions").at("redacted").get<std::size_t>(), 1u);
    BOOST_CHECK_GE(body.at("actions").at("masked").get<std::size_t>(), 1u);
}

BOOST_FIXTURE_TEST_CASE(doctor_requires_dashboard, Fixture) {
    const auto root = "http://127.0.0.1:" + std::to_string(listener.local_endpoint().port());
    Json config = {{"management", {{"enabled", true}, {"dashboard", false}, {"api_key_env", "CAMOAI_ADMIN_KEY"}}},
                   {"server", {{"workers", 1}, {"max_connections", 4}}}};
    proxy.launch(config, root);
    endpoint = {net::ip::address_v4::loopback(), proxy.port()};
    tcp::socket socket(io);
    socket.connect(endpoint);
    Request request{http::verb::post, "/doctor", 11};
    request.set(http::field::host, "localhost");
    request.set(http::field::authorization, "Bearer admin-key");
    request.set(http::field::content_type, "application/json");
    request.body() = "{}";
    request.prepare_payload();
    http::write(socket, request);
    const auto response = local(std::move(socket));
    BOOST_CHECK_EQUAL(response.result_int(), 404u);
    BOOST_CHECK_EQUAL(Json::parse(response.body()).at("error").at("code"), "unknown_route");
}

BOOST_FIXTURE_TEST_CASE(shadow_trace_metadata, Fixture) {
    const auto root = "http://127.0.0.1:" + std::to_string(listener.local_endpoint().port());
    Json config = {{"enforcement", "shadow"},
                   {"disabled", {"aws"}},
                   {"management", {{"enabled", true}, {"api_key_env", "CAMOAI_ADMIN_KEY"}}},
                   {"patterns", {{"customer", "CUST-[0-9]{6}"}}},
                   {"server", {{"workers", 1}, {"max_connections", 8}, {"max_request_bytes", 1024}}}};
    proxy.launch(config, root);
    endpoint = {net::ip::address_v4::loopback(), proxy.port()};
    auto admin = [&](const std::string& target) {
        tcp::socket socket(io);
        socket.connect(endpoint);
        Request request{http::verb::get, target, 11};
        request.set(http::field::host, "localhost");
        request.set(http::field::authorization, "Bearer admin-key");
        http::write(socket, request);
        const auto response = local(std::move(socket));
        BOOST_REQUIRE_EQUAL(response.result_int(), 200u);
        return Json::parse(response.body());
    };
    auto client = send(prompt());
    auto upstream = test::accept(listener);
    test::ReadDeadline deadline(upstream.native_handle());
    beast::flat_buffer buffer;
    Request forwarded;
    http::read(upstream, buffer, forwarded);
    BOOST_CHECK(forwarded.body().contains(secret));
    BOOST_CHECK(forwarded.body().contains("CUST-123456"));
    Response reply{http::status::ok, 11};
    reply.keep_alive(false);
    reply.set(http::field::content_type, "application/json");
    reply.body() = R"({"choices":[{"message":{"content":"safe"}}]})";
    reply.prepare_payload();
    http::write(upstream, reply);
    BOOST_REQUIRE_EQUAL(receive(client).result_int(), 200u);
    Json event;
    wait_until("shadow trace event", [&] {
        const auto events = admin("/traces?limit=10").at("events");
        if (events.empty()) return false;
        event = events.back();
        return event.at("request_id") == "1";
    }, [&] { return event.dump(); });
    BOOST_CHECK_EQUAL(event.at("mode"), "shadow");
    BOOST_CHECK_EQUAL(event.at("decision"), "allowed");
    BOOST_CHECK_EQUAL(event.at("would_decision"), "masked");
    BOOST_CHECK(event.at("would_route") == false);
    BOOST_CHECK_GE(event.at("would_actions").at("masked").get<std::size_t>(), 2u);
    BOOST_CHECK_EQUAL(event.at("would_actions").at("redacted"), 0);
    BOOST_CHECK(event.at("restore").at("enabled") == false);
    BOOST_CHECK(event.at("restore").at("skipped") == true);
    for (auto value : {secret, first_key, std::string("admin-key"), std::string("CUST-123456")})
        BOOST_CHECK(!event.dump().contains(value));
    BOOST_CHECK(!event.contains("messages"));
    BOOST_CHECK(!event.contains("prompt"));
}

BOOST_FIXTURE_TEST_CASE(passthrough_trace_metadata, Fixture) {
    const auto root = "http://127.0.0.1:" + std::to_string(listener.local_endpoint().port());
    Json config = {{"enforcement", "passthrough"},
                   {"disabled", {"aws"}},
                   {"management", {{"enabled", true}, {"api_key_env", "CAMOAI_ADMIN_KEY"}}},
                   {"patterns", {{"customer", "CUST-[0-9]{6}"}}},
                   {"providers", {{"mock", {{"base_url", root + "/v1"}}}}},
                   {"default_provider", "mock"}, {"messages", "mock"},
                   {"server", {{"workers", 1}, {"max_connections", 8}, {"max_request_bytes", 1024}}}};
    proxy.launch(config, root);
    endpoint = {net::ip::address_v4::loopback(), proxy.port()};
    auto admin = [&](const std::string& target) {
        tcp::socket socket(io);
        socket.connect(endpoint);
        Request request{http::verb::get, target, 11};
        request.set(http::field::host, "localhost");
        request.set(http::field::authorization, "Bearer admin-key");
        http::write(socket, request);
        const auto response = local(std::move(socket));
        BOOST_REQUIRE_EQUAL(response.result_int(), 200u);
        return Json::parse(response.body());
    };
    const auto payload = prompt();
    auto client = send(payload);
    auto upstream = test::accept(listener);
    test::ReadDeadline deadline(upstream.native_handle());
    beast::flat_buffer buffer;
    Request forwarded;
    http::read(upstream, buffer, forwarded);
    BOOST_TEST(forwarded.body() == payload.dump());
    BOOST_CHECK(forwarded.body().contains(secret));
    Response reply{http::status::ok, 11};
    reply.keep_alive(false);
    reply.set(http::field::content_type, "application/json");
    reply.body() = R"({"choices":[{"message":{"content":"safe"}}]})";
    reply.prepare_payload();
    http::write(upstream, reply);
    const auto response = receive(client);
    BOOST_REQUIRE_EQUAL(response.result_int(), 200u);
    BOOST_TEST(response.body() == reply.body());
    Json event;
    wait_until("passthrough trace event", [&] {
        const auto events = admin("/traces?limit=10").at("events");
        if (events.empty()) return false;
        event = events.back();
        return event.at("request_id") == "1";
    }, [&] { return event.dump(); });
    BOOST_CHECK_EQUAL(event.at("mode"), "passthrough");
    BOOST_CHECK(event.at("passthrough") == true);
    BOOST_CHECK_EQUAL(event.at("decision"), "allowed");
    BOOST_CHECK(!event.contains("restore"));
    for (auto value : {secret, first_key, std::string("admin-key"), std::string("CUST-123456")})
        BOOST_CHECK(!event.dump().contains(value));
    BOOST_CHECK(!event.contains("messages"));
    BOOST_CHECK(!event.contains("prompt"));
    auto models = send({}, "/v1/models", "", "", http::verb::get);
    auto models_upstream = test::accept(listener);
    test::ReadDeadline models_deadline(models_upstream.native_handle());
    beast::flat_buffer models_buffer;
    Request models_forwarded;
    http::read(models_upstream, models_buffer, models_forwarded);
    BOOST_CHECK(models_forwarded.target() == "/v1/models");
    Response models_reply{http::status::ok, 11};
    models_reply.keep_alive(false);
    models_reply.set(http::field::content_type, "application/json");
    models_reply.body() = R"({"data":[{"id":"mock"}]})";
    models_reply.prepare_payload();
    http::write(models_upstream, models_reply);
    const auto models_response = receive(models);
    BOOST_REQUIRE_EQUAL(models_response.result_int(), 200u);
    BOOST_TEST(models_response.body() == models_reply.body());
    Json models_event;
    wait_until("passthrough models trace event", [&] {
        const auto events = admin("/traces?limit=10").at("events");
        if (events.empty()) return false;
        models_event = events.back();
        return models_event.at("request_id") == "2";
    }, [&] { return models_event.dump(); });
    BOOST_CHECK_EQUAL(models_event.at("mode"), "passthrough");
    BOOST_CHECK(models_event.at("passthrough") == true);
    BOOST_CHECK(!models_event.contains("restore"));
}

BOOST_FIXTURE_TEST_CASE(json_filter_value_types, Fixture) {
    const auto root = "http://127.0.0.1:" + std::to_string(listener.local_endpoint().port());
    Json config = {
        {"enforcement", "shadow"},
        {"management", {{"enabled", true}, {"api_key_env", "CAMOAI_ADMIN_KEY"}}},
        {"providers", {{"mock", {{"base_url", root + "/v1"}}}}},
        {"default_provider", "mock"}
    };
    proxy.launch(config, root);
    endpoint = {net::ip::address_v4::loopback(), proxy.port()};
    auto get = [&](const std::string& target) {
        tcp::socket socket(io);
        socket.connect(endpoint);
        Request request{http::verb::get, target, 11};
        request.set(http::field::host, "localhost");
        request.set(http::field::authorization, "Bearer admin-key");
        http::write(socket, request);
        return socket;
    };
    auto admin = [&](const std::string& target) {
        auto response = receive(get(target));
        BOOST_REQUIRE_EQUAL(response.result_int(), 200u);
        return Json::parse(response.body());
    };
    auto stream = get("/audit/stream");
    beast::flat_buffer buffer;
    http::response_parser<http::string_body> parser;
    test::ReadDeadline read_deadline(stream.native_handle());
    const auto& bytes = parser.get().body();
    Json body = {{"model", "mock"}, {"messages", Json::array({{{"role", "user"}, {"content", "hello"}}})}};
    auto client = send(body);
    Exchange upstream(listener);
    upstream.complete("safe");
    BOOST_REQUIRE_EQUAL(receive(client).result_int(), 200u);
    std::size_t offset = 0, end = std::string::npos;
    do {
        http::read_some(stream, buffer, parser);
        offset = bytes.find("data: ");
        end = bytes.find("\n\n", offset);
    } while (!parser.is_done() && end == std::string::npos);
    BOOST_REQUIRE(end != std::string::npos);
    const auto event = Json::parse(bytes.substr(offset + 6, end - offset - 6));
    const auto total = event.at("rules").at("total");
    BOOST_CHECK(total.is_number_unsigned());
    BOOST_CHECK_EQUAL(admin("/audit?rules.total=" + total.dump()).at("total"), 1);
    const auto timestamp = event.at("timestamp");
    BOOST_CHECK(timestamp.is_number_integer());
    BOOST_CHECK_EQUAL(admin("/audit?timestamp=" + timestamp.dump()).at("total"), 1);
    const auto upstream_ms = event.at("upstream_ms");
    BOOST_CHECK(upstream_ms.is_number_float());
    BOOST_CHECK_EQUAL(admin("/audit?upstream_ms=" + upstream_ms.dump()).at("total"), 1);
    const auto would_route = event.at("would_route");
    BOOST_CHECK(would_route.is_boolean());
    BOOST_CHECK_EQUAL(admin(std::string("/audit?would_route=") +
                            (would_route.get<bool>() ? "true" : "false")).at("total"), 1);
}

BOOST_FIXTURE_TEST_CASE(settings_defaults_and_updates_include_server_keys, Fixture) {
    const auto root = "http://127.0.0.1:" + std::to_string(listener.local_endpoint().port());
    Json config = {{"management", {{"enabled", true}, {"dashboard", true}, {"api_key_env", "CAMOAI_ADMIN_KEY"}}},
                   {"disabled", {"aws"}},
                   {"server", {{"workers", 1}, {"max_connections", 4}, {"max_concurrent_requests", 1}}}};
    proxy.launch(config, root);
    endpoint = {net::ip::address_v4::loopback(), proxy.port()};
    auto request_settings = [&](http::verb method, const Json* updates = nullptr) {
        tcp::socket socket(io);
        socket.connect(endpoint);
        Request request{method, "/settings", 11};
        request.set(http::field::host, "localhost");
        request.set(http::field::authorization, "Bearer admin-key");
        if (updates) {
            request.set(http::field::content_type, "application/json");
            request.body() = updates->dump();
            request.prepare_payload();
        }
        http::write(socket, request);
        const auto response = local(std::move(socket));
        BOOST_REQUIRE_EQUAL(response.result_int(), 200u);
        return Json::parse(response.body());
    };
    const auto initial = request_settings(http::verb::get);
    const auto values = initial.at("values");
    BOOST_CHECK_EQUAL(values.at("server.host"), "127.0.0.1");
    BOOST_CHECK_EQUAL(values.at("server.port"), 0);
    BOOST_CHECK_EQUAL(values.at("server.keep_alive_timeout_seconds"), 15);
    BOOST_CHECK_EQUAL(values.at("server.keep_alive_max_requests"), 0);
    BOOST_CHECK_EQUAL(values.at("server.upstream_max_attempts"), 4);
    BOOST_CHECK_EQUAL(values.at("server.upstream_retry_backoff_ms"), 200);
    BOOST_CHECK_EQUAL(values.at("server.shutdown_grace_seconds"), 0);
    BOOST_CHECK_EQUAL(values.at("server.overload_retry_after_seconds"), 0);
    BOOST_CHECK(initial.at("restart_required").empty());

    const Json updates = {{"server.host", "0.0.0.0"},
                          {"server.keep_alive_timeout_seconds", 42},
                          {"server.keep_alive_max_requests", 5},
                          {"server.upstream_max_attempts", 6},
                          {"server.upstream_retry_backoff_ms", 25},
                          {"server.shutdown_grace_seconds", 12},
                          {"server.overload_retry_after_seconds", 9}};
    const auto saved = request_settings(http::verb::post, &updates);
    BOOST_CHECK_EQUAL(saved.at("saved"), true);
    const auto& required_changes = saved.at("restart_required");
    BOOST_REQUIRE(required_changes.is_array());
    BOOST_CHECK(std::find(required_changes.begin(), required_changes.end(), "server") != required_changes.end());
    const auto after = request_settings(http::verb::get).at("values");
    BOOST_CHECK_EQUAL(after.at("server.host"), "0.0.0.0");
    BOOST_CHECK_EQUAL(after.at("server.keep_alive_timeout_seconds"), 42);
    BOOST_CHECK_EQUAL(after.at("server.keep_alive_max_requests"), 5);
    BOOST_CHECK_EQUAL(after.at("server.upstream_max_attempts"), 6);
    BOOST_CHECK_EQUAL(after.at("server.upstream_retry_backoff_ms"), 25);
    BOOST_CHECK_EQUAL(after.at("server.shutdown_grace_seconds"), 12);
    BOOST_CHECK_EQUAL(after.at("server.overload_retry_after_seconds"), 9);
    proxy.terminate_cleanly();
}

BOOST_FIXTURE_TEST_CASE(settings_concurrent_disjoint_updates_persist, Fixture) {
    const auto root = "http://127.0.0.1:" + std::to_string(listener.local_endpoint().port());
    Json config = {{"management", {{"enabled", true}, {"dashboard", true}, {"api_key_env", "CAMOAI_ADMIN_KEY"}}},
                   {"server", {{"workers", 2}, {"max_connections", 8}, {"max_concurrent_requests", 2}}}};
    proxy.launch(config, root);
    endpoint = {net::ip::address_v4::loopback(), proxy.port()};
    std::atomic_bool go{false};
    std::array<unsigned, 2> statuses{};
    std::array<std::string, 2> bodies;
    const std::array<Json, 2> updates = {
        Json{{"server.keep_alive_max_requests", 8}},
        Json{{"server.upstream_max_attempts", 2}}
    };
    std::array<std::thread, 2> clients;
    for (std::size_t i = 0; i < clients.size(); ++i) {
        clients[i] = std::thread([&, i] {
            while (!go.load(std::memory_order_acquire)) std::this_thread::yield();
            net::io_context client_io;
            tcp::socket socket(client_io);
            socket.connect(endpoint);
            Request request{http::verb::post, "/settings", 11};
            request.set(http::field::host, "localhost");
            request.set(http::field::authorization, "Bearer admin-key");
            request.set(http::field::content_type, "application/json");
            request.body() = updates[i].dump();
            request.prepare_payload();
            http::write(socket, request);
            const auto response = receive(std::move(socket));
            statuses[i] = response.result_int();
            bodies[i] = response.body();
        });
    }
    go.store(true, std::memory_order_release);
    for (auto& client : clients) client.join();
    for (std::size_t i = 0; i < clients.size(); ++i) {
        BOOST_REQUIRE_EQUAL(statuses[i], 200u);
        BOOST_CHECK(Json::parse(bodies[i]).at("saved") == true);
    }
    net::io_context client_io;
    tcp::socket socket(client_io);
    socket.connect(endpoint);
    Request request{http::verb::get, "/settings", 11};
    request.set(http::field::host, "localhost");
    request.set(http::field::authorization, "Bearer admin-key");
    http::write(socket, request);
    const auto response = receive(std::move(socket));
    BOOST_REQUIRE_EQUAL(response.result_int(), 200u);
    const auto values = Json::parse(response.body()).at("values");
    BOOST_CHECK_EQUAL(values.at("server.keep_alive_max_requests"), 8);
    BOOST_CHECK_EQUAL(values.at("server.upstream_max_attempts"), 2);
    proxy.terminate_cleanly();
}

BOOST_FIXTURE_TEST_CASE(settings_partial_revert_reloads_active_policy, Fixture) {
    const auto root = "http://127.0.0.1:" + std::to_string(listener.local_endpoint().port());
    Json config = {
        {"enforcement", "enforce"},
        {"management", {{"enabled", true}, {"dashboard", true}, {"api_key_env", "CAMOAI_ADMIN_KEY"}}},
        {"patterns", {{"customer", "CUST-[0-9]{6}"}}},
        {"server", {{"workers", 1}, {"max_connections", 4}, {"max_concurrent_requests", 1}}}
    };
    proxy.launch(config, root);
    endpoint = {net::ip::address_v4::loopback(), proxy.port()};
    auto request = [&](http::verb method, const std::string& target, const Json* body = nullptr) {
        tcp::socket socket(io);
        socket.connect(endpoint);
        Request req{method, target, 11};
        req.set(http::field::host, "localhost");
        req.set(http::field::authorization, "Bearer admin-key");
        if (body) {
            req.set(http::field::content_type, "application/json");
            req.body() = body->dump();
        }
        req.prepare_payload();
        http::write(socket, req);
        const auto response = local(std::move(socket));
        BOOST_REQUIRE_EQUAL(response.result_int(), 200u);
        return Json::parse(response.body());
    };
    auto inspect_mode = [&] {
        const Json inspect = {{"text", "Customer email: alice@example.com"}};
        return request(http::verb::post, "/inspect", &inspect).at("trace").at("mode");
    };
    BOOST_CHECK_EQUAL(inspect_mode(), "enforce");
    const Json first_updates = {{"enforcement", "shadow"}, {"server.keep_alive_max_requests", 8}};
    const auto first = request(http::verb::post, "/settings", &first_updates);
    BOOST_CHECK(first.at("saved") == true);
    BOOST_CHECK(first.contains("restart_required"));
    BOOST_CHECK(!first.contains("reloaded"));
    BOOST_CHECK_EQUAL(request(http::verb::get, "/stats").at("reloads"), 0);
    BOOST_CHECK_EQUAL(inspect_mode(), "enforce");

    const Json second_updates = {{"server.keep_alive_max_requests", 0}};
    const auto second = request(http::verb::post, "/settings", &second_updates);
    BOOST_CHECK(second.at("saved") == true);
    BOOST_CHECK(second.at("restart_required").empty());
    BOOST_CHECK(second.at("reloaded") == true);
    BOOST_CHECK_EQUAL(request(http::verb::get, "/stats").at("reloads"), 1);
    BOOST_CHECK_EQUAL(inspect_mode(), "shadow");
    proxy.terminate_cleanly();
}

BOOST_FIXTURE_TEST_CASE(settings_null_credential_fields_restore_defaults, Fixture) {
    const auto root = "http://127.0.0.1:" + std::to_string(listener.local_endpoint().port());
    Json config = {{"management", {{"enabled", true}, {"dashboard", true}, {"api_key_env", "CAMOAI_ADMIN_KEY"}}},
                   {"server", {{"workers", 1}, {"max_connections", 4}, {"max_concurrent_requests", 1}}}};
    proxy.launch(config, root);
    endpoint = {net::ip::address_v4::loopback(), proxy.port()};
    auto request = [&](http::verb method, const std::string& target, const Json& body) {
        tcp::socket socket(io);
        socket.connect(endpoint);
        Request req{method, target, 11};
        req.set(http::field::host, "localhost");
        req.set(http::field::authorization, "Bearer admin-key");
        req.set(http::field::content_type, "application/json");
        req.body() = body.dump();
        req.prepare_payload();
        http::write(socket, req);
        const auto response = local(std::move(socket));
        BOOST_REQUIRE_EQUAL(response.result_int(), 200u);
        return Json::parse(response.body());
    };
    auto inspect_password = [&]() {
        return request(http::verb::post, "/inspect", Json{
            {"protocol", "responses"}, {"model", "mock"},
            {"input", Json::array({{{"type", "function_call"},
                                    {"arguments", R"({"password":"abcdef"})"}}})}});
    };
    const auto initial = inspect_password();
    BOOST_CHECK(!initial.at("masked").dump().contains("abcdef"));
    BOOST_CHECK_GE(initial.at("detections").at("credential").get<std::size_t>(), 1u);

    const auto restricted = request(http::verb::post, "/settings",
        Json{{"credentials.fields", Json::array({"custom_secret"})}});
    BOOST_CHECK_EQUAL(restricted.at("saved"), true);
    const auto narrowed = inspect_password();
    BOOST_CHECK(narrowed.at("masked").dump().contains("abcdef"));
    BOOST_CHECK(!narrowed.at("detections").contains("credential"));

    const auto restored = request(http::verb::post, "/settings",
        Json{{"credentials.fields", nullptr}});
    BOOST_CHECK_EQUAL(restored.at("saved"), true);
    const auto reopened = inspect_password();
    BOOST_CHECK(!reopened.at("masked").dump().contains("abcdef"));
    BOOST_CHECK_GE(reopened.at("detections").at("credential").get<std::size_t>(), 1u);
    proxy.terminate_cleanly();
}

BOOST_AUTO_TEST_CASE(reject_invalid_management_settings) {
    expect_invalid_settings({
        {R"({"management":{"enabled":true,"api_key_env":"bad-name"}})", "Invalid management.api_key_env"},
        {R"({"management":{"level":"debug"}})", "Invalid management level"},
        {R"({"management":{"max_streams":0}})", "Invalid management setting: max_streams"},
    });
}
BOOST_AUTO_TEST_CASE(reject_invalid_management_shape) {
    expect_invalid_settings({
        {R"({"management":{"extra":0}})", "Unknown management setting"},
        {R"({"management":1})", "Expected management object"},
    });
}
BOOST_AUTO_TEST_CASE(reject_invalid_pseudonyms) {
    expect_invalid_settings({
        {R"({"pseudonyms":{"bad":1}})", "Unknown pseudonyms setting"},
        {R"({"pseudonyms":{"key_env":"?"}})", "Invalid pseudonyms.key_env"},
        {R"({"pseudonyms":{"key_env":"MISSING"}})", "Expected a 64-digit hex pseudonym key"},
    });
}
BOOST_AUTO_TEST_CASE(reject_invalid_codex_models) {
    expect_invalid_settings({
        {R"({"codex_models":false})", "codex_models: Expected an array"},
        {R"({"codex_models":[{}]})", "codex_models: Each Codex model needs a slug"},
    });
}
BOOST_AUTO_TEST_CASE(reject_invalid_root_fields) {
    expect_invalid_settings({
        {R"({"unknown":1})", "Unknown configuration field: unknown"},
        {R"({"patterns":[]})", "Expected enabled and disabled arrays and a patterns object"},
        {R"({"server":true})", "server must be an object"},
    });
}
BOOST_AUTO_TEST_CASE(reject_invalid_detection_settings) {
    expect_invalid_settings({
        {R"({"disabled":["typo"]})", "Unknown or repeated disabled detector"},
        {R"({"patterns":{"id":"("}})", "Invalid or empty-matching pattern: id"},
        {R"({"patterns":{"id":".*"}})", "Invalid or empty-matching pattern: id"},
    });
}
BOOST_AUTO_TEST_CASE(reject_invalid_provider_urls) {
    expect_invalid_settings({
        {R"({"providers":{"a":{"base_url":"http://example.org"}},"default_provider":"a"})",
         "Provider URL requires HTTPS or HTTP on 127.0.0.1"},
        {R"({"providers":{"a":{"base_url":"https://example.org?q=1"}},"default_provider":"a"})",
         "Invalid provider base URL"},
    });
}
BOOST_AUTO_TEST_CASE(reject_invalid_provider_credentials) {
    expect_invalid_settings({
        {R"({"providers":{"a":{"base_url":"https://example.org","auth":"bad"}},"default_provider":"a"})",
         "Invalid provider auth"},
        {R"({"providers":{"a":{"base_url":"https://example.org","api_key_env":"?"}},"default_provider":"a"})",
         "Invalid api_key_env"},
        {R"({"providers":{"a":{"base_url":"https://example.org","api_key_env":"MISSING"}},"default_provider":"a"})",
         "Missing provider key in MISSING"},
    });
}
BOOST_AUTO_TEST_CASE(reject_invalid_provider_defaults) {
    expect_invalid_settings({
        {R"({"providers":{"a":{}},"default_provider":"a"})",
         "Expected provider base_url and optional api_key_env"},
        {R"({"providers":{"bad/name":{}},"default_provider":"bad/name"})", "Invalid provider name"},
    });
}
BOOST_AUTO_TEST_CASE(reject_invalid_server_timing) {
    expect_invalid_settings({
        {R"({"server":{"connect_timeout_seconds":10,"upstream_timeout_seconds":2}})",
         "server.connect_timeout_seconds must be an integer from 1 to 2"},
        {R"({"parallelism":{"mode":"fixed","work_stealing":false}})",
         "Fixed parallelism requires work_stealing"},
        {R"({"server":{"upstream_timeout_seconds":-1}})",
         "server.upstream_timeout_seconds must be an integer from 1 to 86400"},
    });
}
BOOST_AUTO_TEST_CASE(reject_invalid_server_workers) {
    expect_invalid_settings({
        {R"({"server":{"workers":0}})", "server.workers must be an integer from 1 to 256"},
        {R"({"server":{"workers":2,"max_concurrent_requests":3}})",
         "server.max_concurrent_requests must be an integer from 1 to 2"},
        {R"({"server":{"worker":4}})", "Unknown server setting: worker"},
    });
}
BOOST_AUTO_TEST_CASE(reject_invalid_server_limits) {
    expect_invalid_settings({
        {R"({"server":{"max_request_bytes":0.5}})",
         "server.max_request_bytes must be an integer from 1 to 268435456"},
        {R"({"server":{"max_connections":0}})",
         "server.max_connections must be an integer from 1 to 1024"},
        {R"({"server":{"stream_workers":0}})",
         "server.stream_workers must be an integer from 1 to 64"},
    });
}
BOOST_AUTO_TEST_CASE(reject_invalid_server_network) {
    expect_invalid_settings({
        {R"({"server":{"host":"localhost"}})", "server.host must be an IPv4 address"},
        {R"({"server":{"host":"999.1.1.1"}})", "server.host must be an IPv4 address"},
        {R"({"server":{"host":5}})", "server.host must be an IPv4 address"},
        {R"({"server":{"keep_alive_timeout_seconds":0}})",
         "server.keep_alive_timeout_seconds must be an integer from 1 to 3600"},
        {R"({"server":{"keep_alive_timeout_seconds":3601}})",
         "server.keep_alive_timeout_seconds must be an integer from 1 to 3600"},
        {R"({"server":{"keep_alive_max_requests":-1}})",
         "server.keep_alive_max_requests must be an integer from 0 to 10000"},
        {R"({"server":{"keep_alive_max_requests":10001}})",
         "server.keep_alive_max_requests must be an integer from 0 to 10000"},
        {R"({"server":{"upstream_max_attempts":0}})",
         "server.upstream_max_attempts must be an integer from 1 to 8"},
        {R"({"server":{"upstream_max_attempts":9}})",
         "server.upstream_max_attempts must be an integer from 1 to 8"},
        {R"({"server":{"upstream_retry_backoff_ms":-1}})",
         "server.upstream_retry_backoff_ms must be an integer from 0 to 10000"},
        {R"({"server":{"upstream_retry_backoff_ms":10001}})",
         "server.upstream_retry_backoff_ms must be an integer from 0 to 10000"},
        {R"({"server":{"shutdown_grace_seconds":-1}})",
         "server.shutdown_grace_seconds must be an integer from 0 to 600"},
        {R"({"server":{"shutdown_grace_seconds":601}})",
         "server.shutdown_grace_seconds must be an integer from 0 to 600"},
        {R"({"server":{"overload_retry_after_seconds":-1}})",
         "server.overload_retry_after_seconds must be an integer from 0 to 3600"},
        {R"({"server":{"overload_retry_after_seconds":3601}})",
         "server.overload_retry_after_seconds must be an integer from 0 to 3600"},
    });
}
BOOST_AUTO_TEST_CASE(reject_invalid_privacy_fields) {
    expect_invalid_settings({
        {R"({"privacy":{"unknown_fields":"skip"}})", "Expected privacy.unknown_fields inspect or reject"},
        {R"({"privacy":{"unknown_fields":true}})", "Expected privacy.unknown_fields inspect or reject"},
    });
}
BOOST_AUTO_TEST_CASE(reject_invalid_privacy_shape) {
    expect_invalid_settings({
        {R"({"privacy":{"other":true}})", "Unknown privacy setting"},
        {R"({"privacy":true})", "Expected privacy object"},
    });
}

BOOST_FIXTURE_TEST_CASE(default_concurrency_leaves_http_capacity, Fixture) {
    proxy.launch({{"management", {{"enabled", true}}}, {"patterns", {{"customer", "CUST-[0-9]{6}"}}}},
                 "http://127.0.0.1:" + std::to_string(listener.local_endpoint().port()));
    endpoint = {net::ip::address_v4::loopback(), proxy.port()};
    std::vector<tcp::socket> clients;
    std::vector<Exchange> held;
    for (int i = 0; i < 6; ++i) {
        clients.push_back(send());
        held.emplace_back(listener);
    }
    BOOST_CHECK_EQUAL(local(send()).result_int(), 503u);
    BOOST_CHECK_EQUAL(local(send({}, "/healthz", "", "", http::verb::get)).result_int(), 200u);
    BOOST_CHECK(recorded("overloaded").at("status") == 503);
    for (auto& upstream : held) upstream.complete("ok");
    for (auto& client : clients) BOOST_CHECK_EQUAL(receive(client).result_int(), 200u);
}

BOOST_FIXTURE_TEST_CASE(local_routes_and_limits, Fixture) {
    start(false);
    const auto health = local(send({}, "/healthz", "", "application/json", http::verb::get));
    BOOST_CHECK(Json::parse(health.body()).at("status") == "ok");
    auto expect_error = [](const Response& response, unsigned status, const char* code, const char* message) {
        BOOST_CHECK_EQUAL(response.result_int(), status);
        const auto error = Json::parse(response.body()).at("error");
        BOOST_CHECK_EQUAL(error.at("code").get<std::string>(), code);
        BOOST_CHECK_EQUAL(error.at("message").get<std::string>(), message);
        for (auto value : {secret, first_key, std::string("admin-key"), std::string("CAMO_")})
            BOOST_CHECK(response.body().find(value) == std::string::npos);
        BOOST_CHECK(response.body().find("provider detail") == std::string::npos);
        BOOST_CHECK(response.body().find("sensitive provider message") == std::string::npos);
    };
    BOOST_CHECK_EQUAL(local(send(prompt(), chat, "https://example.net")).result_int(), 403u);
    expect_error(local(send(prompt(), chat, "", "text/plain")), 415u, "unsupported_media_type",
                 "Expected JSON with a supported content encoding");
    expect_error(local(send({}, chat, "", "application/json", http::verb::get)), 405u,
                 "method_not_allowed", "Unsupported HTTP method");
    auto unsupported = prompt();
    unsupported["tools"] = Json::array();
    expect_error(local(send(unsupported)), 400u, "invalid_request", "Unsupported text request");
    expect_error(local(send(prompt(), "/v1/responses")), 404u, "unknown_route", "Unknown route");
    expect_error(local(send(prompt(std::string(1200, 'x')))), 413u, "body_too_large",
                 "Request body exceeds configured limit");
    for (unsigned bytes : {1023u,1024u,1025u}) {
        auto input = prompt();
        input["messages"] = Json::array({{{"role","user"},{"content",""}}});
        input["messages"][0]["content"] = std::string(bytes - input.dump().size(),'x');
        BOOST_REQUIRE_EQUAL(input.dump().size(),bytes);
        auto request = send(input);
        if (bytes <= 1024) Exchange(listener).complete("ok");
        if (bytes <= 1024) BOOST_CHECK_EQUAL(receive(request).result_int(), 200u);
        else expect_error(receive(request), 413u, "body_too_large", "Request body exceeds configured limit");
    }
    for (unsigned bytes : {1023u,1024u,1025u}) {
        Json reply = {{"choices",Json::array({{{"message",{{"content","ok"}}}}})},{"extra",""}};
        reply["extra"] = std::string(bytes - reply.dump().size(),'x');
        BOOST_REQUIRE_EQUAL(reply.dump().size(),bytes);
        auto request = send();
        Exchange(listener).reply(reply.dump());
        if (bytes <= 1024) BOOST_CHECK_EQUAL(receive(request).result_int(), 200u);
        else expect_error(receive(request), 502u, "invalid_upstream_response", "Invalid upstream response");
    }
    auto large = send(prompt("oversized"));
    Exchange(listener).reply(Json{{"choices", Json::array()}, {"extra", std::string(2048, 'x')}}.dump());
    expect_error(receive(large), 502u, "invalid_upstream_response", "Invalid upstream response");
    auto malformed = send();
    Exchange(listener).reply("invalid json");
    expect_error(receive(malformed), 502u, "invalid_upstream_response", "Invalid upstream response");
    auto wrong_type = send(prompt("mock", true));
    Exchange(listener).reply("{}");
    expect_error(receive(wrong_type), 502u, "invalid_upstream_response", "Invalid upstream response");
    auto slow = send(prompt("slow"));
    Exchange delayed(listener);
    expect_error(receive(slow), 504u, "upstream_timeout", "Upstream timed out");
    auto partial_body = send(prompt("body-timeout"));
    Exchange stalled(listener);
    stalled.write("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 256\r\n\r\n"
                  "{\"choices\":[{\"message\":{\"content\":\"provider detail " + secret + "\"}}]");
    expect_error(receive(partial_body), 504u, "upstream_timeout", "Upstream timed out");
    boost::system::error_code ignored;
    stalled.socket.shutdown(tcp::socket::shutdown_both, ignored);
    stalled.socket.close(ignored);
    const auto timeout_failure = recorded("upstream_timeout");
    BOOST_CHECK(timeout_failure.at("status") == 504);
    const auto invalid_response = recorded("invalid_upstream_response");
    BOOST_CHECK(invalid_response.at("status") == 502);
    for (const auto* event : {&timeout_failure, &invalid_response}) {
        for (auto value : {secret, first_key, std::string("admin-key"), std::string("CAMO_")})
            BOOST_CHECK(event->dump().find(value) == std::string::npos);
        BOOST_CHECK(event->dump().find("provider detail") == std::string::npos);
    }
    BOOST_CHECK(recorded("invalid_request").at("status") == 400);
    auto unavailable = send();
    Exchange(listener).reply("sensitive provider message", 503);
    expect_error(receive(unavailable), 503u, "upstream_http", "Upstream rejected the request");
    const auto failure = recorded("upstream_http");
    BOOST_CHECK(failure.at("status") == 503);
    BOOST_CHECK(failure.dump().find("sensitive") == std::string::npos);
    for (auto value : {secret, first_key, std::string("admin-key"), std::string("CAMO_")})
        BOOST_CHECK(failure.dump().find(value) == std::string::npos);
    const auto failure_log = recorded("upstream_http", "/logs");
    BOOST_CHECK(failure_log.at("request_id") == failure.at("request_id"));
    BOOST_CHECK(failure_log.dump().find("sensitive") == std::string::npos);
    for (auto value : {secret, first_key, std::string("admin-key"), std::string("CAMO_")})
        BOOST_CHECK(failure_log.dump().find(value) == std::string::npos);
    check_chat();
    check_stream(true);
    check_errors();
}

BOOST_AUTO_TEST_SUITE_END()
