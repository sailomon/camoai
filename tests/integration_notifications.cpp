// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#define BOOST_TEST_MODULE CamoAI_NotificationsIntegration
#include "integration_fixture.hpp"

BOOST_AUTO_TEST_SUITE(integration)

BOOST_FIXTURE_TEST_CASE(notifications_enabled_block_notifies, Fixture) {
    const auto root = "http://127.0.0.1:" + std::to_string(listener.local_endpoint().port());
    Json config = {
        {"patterns", {{"restricted", {{"literal", "Project [A]+"}, {"action", "block"}}}}},
        {"notifications", {{"enabled", true}, {"target", "stderr"}, {"interval_seconds", 60}}},
        {"providers", {{"mock", {{"base_url", root + "/v1"}}}}},
        {"default_provider", "mock"},
        {"fallback_provider", "mock"},
        {"management", {{"enabled", true}}}
    };
    proxy.launch(config, root);
    endpoint = {net::ip::address_v4::loopback(), proxy.port()};
    Json blocked{{"model", "mock"},
                 {"messages", Json::array({{{"role", "user"}, {"content", "Project [A]+"}}})}};
    BOOST_CHECK_EQUAL(local(send(blocked)).result_int(), 403u);
    const auto event = recorded("policy_blocked");
    BOOST_CHECK(event.at("decision") == "blocked");
    BOOST_CHECK_EQUAL(local(send(blocked)).result_int(), 403u);
    bool second_recorded = false;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(120);
    for (;;) {
        tcp::socket socket(io);
        socket.connect(endpoint);
        Request audit{http::verb::get, "/audit?error_code=policy_blocked", 11};
        audit.set(http::field::host, "localhost");
        audit.set(http::field::authorization, "Bearer admin-key");
        http::write(socket, audit);
        const auto response = receive(socket);
        BOOST_REQUIRE_EQUAL(response.result_int(), 200u);
        const auto events = Json::parse(response.body());
        for (const auto& entry : events.at("events"))
            second_recorded |= entry.value("request_id", std::string{}) != event.at("request_id").get<std::string>();
        if (second_recorded || std::chrono::steady_clock::now() >= deadline) break;
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    BOOST_CHECK(second_recorded);
    proxy.terminate_cleanly();
}

BOOST_AUTO_TEST_SUITE_END()
