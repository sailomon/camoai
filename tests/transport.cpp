// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "detection/observation.hpp"
#include "http/transport.hpp"
#include "http/upload_observation.hpp"

#include <boost/asio/ip/tcp.hpp>
#include <boost/beast/core/flat_buffer.hpp>
#include <boost/beast/http.hpp>

#define BOOST_TEST_MODULE CamoAI_Transport
#include <boost/test/unit_test.hpp>

#include <poll.h>

#include <atomic>
#include <chrono>
#include <cstring>
#include <functional>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>

namespace {

namespace net = boost::asio;
namespace beast = boost::beast;
namespace http = beast::http;
using tcp = net::ip::tcp;
using Json = camo::Json;

camo::ServerSettings settings() {
    return {
        .port = 0, .workers = 1, .max_connections = 1, .stream_workers = 1,
        .max_concurrent_requests = 1, .connect_timeout_seconds = 1,
        .upstream_timeout_seconds = 5, .client_timeout = std::chrono::seconds(1),
        .max_header_bytes = 8192, .max_request_bytes = 1024,
        .max_response_bytes = 1024, .max_sse_event_bytes = 1024
    };
}

struct ObservationState {
    Json summary;
    Json page;
    Json finding;
};

ObservationState await_observation(
    camo::Observation& observation, std::string_view description,
    const std::function<bool(const Json&, const Json&, const Json&)>& ready) {
    const auto start = std::chrono::steady_clock::now();
    const auto deadline = start + std::chrono::seconds(5);
    for (;;) {
        ObservationState state{observation.summary(), observation.page(""), Json{}};
        if (!state.page.at("findings").empty()) state.finding = state.page.at("findings").at(0);
        if (ready(state.summary, state.page, state.finding)) return state;
        const auto now = std::chrono::steady_clock::now();
        const auto elapsed =
            std::chrono::duration_cast<std::chrono::milliseconds>(now - start).count();
        BOOST_REQUIRE_MESSAGE(now < deadline,
            "timed out after " << elapsed << "ms waiting for " << description
            << "; summary=" << state.summary.dump() << "; findings=" << state.page.dump());
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
}

} // namespace

BOOST_AUTO_TEST_CASE(upstream_retries_observe_upload_once) {
    net::io_context io;
    tcp::acceptor acceptor{io, {net::ip::address_v4::loopback(), 0}};
    const auto port = acceptor.local_endpoint().port();
    std::atomic_int attempts{0};

    std::jthread server([&](std::stop_token stop) {
        while (!stop.stop_requested() && attempts.load() < 4) {
            pollfd ready{acceptor.native_handle(), POLLIN, 0};
            if (::poll(&ready, 1, 50) <= 0) continue;
            tcp::socket socket(io);
            acceptor.accept(socket);
            beast::flat_buffer buffer;
            http::request<http::string_body> request;
            boost::system::error_code error;
            http::read(socket, buffer, request, error);
            ++attempts;
            http::response<http::string_body> response{http::status::service_unavailable, 11};
            response.keep_alive(false);
            response.set(http::field::content_type, "application/json");
            response.body() = "{}";
            response.prepare_payload();
            http::write(socket, response, error);
        }
    });

    const auto server_settings = settings();
    camo::Client client(server_settings);
    auto observation = std::make_shared<camo::Observation>(Json{{"detectors", {"internal_ips"}}});
    client.observer = observation;
    client.event.application = "ide";
    client.event.project = "repo";
    client.event.model = "gpt-4o";
    client.event.effort = "high";
    client.emit = [](Json) {};

    camo::Provider provider;
    provider.name = "mock";
    provider.operation = camo::Operation::models;
    provider.upstream_url = "http://127.0.0.1:" + std::to_string(port) + "/models";
    camo::Masking masking;
    camo::ForwardHeaders headers;
    std::unique_ptr<CURL, decltype(&curl_easy_cleanup)> curl(curl_easy_init(), curl_easy_cleanup);
    BOOST_REQUIRE(curl);
    const std::string payload = R"({"input":"10.2.3.4"})";
    camo::forward(curl.get(), client, provider, payload, masking, false, headers);

    server.request_stop();
    server.join();
    BOOST_CHECK_EQUAL(attempts.load(), 4);
    BOOST_CHECK_EQUAL(client.event.upstream_attempts, 4u);
    BOOST_CHECK_GE(client.event.upstream_backoff_ms, 1400.0);
    BOOST_CHECK_GT(client.event.upstream_ms, 0.0);

    const auto observed = await_observation(*observation,
        "failed upload summary and finding", [](const Json& summary, const Json&, const Json& finding) {
            return summary.at("eligible_total") == 1 &&
                   summary.at("scanned_requests_total") == 1 &&
                   summary.at("requests_with_findings_total") == 1 &&
                   summary.at("occurrences_total") == 1 &&
                   summary.at("unique_findings") == 1 &&
                   summary.at("queue_size") == 0 &&
                   finding.is_object() &&
                   finding.contains("outcome") && finding.at("outcome") == "failed" &&
                   finding.contains("model") && finding.at("model") == "gpt-4o" &&
                   finding.contains("effort") && finding.at("effort") == "high";
        });
    BOOST_CHECK_EQUAL(observed.summary.at("eligible_total"), 1);
    BOOST_CHECK_EQUAL(observed.summary.at("scanned_requests_total"), 1);
    BOOST_CHECK_EQUAL(observed.summary.at("requests_with_findings_total"), 1);
    BOOST_CHECK_EQUAL(observed.summary.at("occurrences_total"), 1);
    BOOST_CHECK_EQUAL(observed.summary.at("unique_findings"), 1);
    BOOST_REQUIRE(!observed.finding.is_null());
    BOOST_CHECK_EQUAL(observed.finding.at("outcome"), "failed");
    BOOST_CHECK_EQUAL(observed.finding.at("model"), "gpt-4o");
    BOOST_CHECK_EQUAL(observed.finding.at("effort"), "high");
}

BOOST_AUTO_TEST_CASE(upload_outcome_aggregates_retry_attempts) {
    camo::UploadObservation upload;
    upload.observe(12, false);
    BOOST_CHECK(upload.outcome(12) == "unknown");
    upload.observe(5, true);
    BOOST_CHECK(upload.outcome(12) == "partial");
    upload.observe(12, true);
    upload.observe(0, true);
    BOOST_CHECK(upload.outcome(12) == "forwarded");

    camo::UploadObservation failed;
    failed.observe(0, true);
    failed.observe(12, false);
    BOOST_CHECK(failed.outcome(12) == "failed");
}

BOOST_AUTO_TEST_CASE(upload_is_observed_before_response_handling_throws) {
    net::io_context io;
    tcp::acceptor acceptor{io, {net::ip::address_v4::loopback(), 0}};
    const auto port = acceptor.local_endpoint().port();

    std::jthread server([&](std::stop_token stop) {
        while (!stop.stop_requested()) {
            pollfd ready{acceptor.native_handle(), POLLIN, 0};
            if (::poll(&ready, 1, 50) <= 0) continue;
            tcp::socket socket(io);
            acceptor.accept(socket);
            beast::flat_buffer buffer;
            http::request<http::string_body> request;
            boost::system::error_code error;
            http::read(socket, buffer, request, error);
            http::response<http::string_body> response{http::status::internal_server_error, 11};
            response.keep_alive(false);
            response.set(http::field::content_type, "application/json");
            response.body() = "{}";
            response.prepare_payload();
            http::write(socket, response, error);
            return;
        }
    });

    const auto server_settings = settings();
    camo::Client client(server_settings);
    auto observation = std::make_shared<camo::Observation>(Json{{"detectors", {"internal_ips"}}});
    client.observer = observation;
    client.event.application = "ide";
    client.event.project = "repo";
    client.emit = [](Json) { throw std::runtime_error("response failed"); };

    camo::Provider provider;
    provider.name = "mock";
    provider.upstream_url = "http://127.0.0.1:" + std::to_string(port) + "/chat";
    camo::Masking masking;
    camo::ForwardHeaders headers;
    std::unique_ptr<CURL, decltype(&curl_easy_cleanup)> curl(curl_easy_init(), curl_easy_cleanup);
    BOOST_REQUIRE(curl);
    const std::string payload = R"({"input":"10.2.3.4"})";
    BOOST_CHECK_THROW(camo::forward(curl.get(), client, provider, payload, masking, false, headers),
                      std::runtime_error);

    server.join();
    const auto observed = await_observation(*observation,
        "forwarded upload summary and finding", [](const Json& summary, const Json&, const Json& finding) {
            return summary.at("eligible_total") == 1 &&
                   summary.at("scanned_requests_total") == 1 &&
                   summary.at("requests_with_findings_total") == 1 &&
                   summary.at("occurrences_total") == 1 &&
                   summary.at("unique_findings") == 1 &&
                   summary.at("queue_size") == 0 &&
                   finding.is_object() &&
                   finding.contains("outcome") && finding.at("outcome") == "forwarded";
        });
    BOOST_CHECK_EQUAL(observed.summary.at("eligible_total"), 1);
    BOOST_CHECK_EQUAL(observed.summary.at("scanned_requests_total"), 1);
    BOOST_CHECK_EQUAL(observed.summary.at("requests_with_findings_total"), 1);
    BOOST_CHECK_EQUAL(observed.summary.at("occurrences_total"), 1);
    BOOST_REQUIRE(!observed.finding.is_null());
    BOOST_CHECK_EQUAL(observed.finding.at("outcome"), "forwarded");
}

BOOST_AUTO_TEST_CASE(client_buffer_trim_releases_large_capacity) {
    const auto server_settings = settings();
    camo::Client client(server_settings);
    auto prepared = client.buffer.prepare(96 * 1024);
    std::memset(prepared.data(), 'x', prepared.size());
    client.buffer.commit(prepared.size());
    client.buffer.consume(prepared.size() - 32 * 1024);
    BOOST_REQUIRE_GT(client.buffer.capacity(), 64u * 1024);
    BOOST_REQUIRE_EQUAL(client.buffer.size(), 32u * 1024);

    client.trim_buffer();

    BOOST_CHECK_LE(client.buffer.capacity(), 64u * 1024);
    BOOST_REQUIRE_EQUAL(client.buffer.size(), 32u * 1024);
    BOOST_CHECK_EQUAL(std::string_view(static_cast<const char*>(client.buffer.data().data()), client.buffer.size()),
                      std::string(32 * 1024, 'x'));
}
