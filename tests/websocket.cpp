// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "proxy_process.hpp"
#include "core/pseudonyms.hpp"
#include <chrono>
#include <thread>
#include <poll.h>
#include <boost/beast/core.hpp>
#include <boost/beast/http.hpp>
#include <boost/beast/websocket.hpp>

namespace {
namespace beast = boost::beast;
namespace http = beast::http;
namespace net = boost::asio;
using tcp = net::ip::tcp;
using Json = camo::Json;

Json websocket_audit_events(net::io_context& io, tcp::endpoint endpoint, const std::string& provider,
                            std::size_t expected) {
    const auto deadline_at = std::chrono::steady_clock::now() + std::chrono::seconds(120);
    for (;;) {
        tcp::socket socket(io);
        socket.connect(endpoint);
        http::request<http::empty_body> request{http::verb::get,
            "/audit?provider=" + provider + "&since=0&limit=10", 11};
        request.set(http::field::host, "localhost");
        request.set(http::field::authorization, "Bearer admin-key");
        http::write(socket, request);
        beast::flat_buffer data;
        http::response<http::string_body> result;
        test::ReadDeadline deadline(socket.native_handle());
        http::read(socket, data, result);
        BOOST_REQUIRE_EQUAL(result.result_int(), 200u);
        auto events = Json::parse(result.body()).at("events");
        if (events.size() >= expected) return events;
        if (std::chrono::steady_clock::now() >= deadline_at) break;
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    BOOST_FAIL("Missing audit events for " + provider);
    return Json::array();
}

BOOST_AUTO_TEST_CASE(websocket_shutdown) {
    net::io_context io;
    tcp::acceptor upstream(io,{net::ip::address_v4::loopback(),0});
    const std::string url = "http://127.0.0.1:"+std::to_string(upstream.local_endpoint().port())+"/v1";
    Json config={{"default_provider","mock"},{"responses","mock"},{"providers",{{"mock",{{"base_url",url}}}}},
                 {"management",{{"enabled",true}}}};
    test::ProxyProcess process;
    process.launch(config);
    beast::websocket::stream<tcp::socket> socket(io);
    tcp::endpoint endpoint{net::ip::address_v4::loopback(),process.port()};
    socket.next_layer().connect(endpoint);
    socket.handshake("localhost","/v1/responses");
    std::vector<tcp::socket> pending;
    for (int i=0;i<3;++i) {
        Json request={{"type","response.create"},{"model","mock"},{"input","demo"},{"stream_id",std::to_string(i)}};
        socket.write(net::buffer(request.dump()));
        pending.push_back(test::accept(upstream));
    }
    config["patterns"]={{"example","CODE-[0-9]+"}};
    process.reload(config);
    const auto reload_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(120);
    for (;;) {
        tcp::socket stats(io);
        stats.connect(endpoint);
        http::request<http::empty_body> req{http::verb::get,"/stats",11};
        req.set(http::field::host,"localhost"); req.set(http::field::authorization,"Bearer admin-key");
        http::write(stats,req);
        beast::flat_buffer data;
        http::response<http::string_body> result;
        test::ReadDeadline deadline(stats.native_handle());
        http::read(stats,data,result);
        BOOST_REQUIRE(result.result() == http::status::ok);
        const auto reloads = Json::parse(result.body()).at("reloads").get<unsigned>();
        if (reloads == 1) break;
        BOOST_REQUIRE_EQUAL(reloads, 0u);
        BOOST_REQUIRE_MESSAGE(std::chrono::steady_clock::now() < reload_deadline,
                              "Timed out waiting for /stats to confirm configuration reload");
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    socket.write(net::buffer(Json{{"type","response.cancel"},{"stream_id","1"}}.dump()));
    beast::flat_buffer reply;
    test::ReadDeadline deadline(socket.next_layer().native_handle());
    socket.read(reply);
    BOOST_REQUIRE(Json::parse(beast::buffers_to_string(reply.data())).at("type")=="response.cancelled");
    process.terminate_cleanly();
}

BOOST_AUTO_TEST_CASE(sensitive_websocket_routing) {
    net::io_context io;
    tcp::acceptor upstream(io, {net::ip::address_v4::loopback(), 0});
    const auto root = "http://127.0.0.1:" + std::to_string(upstream.local_endpoint().port());
    test::ProxyProcess process;
    process.launch({{"default_provider", "cloud"}, {"sensitive_provider", "local"},
                    {"responses", "cloud"},
                    {"management", {{"enabled", true}}},
                    {"pseudonyms", {{"key_env", "TEST_PSEUDONYM_KEY"}}},
                    {"providers", {{"cloud", {{"base_url", root + "/cloud/v1"}}},
                                   {"local", {{"base_url", root + "/local/v1"}}}}}});
    const tcp::endpoint endpoint{net::ip::address_v4::loopback(), process.port()};
    beast::websocket::stream<tcp::socket> socket(io);
    socket.next_layer().connect(endpoint);
    socket.handshake("localhost", "/v1/responses");
    const auto key = camo::parse_pseudonym_key(std::string(64, 'a'));
    const auto local_id = camo::stable_token(key, "local/" + root + "/local/v1", "test@example.org");
    const auto cloud_id = camo::stable_token(key, "cloud/" + root + "/cloud/v1", "test@example.org");
    BOOST_CHECK(local_id != cloud_id);
    auto read = [&] {
        beast::flat_buffer data;
        test::ReadDeadline deadline(socket.next_layer().native_handle());
        socket.read(data);
        return Json::parse(beast::buffers_to_string(data.data()));
    };
    auto turn = [&](const Json& request, const std::string& expected_target, const std::string& content) {
        socket.write(net::buffer(request.dump()));
        auto provider = test::accept(upstream);
        beast::flat_buffer buffer;
        http::request<http::string_body> post;
        { test::ReadDeadline deadline(provider.native_handle()); http::read(provider, buffer, post); }
        BOOST_CHECK(post.target() == expected_target);
        const auto body = Json::parse(post.body());
        const auto masked = body.at("input")[0].at("content").get<std::string>();
        BOOST_CHECK(!post.body().contains("test@example.org"));
        if (expected_target.starts_with("/local/")) {
            BOOST_CHECK(masked == local_id);
            BOOST_CHECK(masked != cloud_id);
        }
        http::response<http::string_body> reply{http::status::ok, 11};
        reply.set(http::field::content_type, "text/event-stream");
        reply.body() = "event: response.output_text.delta\ndata: " +
            Json{{"type", "response.output_text.delta"}, {"delta", masked}}.dump() +
            "\n\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_1\",\"output\":[]}}\n\n";
        reply.prepare_payload();
        http::write(provider, reply);
        BOOST_CHECK(read().at("delta") == content);
        BOOST_CHECK(read().at("type") == "response.completed");
    };
    turn({{"type", "response.create"}, {"model", "mock"}, {"input", "test@example.org"}},
         "/local/v1/responses", "test@example.org");
    turn({{"type", "response.create"}, {"model", "mock"}, {"input", "hello"}},
         "/cloud/v1/responses", "hello");
    const auto local_events = websocket_audit_events(io, endpoint, "local", 1);
    BOOST_REQUIRE_EQUAL(local_events.size(), 1u);
    BOOST_CHECK(local_events[0].at("provider") == "local");
    BOOST_CHECK(local_events[0].at("transport") == "websocket");
    BOOST_CHECK(local_events[0].at("decision") == "masked");
    const auto cloud_events = websocket_audit_events(io, endpoint, "cloud", 1);
    BOOST_REQUIRE_EQUAL(cloud_events.size(), 1u);
    BOOST_CHECK(cloud_events[0].at("provider") == "cloud");
    BOOST_CHECK(cloud_events[0].at("transport") == "websocket");
    BOOST_CHECK(cloud_events[0].at("decision") == "allowed");
}

BOOST_AUTO_TEST_CASE(sensitive_websocket_route_mode) {
    net::io_context io;
    tcp::acceptor upstream(io, {net::ip::address_v4::loopback(), 0});
    const auto root = "http://127.0.0.1:" + std::to_string(upstream.local_endpoint().port());
    test::ProxyProcess process;
    process.launch({{"default_provider", "cloud"}, {"sensitive_provider", "local"},
                    {"sensitive_mode", "route"}, {"responses", "cloud"},
                    {"management", {{"enabled", true}}},
                    {"providers", {{"cloud", {{"base_url", root + "/cloud/v1"}}},
                                   {"local", {{"base_url", root + "/local/v1"}}}}}});
    const tcp::endpoint endpoint{net::ip::address_v4::loopback(), process.port()};
    beast::websocket::stream<tcp::socket> socket(io);
    socket.next_layer().connect(endpoint);
    socket.handshake("localhost", "/v1/responses");
    auto read = [&] {
        beast::flat_buffer data;
        test::ReadDeadline deadline(socket.next_layer().native_handle());
        socket.read(data);
        return Json::parse(beast::buffers_to_string(data.data()));
    };
    auto turn = [&](const Json& request, const std::string& expected_target, bool sensitive) {
        socket.write(net::buffer(request.dump()));
        auto provider = test::accept(upstream);
        beast::flat_buffer buffer;
        http::request<http::string_body> post;
        { test::ReadDeadline deadline(provider.native_handle()); http::read(provider, buffer, post); }
        BOOST_CHECK(post.target() == expected_target);
        const auto expected = request.at("input").get<std::string>();
        if (sensitive) {
            BOOST_CHECK(Json::parse(post.body()).at("input").at(0).at("content") == expected);
            BOOST_CHECK(post.body().contains("test@example.org"));
            BOOST_CHECK(!post.body().contains("CAMO_"));
        }
        http::response<http::string_body> reply{http::status::ok, 11};
        reply.set(http::field::content_type, "text/event-stream");
        reply.body() = "event: response.output_text.delta\ndata: " +
            Json{{"type", "response.output_text.delta"}, {"delta", expected}}.dump() +
            "\n\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_1\",\"output\":[]}}\n\n";
        reply.prepare_payload();
        http::write(provider, reply);
        BOOST_CHECK(read().at("delta") == expected);
        BOOST_CHECK(read().at("type") == "response.completed");
    };
    turn({{"type", "response.create"}, {"model", "mock"}, {"input", "test@example.org"}},
         "/local/v1/responses", true);
    turn({{"type", "response.create"}, {"model", "mock"}, {"input", "hello"}},
         "/cloud/v1/responses", false);
    const auto local_events = websocket_audit_events(io, endpoint, "local", 1);
    BOOST_REQUIRE_EQUAL(local_events.size(), 1u);
    BOOST_CHECK(local_events[0].at("provider") == "local");
    BOOST_CHECK(local_events[0].at("transport") == "websocket");
    BOOST_CHECK(local_events[0].at("decision") == "masked");
    const auto cloud_events = websocket_audit_events(io, endpoint, "cloud", 1);
    BOOST_REQUIRE_EQUAL(cloud_events.size(), 1u);
    BOOST_CHECK(cloud_events[0].at("provider") == "cloud");
    BOOST_CHECK(cloud_events[0].at("transport") == "websocket");
    BOOST_CHECK(cloud_events[0].at("decision") == "allowed");
}

BOOST_AUTO_TEST_CASE(websocket) {
    net::io_context io;
    tcp::acceptor upstream(io, {net::ip::address_v4::loopback(), 0});
    auto url = "http://127.0.0.1:" + std::to_string(upstream.local_endpoint().port()) + "/v1";
    test::ProxyProcess process;
    process.launch({{"default_provider","local"},{"responses","local"},
                    {"providers",{{"local",{{"base_url",url}}}}}});
    beast::websocket::stream<tcp::socket> socket(io);
    socket.next_layer().connect({net::ip::address_v4::loopback(),process.port()});
    socket.handshake("localhost", "/v1/responses");
    auto send = [&](const Json& data) { socket.write(net::buffer(data.dump())); };
    auto read = [&] {
        beast::flat_buffer data;
        test::ReadDeadline deadline(socket.next_layer().native_handle());
        socket.read(data);
        return Json::parse(beast::buffers_to_string(data.data()));
    };
    Json request{{"type","response.create"},{"model","mock"},{"input","test@example.org"},{"generate",false}};
    send(request);
    auto warm = read().at("response").at("id");
    request.erase("generate");
    request["previous_response_id"] = warm;
    request["input"] = Json::array();
    send(request);
    auto provider = test::accept(upstream);
    beast::flat_buffer buffer;
    http::request<http::string_body> post;
    { test::ReadDeadline deadline(provider.native_handle()); http::read(provider,buffer,post); }
    BOOST_CHECK(post.target() == "/v1/responses");
    BOOST_CHECK(post.body().find("test@example.org") == std::string::npos);
    auto body = Json::parse(post.body());
    BOOST_CHECK(!body.contains("previous_response_id"));
    auto id = body.at("input")[0].at("content").get<std::string>();
    BOOST_REQUIRE(id.starts_with("CAMO_"));
    http::response<http::string_body> reply{http::status::ok,11};
    reply.set(http::field::content_type,"text/event-stream");
    reply.body() = ": ping\n\nevent: response.output_text.delta\ndata: " +
        Json{{"type","response.output_text.delta"},{"delta",id}}.dump() +
        "\n\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_1\",\"output\":[]}}\n\n";
    reply.prepare_payload();
    http::write(provider,reply);
    BOOST_CHECK(read().at("delta") == "test@example.org");
    BOOST_CHECK(read().at("type") == "response.completed");
    request["input"] = "second@example.org";
    request["previous_response_id"] = "resp_1";
    send(request);
    auto continuation = test::accept(upstream);
    http::request<http::string_body> continuation_post;
    { test::ReadDeadline deadline(continuation.native_handle()); http::read(continuation, buffer, continuation_post); }
    BOOST_REQUIRE(continuation_post.target() == "/v1/responses");
    const auto continuation_body = Json::parse(continuation_post.body());
    BOOST_CHECK(!continuation_body.contains("previous_response_id"));
    BOOST_REQUIRE_EQUAL(continuation_body.at("input").size(), 2u);
    BOOST_CHECK_EQUAL(continuation_body.at("input")[0].at("content"), id);
    const auto second_id = continuation_body.at("input")[1].at("content").get<std::string>();
    BOOST_CHECK(second_id.starts_with("CAMO_"));
    BOOST_CHECK(second_id != "second@example.org");
    BOOST_CHECK(continuation_post.body().find("second@example.org") == std::string::npos);
    http::response<http::string_body> continuation_reply{http::status::ok, 11};
    continuation_reply.set(http::field::content_type, "text/event-stream");
    continuation_reply.body() =
        "event: response.completed\ndata: " +
        Json{{"type", "response.completed"},
             {"response", Json{{"id", "resp_2"}, {"output", Json::array()}}}}
            .dump() +
        "\n\n";
    continuation_reply.prepare_payload();
    http::write(continuation, continuation_reply);
    BOOST_CHECK(read().at("response").at("id") == "resp_2");

    request["input"] = Json::array();
    request["previous_response_id"] = "unknown";
    send(request);
    const auto rejected = read();
    BOOST_CHECK_EQUAL(rejected.at("type"), "error");
    BOOST_CHECK_EQUAL(rejected.at("status"), 400);
    BOOST_CHECK_EQUAL(rejected.at("error").at("code"), "invalid_request");
    BOOST_CHECK(!rejected.contains("stream_id"));
    pollfd unexpected_accept{upstream.native_handle(), POLLIN, 0};
    BOOST_CHECK_EQUAL(::poll(&unexpected_accept, 1, 100), 0);
    request.erase("previous_response_id");
    request["stream_id"] = "left";
    request["input"] = "test@example.org";
    send(request);
    auto held = test::accept(upstream);
    http::request<http::string_body> waiting;
    { test::ReadDeadline deadline(held.native_handle()); http::read(held,buffer,waiting); }
    BOOST_CHECK(!Json::parse(waiting.body()).contains("stream_id"));
    request["stream_id"] = "right";
    request["generate"] = false;
    send(request);
    auto right = read();
    BOOST_CHECK(right.at("stream_id") == "right");
    BOOST_CHECK(right.at("type") == "response.completed");
    request["previous_response_id"] = right.at("response").at("id");
    request["stream_id"] = "third";
    send(request);
    BOOST_CHECK(read().at("status") == 400);
    send({{"type","response.cancel"},{"stream_id","left"}});
    auto cancelled = read();
    BOOST_CHECK(cancelled.at("type") == "response.cancelled");
    BOOST_CHECK(cancelled.at("stream_id") == "left");
    send({{"type","response.cancel"},{"stream_id","left"}});
    const auto duplicate = read();
    BOOST_CHECK(duplicate.at("status") == 400);
    BOOST_CHECK(duplicate.at("stream_id") == "left");
    pollfd closed{held.native_handle(),POLLIN,0};
    BOOST_REQUIRE_GT(::poll(&closed,1,30000),0);
    char byte{};
    beast::error_code ec;
    held.read_some(net::buffer(&byte,1),ec);
    BOOST_REQUIRE(ec == net::error::eof || ec == net::error::connection_reset);
    request["stream_id"] = "right";
    send(request);
    auto resumed = read();
    BOOST_CHECK(resumed.at("stream_id") == "right");
    BOOST_CHECK(resumed.at("type") == "response.completed");
    request.erase("previous_response_id");
    request["stream_id"] = "left";
    send(request);
    auto reused = read();
    BOOST_CHECK(reused.at("stream_id") == "left");
    BOOST_CHECK(reused.at("type") == "response.completed");
    socket.binary(true);
    send(request);
    BOOST_CHECK(read().at("status") == 400);
    socket.text(true);
    request.erase("generate");
    send(request);
    auto abandoned = test::accept(upstream);
    http::request<http::string_body> last;
    { test::ReadDeadline deadline(abandoned.native_handle()); http::read(abandoned,buffer,last); }
    socket.next_layer().close();
    pollfd released{abandoned.native_handle(),POLLIN,0};
    BOOST_REQUIRE_GT(::poll(&released,1,30000),0);
    abandoned.read_some(net::buffer(&byte,1),ec);
    BOOST_CHECK(ec == net::error::eof || ec == net::error::connection_reset);
}

BOOST_AUTO_TEST_CASE(websocket_invalid_completion_preserves_history) {
    net::io_context io;
    tcp::acceptor upstream(io, {net::ip::address_v4::loopback(), 0});
    const auto root = "http://127.0.0.1:" + std::to_string(upstream.local_endpoint().port());
    test::ProxyProcess process;
    process.launch({{"default_provider", "mock"}, {"responses", "mock"},
                    {"providers", {{"mock", {{"base_url", root + "/v1"}}}}}});
    beast::websocket::stream<tcp::socket> socket(io);
    socket.next_layer().connect({net::ip::address_v4::loopback(), process.port()});
    socket.handshake("localhost", "/v1/responses");
    auto socket_read = [&] {
        beast::flat_buffer data;
        test::ReadDeadline deadline(socket.next_layer().native_handle());
        socket.read(data);
        return Json::parse(beast::buffers_to_string(data.data()));
    };
    auto send = [&](const Json& request) { socket.write(net::buffer(request.dump())); };
    struct Post {
        tcp::socket provider;
        Json body;
    };
    auto read_post = [&] {
        auto provider = test::accept(upstream);
        beast::flat_buffer buffer;
        http::request<http::string_body> post;
        { test::ReadDeadline deadline(provider.native_handle()); http::read(provider, buffer, post); }
        return Post{std::move(provider), Json::parse(post.body())};
    };
    auto reply = [&](tcp::socket& provider, const Json& response) {
        http::response<http::string_body> message{http::status::ok, 11};
        message.set(http::field::content_type, "text/event-stream");
        message.body() = "event: response.completed\ndata: " +
            Json{{"type", "response.completed"}, {"response", response}}.dump() + "\n\n";
        message.prepare_payload();
        http::write(provider, message);
    };
    Json request{{"type", "response.create"}, {"model", "mock"}, {"input", "first@example.org"},
                 {"generate", false}};
    send(request);
    const auto warm = socket_read().at("response").at("id");
    auto start_turn = [&](const std::string& input, const Json& previous) {
        send({{"type", "response.create"}, {"model", "mock"}, {"input", input},
              {"previous_response_id", previous}});
        return read_post();
    };
    {
        auto [provider, body] = start_turn("second@example.org", warm);
        BOOST_REQUIRE_EQUAL(body.at("input").size(), 2u);
        BOOST_CHECK(body.at("input")[0].at("content").get<std::string>().starts_with("CAMO_"));
        reply(provider, Json{{"id", "resp_1"}});
        BOOST_CHECK(socket_read().at("type") == "response.completed");
    }
    {
        auto [provider, body] = start_turn("third@example.org", warm);
        BOOST_REQUIRE_EQUAL(body.at("input").size(), 2u);
        reply(provider, Json{{"id", 42}, {"output", Json::array()}});
        BOOST_CHECK(socket_read().at("type") == "response.completed");
    }
    {
        auto [provider, body] = start_turn("fourth@example.org", warm);
        BOOST_REQUIRE_EQUAL(body.at("input").size(), 2u);
        reply(provider, Json{{"id", "resp_1"}, {"output", Json::array()}});
        BOOST_CHECK(socket_read().at("response").at("id") == "resp_1");
    }
    {
        auto [next, next_body] = start_turn("fifth@example.org", "resp_1");
        BOOST_REQUIRE_EQUAL(next_body.at("input").size(), 3u);
        BOOST_CHECK(next_body.at("input")[2].at("content").get<std::string>().starts_with("CAMO_"));
        reply(next, Json{{"id", "resp_2"}, {"output", Json::array()}});
        BOOST_CHECK(socket_read().at("response").at("id") == "resp_2");
    }
    send({{"type", "response.create"}, {"model", "mock"}, {"input", "warmup@example.org"},
          {"generate", false}, {"previous_response_id", "resp_2"}});
    const auto warmed = socket_read();
    BOOST_CHECK(warmed.at("response").at("id") == "resp_2");
    send({{"type", "response.create"}, {"model", "mock"}, {"input", "fourth@example.org"},
          {"previous_response_id", "resp_2"}});
    auto [fourth, fourth_body] = read_post();
    BOOST_REQUIRE_EQUAL(fourth_body.at("input").size(), 5u);
    reply(fourth, Json{{"id", "resp_3"}, {"output", Json::array()}});
    BOOST_CHECK(socket_read().at("response").at("id") == "resp_3");
}
} // namespace
