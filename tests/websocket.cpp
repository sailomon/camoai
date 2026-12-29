// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "proxy_process.hpp"
#include "core/pseudonyms.hpp"
#include <chrono>
#include <exception>
#include <mutex>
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
    std::vector<Json> received;
    std::exception_ptr reader_failure;
    std::mutex reader_mutex;
    std::thread reader([&] {
        try {
            for (int i = 0; i < 3; ++i) {
                pollfd ready{upstream.native_handle(), POLLIN, 0};
                if (::poll(&ready, 1, 30000) <= 0 || !(ready.revents & POLLIN))
                    throw std::runtime_error("Mock accept timed out");
                auto provider = upstream.accept();
                beast::flat_buffer buffer;
                http::request<http::string_body> post;
                { test::ReadDeadline deadline(provider.native_handle()); http::read(provider, buffer, post); }
                auto body = Json::parse(post.body());
                {
                    std::lock_guard lock(reader_mutex);
                    received.push_back(Json{{"target", std::string(post.target().data(), post.target().size())},
                                            {"body", std::move(body)}});
                    pending.push_back(std::move(provider));
                }
            }
        } catch (...) {
            std::lock_guard lock(reader_mutex);
            reader_failure = std::current_exception();
        }
    });
    const std::string input(32 * 1024, 'a');
    for (int i=0;i<3;++i) {
        Json request={{"type","response.create"},{"model","mock"},{"input",input},{"stream_id",std::to_string(i)}};
        socket.write(net::buffer(request.dump()));
    }
    reader.join();
    if (reader_failure) std::rethrow_exception(reader_failure);
    BOOST_REQUIRE_EQUAL(received.size(), 3u);
    for (const auto& item : received) {
        BOOST_CHECK_EQUAL(item.at("target").get<std::string>(), "/v1/responses");
        const auto& body = item.at("body");
        BOOST_CHECK_EQUAL(body.at("stream").get<bool>(), true);
        BOOST_CHECK(!body.contains("stream_id"));
        BOOST_REQUIRE_EQUAL(body.at("input").size(), 1u);
        BOOST_CHECK(body.at("input")[0].at("content") == input);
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
                    {"pseudonyms", {{"key_env", "TEST_PSEUDONYM_KEY"}}},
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
    auto reply_event = [&](tcp::socket& provider, const Json& event) {
        http::response<http::string_body> message{http::status::ok, 11};
        message.set(http::field::content_type, "text/event-stream");
        message.body() = "event: response.completed\ndata: " + event.dump() + "\n\n";
        message.prepare_payload();
        http::write(provider, message);
    };
    auto reply = [&](tcp::socket& provider, const Json& response) {
        reply_event(provider, Json{{"type", "response.completed"}, {"response", response}});
    };
    const auto key = camo::parse_pseudonym_key(std::string(64, 'a'));
    const auto token = [&](const std::string& value) {
        return camo::stable_token(key, "mock/" + root + "/v1", value);
    };
    const auto user = [&](const std::string& value) {
        return Json{{"role", "user"}, {"content", token(value)}};
    };
    auto start_turn = [&](const std::string& input, const Json& previous) {
        send({{"type", "response.create"}, {"model", "mock"}, {"input", input},
              {"previous_response_id", previous}});
        return read_post();
    };
    auto expect_input = [&](const Json& body, const Json& history, const std::string& input) {
        auto expected = history;
        expected.push_back(user(input));
        BOOST_REQUIRE_MESSAGE(body.at("input") == expected,
                              "for " << input << " token " << token(input) << " expected " << expected.dump()
                                      << " got " << body.at("input").dump());
    };

    Json request{{"type", "response.create"}, {"model", "mock"}, {"input", "first@example.org"},
                 {"generate", false}};
    send(request);
    const auto warm = socket_read().at("response").at("id");
    Json history = Json::array({user("first@example.org")});

    const std::vector<Json> wrong_id_responses{
        Json{{"id", 42}, {"output", Json::array()}},
        Json{{"id", nullptr}, {"output", Json::array()}},
        Json{{"id", true}, {"output", Json::array()}},
        Json{{"id", Json::array({"resp_bad"})}, {"output", Json::array()}},
        Json{{"id", Json{{"value", "resp_bad"}}}, {"output", Json::array()}},
        Json{{"output", Json::array()}},
    };
    // Wrong id types must leave the previous history untouched; repeat with
    // exact history snapshots after each completion.
    for (std::size_t i = 0; i < wrong_id_responses.size(); ++i) {
        const auto input = "wrong-id-" + std::to_string(i) + "@example.org";
        auto [provider, body] = start_turn(input, warm);
        expect_input(body, history, input);
        reply(provider, wrong_id_responses[i]);
        const auto completed = socket_read();
        BOOST_CHECK_EQUAL(completed.at("type"), "response.completed");
        BOOST_CHECK(completed.at("response") == wrong_id_responses[i]);
    }

    const Json output_item{{"id", "msg_1"},
                           {"type", "message"},
                           {"role", "assistant"},
                           {"content",
                            Json::array({{{"type", "output_text"}, {"text", "answer"}}})}};
    const std::vector<Json> invalid_output_responses{
        Json{{"id", "resp_bad"}},
        Json{{"id", "resp_bad"}, {"output", nullptr}},
        Json{{"id", "resp_bad"}, {"output", "not-an-array"}},
        Json{{"id", "resp_bad"}, {"output", 42}},
        Json{{"id", "resp_bad"}, {"output", Json{{"type", "message"}}}},
        Json{{"id", "resp_bad"}, {"output", Json::array({"garbage"})}},
        Json{{"id", "resp_bad"}, {"output", Json::array({42})}},
        Json{{"id", "resp_bad"},
             {"output", Json::array({output_item, nullptr})}},
    };
    for (std::size_t i = 0; i < invalid_output_responses.size(); ++i) {
        const auto input = "bad-output-" + std::to_string(i) + "@example.org";
        auto [provider, body] = start_turn(input, warm);
        expect_input(body, history, input);
        reply(provider, invalid_output_responses[i]);
        const auto completed = socket_read();
        BOOST_CHECK_EQUAL(completed.at("type"), "response.completed");
        BOOST_CHECK(completed.at("response") == invalid_output_responses[i]);
    }

    const std::vector<Json> malformed_events{
        Json{{"type", "response.completed"}},
        Json{{"type", "response.completed"}, {"response", nullptr}},
        Json{{"type", "response.completed"}, {"response", 42}},
        Json{{"type", "response.completed"}, {"response", "resp_bad"}},
        Json{{"type", "response.completed"}, {"response", Json::array()}},
    };
    for (std::size_t i = 0; i < malformed_events.size(); ++i) {
        const auto input = "bad-event-" + std::to_string(i) + "@example.org";
        auto [provider, body] = start_turn(input, warm);
        expect_input(body, history, input);
        reply_event(provider, malformed_events[i]);
        const auto completed = socket_read();
        BOOST_CHECK_EQUAL(completed.at("type"), "response.completed");
        if (malformed_events[i].contains("response"))
            BOOST_CHECK(completed.at("response") == malformed_events[i].at("response"));
        else BOOST_CHECK(!completed.contains("response"));
    }

    {
        const auto input = "fourth@example.org";
        auto [provider, body] = start_turn(input, warm);
        expect_input(body, history, input);
        const Json response{{"id", "resp_1"}, {"output", Json::array({output_item})}};
        reply(provider, response);
        const auto completed = socket_read();
        BOOST_CHECK(completed.at("response").at("id") == "resp_1");
        BOOST_CHECK(completed.at("response").at("output") == Json::array({output_item}));
        history.push_back(user(input));
        history.push_back(output_item);
    }
    {
        const auto input = "fifth@example.org";
        auto [provider, body] = start_turn(input, "resp_1");
        expect_input(body, history, input);
        const Json response{{"id", "resp_2"}, {"output", Json::array()}};
        reply(provider, response);
        BOOST_CHECK(socket_read().at("response") == response);
        history.push_back(user(input));
    }
    // A completion that reuses the current response id updates the stored
    // history exactly once instead of duplicating earlier entries.
    {
        const auto input = "sixth@example.org";
        auto [provider, body] = start_turn(input, "resp_2");
        expect_input(body, history, input);
        const Json extra{{"id", "msg_2"},
                         {"type", "message"},
                         {"role", "assistant"},
                         {"content",
                          Json::array({{{"type", "output_text"}, {"text", "again"}}})}};
        const Json response{{"id", "resp_2"}, {"output", Json::array({extra})}};
        reply(provider, response);
        BOOST_CHECK(socket_read().at("response") == response);
        history.push_back(user(input));
        history.push_back(extra);
    }
    {
        const auto input = "seventh@example.org";
        auto [provider, body] = start_turn(input, "resp_2");
        expect_input(body, history, input);
        const Json response{{"id", "resp_3"}, {"output", Json::array()}};
        reply(provider, response);
        BOOST_CHECK(socket_read().at("response") == response);
        history.push_back(user(input));
    }
    send({{"type", "response.create"}, {"model", "mock"}, {"input", "warmup@example.org"},
          {"generate", false}, {"previous_response_id", "resp_3"}});
    const auto warmed = socket_read();
    BOOST_CHECK(warmed.at("response").at("id") == "resp_3");
    history.push_back(user("warmup@example.org"));
    {
        const auto input = "final@example.org";
        auto [provider, body] = start_turn(input, "resp_3");
        expect_input(body, history, input);
        const Json response{{"id", "resp_4"}, {"output", Json::array()}};
        reply(provider, response);
        BOOST_CHECK(socket_read().at("response") == response);
    }
}
} // namespace
