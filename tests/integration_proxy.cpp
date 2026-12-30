// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#define BOOST_TEST_MODULE CamoAI_HTTP
#include "integration_fixture.hpp"
#include "core/pseudonyms.hpp"

namespace {
Json audit_events(net::io_context& io, const tcp::endpoint& endpoint, const std::string& provider,
                  std::size_t expected, std::size_t limit = 10) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(120);
    for (;;) {
        tcp::socket socket(io);
        socket.connect(endpoint);
        Request request{http::verb::get,
                       "/audit?provider=" + provider + "&since=0&limit=" + std::to_string(limit), 11};
        request.set(http::field::host, "localhost");
        request.set(http::field::authorization, "Bearer admin-key");
        http::write(socket, request);
        auto response = receive(socket);
        BOOST_REQUIRE_EQUAL(response.result_int(), 200u);
        auto events = Json::parse(response.body()).at("events");
        if (events.size() >= expected) return events;
        if (std::chrono::steady_clock::now() >= deadline) break;
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    BOOST_FAIL("Missing audit events for " + provider);
    return Json::array();
}
} // namespace

BOOST_AUTO_TEST_SUITE(integration)
BOOST_FIXTURE_TEST_CASE(compressed_requests, Fixture) {
    start(false);
    auto post = [&](std::string encoding, std::string bytes) {
        tcp::socket s(io);
        s.connect(endpoint);
        Request req{http::verb::post,chat,11};
        req.set(http::field::host,"localhost");
        req.set(http::field::content_type,"application/json");
        req.set(http::field::content_encoding,encoding);
        req.body() = std::move(bytes);
        req.prepare_payload();
        http::write(s,req);
        return s;
    };
    auto compress = [](std::string bytes, std::string codec) {
        std::string out(bytes.size()+256, '\0');
        if (codec == "zstd") {
            auto size = ZSTD_compress(out.data(),out.size(),bytes.data(),bytes.size(),1);
            BOOST_REQUIRE(!ZSTD_isError(size));
            out.resize(size);
        } else {
            z_stream z{};
            BOOST_REQUIRE_EQUAL(deflateInit2(&z,1,Z_DEFLATED,codec=="gzip"?31:15,8,Z_DEFAULT_STRATEGY),Z_OK);
            z.next_in = reinterpret_cast<Bytef*>(bytes.data());
            z.avail_in = bytes.size();
            z.next_out = reinterpret_cast<Bytef*>(out.data());
            z.avail_out = out.size();
            BOOST_REQUIRE_EQUAL(deflate(&z,Z_FINISH), Z_STREAM_END);
            out.resize(z.total_out);
            deflateEnd(&z);
        }
        return out;
    };
    for (auto codec : {"gzip","deflate","zstd"}) {
        auto body = compress(prompt().dump(),codec);
        auto client = post(codec,body);
        pollfd waiting[] = {{listener.native_handle(),POLLIN,0},{client.native_handle(),POLLIN,0}};
        BOOST_REQUIRE_MESSAGE(::poll(waiting,2,30000) > 0 && (waiting[0].revents & POLLIN),
                              "Expected a compressed request at the mock provider");
        Exchange up(listener);
        up.complete(up.token());
        BOOST_CHECK(receive(client).body().find(secret) != std::string::npos);
        BOOST_CHECK_EQUAL(local(post(codec,body+"X")).result_int(),400u);
        BOOST_CHECK_EQUAL(local(post(codec,body.substr(0,body.size()/2))).result_int(),400u);
        BOOST_CHECK_EQUAL(local(post(codec,compress(std::string(5000,'a'),codec))).result_int(),413u);
    }
    BOOST_CHECK_EQUAL(local(post("br","invalid")).result_int(),415u);
}


BOOST_FIXTURE_TEST_CASE(encoded_response_keys, Fixture) {
    const auto root = "http://127.0.0.1:" + std::to_string(listener.local_endpoint().port());
    proxy.launch({{"management",{{"enabled",true}}},{"encoded",{{"enabled",true}}},{"providers",{{"mock",{{"base_url",root+"/v1"}}}}},
                  {"default_provider","mock"},{"fallback_provider","mock"}},root);
    endpoint = {net::ip::address_v4::loopback(), proxy.port()};
    auto body = Json::parse(R"({"model":"mock","input":[{"type":"message","role":"user","content":"hello"}]})");
    for (auto key : {"person%40example.org","cGVyc29uQGV4YW1wbGUub3Jn"}) {
        auto sensitive = body;
        sensitive["input"][0][key] = "x";
        auto rejected = local(send(sensitive,"/v1/responses"));
        BOOST_REQUIRE_EQUAL(rejected.result_int(),403u);
        BOOST_CHECK(Json::parse(rejected.body()).at("error").at("code")=="encoded_policy_blocked");
    }
    auto check = [&](Json item, const char* code) {
        Json input{{"model","mock"},{"input",Json::array({item})}};
        auto response = local(send(input,"/v1/responses"));
        BOOST_REQUIRE_EQUAL(response.result_int(),403u);
        BOOST_CHECK(!response.body().contains("example.org"));
        BOOST_CHECK(Json::parse(response.body()).at("error").at("code")==code);
        BOOST_CHECK(recorded(code).at("decision")=="blocked");
        BOOST_CHECK(recorded(code,"/logs").at("status")==403);
        auto metrics = local(send({},"/metrics","","application/json",http::verb::get));
        BOOST_CHECK(metrics.body().contains(std::string("camoai_request_errors_total{code=\"")+code+"\"} 1\n"));
    };
    check({{"person@example.org","x"}},"sensitive_object_key");
    check({{"signature","person@example.org"}},"sensitive_opaque_content");
    check({{"type","thinking"},{"thinking","person@example.org"},{"signature","sig"}},"sensitive_signed_content");
    auto identifier = local(send({{"model","sk-proj-0123456789abcdefghijklmnop"},{"input","hello"}},"/v1/responses"));
    BOOST_REQUIRE_EQUAL(identifier.result_int(),403u);
    BOOST_CHECK(Json::parse(identifier.body()).at("error").at("code")=="sensitive_identifier");
    BOOST_CHECK(recorded("sensitive_identifier").at("decision")=="blocked");
    BOOST_CHECK(local(send({},"/metrics","","application/json",http::verb::get)).body()
                    .contains("camoai_request_errors_total{code=\"sensitive_identifier\"} 1\n"));
    auto request = send(body,"/v1/responses");
    Exchange upstream(listener);
    BOOST_CHECK(upstream.body == body);
    upstream.reply(R"({"output":[]})");
    BOOST_CHECK_EQUAL(receive(request).result_int(),200u);
}

BOOST_FIXTURE_TEST_CASE(connection_limit_is_distinct, Fixture) {
    const auto root = "http://127.0.0.1:" + std::to_string(listener.local_endpoint().port());
    proxy.launch({{"disabled", {"aws"}},
                  {"patterns", {{"customer", "CUST-[0-9]{6}"}, {"domain", "intranet[.]corp[.]example"}}},
                  {"providers", {{"mock", {{"base_url", root + "/v1"}, {"api_key_env", "FIRST_KEY"}}}}},
                  {"default_provider", "mock"}, {"fallback_provider", "mock"},
                  {"server", {{"workers", 2}, {"max_connections", 1}, {"max_concurrent_requests", 2}}}},
                 root);
    endpoint = {net::ip::address_v4::loopback(), proxy.port()};
    auto health = [&] {
        return local(send({}, "/healthz", "", "application/json", http::verb::get, true));
    };
    tcp::socket connection(io);
    connection.connect(endpoint);
    auto send_on_connection = [&](http::verb method, std::string path, Json body, bool close) {
        Request request{method, path, 11};
        request.set(http::field::host, "127.0.0.1:" + std::to_string(endpoint.port()));
        request.set(http::field::authorization, "Bearer ignored");
        request.set(http::field::content_type, "application/json");
        if (close) request.set(http::field::connection, "close");
        if (method == http::verb::post) request.body() = body.dump();
        request.prepare_payload();
        http::write(connection, request);
    };
    // Reuse the connection for the held request so closing the health check
    // cannot race releasing the single connection slot.
    send_on_connection(http::verb::get, "/healthz", {}, false);
    BOOST_REQUIRE_EQUAL(receive(connection).result_int(), 200u);
    // Gate the request on the mock provider so the proxy connection is
    // provably accepted and occupies the single connection slot while request
    // concurrency (up to 2) is still available.
    send_on_connection(http::verb::post, chat, prompt(), true);
    Exchange upstream(listener);
    auto rejected = health();
    BOOST_REQUIRE_EQUAL(rejected.result_int(), 503u);
    BOOST_CHECK_EQUAL(Json::parse(rejected.body()).at("error").at("code"), "overloaded");
    upstream.complete(upstream.token());
    auto completed = receive(connection);
    BOOST_REQUIRE_EQUAL(completed.result_int(), 200u);
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    unsigned status = 0;
    while ((status = health().result_int()) != 200u && std::chrono::steady_clock::now() < deadline)
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    BOOST_CHECK_EQUAL(status, 200u);
    proxy.terminate_cleanly();
}

BOOST_FIXTURE_TEST_CASE(error_metrics_without_management, Fixture) {
    const auto root = "http://127.0.0.1:" + std::to_string(listener.local_endpoint().port());
    proxy.launch({{"disabled", {"aws"}},
                  {"patterns", {{"customer", "CUST-[0-9]{6}"}, {"domain", "intranet[.]corp[.]example"}}},
                  {"server", {{"workers", 1}, {"max_connections", 4}, {"max_concurrent_requests", 1}}}}, root);
    endpoint = {net::ip::address_v4::loopback(), proxy.port()};
    auto body = prompt();
    body["tools"] = Json::array();
    BOOST_CHECK_EQUAL(local(send(body)).result_int(), 400u);
    auto metrics = local(send({}, "/metrics", "", "application/json", http::verb::get));
    BOOST_REQUIRE_EQUAL(metrics.result_int(), 200u);
    BOOST_CHECK(metrics.body().contains("camoai_request_errors_total{code=\"invalid_request\"} 1\n"));
    proxy.terminate_cleanly();
}

BOOST_FIXTURE_TEST_CASE(http_keep_alive_frees_worker, Fixture) {
    const auto root = "http://127.0.0.1:" + std::to_string(listener.local_endpoint().port());
    proxy.launch({{"disabled", {"aws"}},
                  {"patterns", {{"customer", "CUST-[0-9]{6}"}, {"domain", "intranet[.]corp[.]example"}}},
                  {"server", {{"workers", 1}, {"max_connections", 2}, {"max_concurrent_requests", 1},
                              {"client_timeout_seconds", 2}}}}, root);
    endpoint = {net::ip::address_v4::loopback(), proxy.port()};
    tcp::socket keep(io);
    keep.connect(endpoint);
    const auto request = [&] {
        Request value{http::verb::post, chat, 11};
        value.set(http::field::host, "127.0.0.1:" + std::to_string(endpoint.port()));
        value.set(http::field::content_type, "application/json");
        value.keep_alive(true);
        value.body() = prompt().dump();
        value.prepare_payload();
        return value;
    };
    http::write(keep, request());
    Exchange first(listener);
    first.complete(first.token());
    const auto first_response = receive(keep);
    BOOST_CHECK_EQUAL(first_response.result_int(), 200u);
    BOOST_CHECK(first_response.keep_alive());
    BOOST_CHECK_EQUAL(local(send({}, "/healthz", "", "application/json", http::verb::get)).result_int(), 200u);
    http::write(keep, request());
    Exchange second(listener);
    second.complete(second.token());
    const auto second_response = receive(keep);
    BOOST_CHECK_EQUAL(second_response.result_int(), 200u);
    BOOST_CHECK(second_response.keep_alive());
    proxy.terminate_cleanly();
}

BOOST_FIXTURE_TEST_CASE(keep_alive_hub_trims_large_buffers, Fixture) {
    constexpr int connections = 24;
    constexpr std::size_t body_size = 950000;
    const auto root = "http://127.0.0.1:" + std::to_string(listener.local_endpoint().port());
    proxy.launch({{"disabled", {"aws"}},
                  {"patterns", {{"customer", "CUST-[0-9]{6}"}, {"domain", "intranet[.]corp[.]example"}}},
                  {"providers", {{"mock", {{"base_url", root + "/v1"}}}}},
                  {"default_provider", "mock"}, {"fallback_provider", "mock"},
                  {"server", {{"workers", 1}, {"max_connections", connections + 4},
                              {"max_concurrent_requests", 1}, {"max_request_bytes", 2 * 1024 * 1024},
                              {"client_timeout_seconds", 600}, {"keep_alive_timeout_seconds", 600}}}},
                 root);
    endpoint = {net::ip::address_v4::loopback(), proxy.port()};
    BOOST_REQUIRE_EQUAL(local(send({}, "/healthz", "", "application/json", http::verb::get, true)).result_int(), 200u);
    const auto post_large = [&](tcp::socket& socket, int index) {
        auto body = prompt();
        body["messages"][0]["content"] = std::string(body_size, static_cast<char>('a' + index % 26));
        Request request{http::verb::post, chat, 11};
        request.set(http::field::host, "127.0.0.1:" + std::to_string(endpoint.port()));
        request.set(http::field::authorization, first_key);
        request.set(http::field::content_type, "application/json");
        request.keep_alive(true);
        request.body() = body.dump();
        request.prepare_payload();
        http::write(socket, request);
        Exchange upstream(listener);
        upstream.complete("ok");
        const auto response = receive(socket);
        BOOST_REQUIRE_EQUAL(response.result_int(), 200u);
        BOOST_REQUIRE(response.keep_alive());
    };
    std::vector<tcp::socket> parked;
    parked.reserve(connections);
    for (int i = 0; i < connections; ++i) {
        tcp::socket socket(io);
        socket.connect(endpoint);
        post_large(socket, i);
        parked.push_back(std::move(socket));
    }
    auto metric = [&](std::string_view name) {
        const auto response = local(send({}, "/metrics", "", "application/json", http::verb::get, true));
        BOOST_REQUIRE_EQUAL(response.result_int(), 200u);
        const auto body = response.body();
        const auto line = "\n" + std::string(name) + " ";
        auto position = body.find(line);
        if (position == std::string::npos && body.starts_with(std::string(name) + " ")) position = 0;
        else if (position != std::string::npos) position += 1;
        BOOST_REQUIRE_MESSAGE(position != std::string::npos, "Missing metric " << name);
        const auto begin = position + name.size() + 1;
        const auto end = body.find('\n', begin);
        return std::stoll(body.substr(begin, end == std::string::npos ? end : end - begin));
    };
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    long active = 0, keep_alive = 0, buffer_bytes = 0;
    for (;;) {
        active = metric("camoai_connections_active");
        keep_alive = metric("camoai_keepalive_clients");
        buffer_bytes = metric("camoai_keepalive_buffer_bytes");
        if ((keep_alive >= connections && active >= keep_alive &&
             buffer_bytes <= keep_alive * 64L * 1024) ||
            std::chrono::steady_clock::now() >= deadline)
            break;
        std::this_thread::sleep_for(std::chrono::milliseconds(25));
    }
    BOOST_CHECK_MESSAGE(keep_alive >= connections,
                        "Expected parked keep-alive clients, got " << keep_alive);
    BOOST_CHECK_MESSAGE(active >= keep_alive,
                        "Active connection metric " << active << " below parked " << keep_alive);
    BOOST_CHECK_MESSAGE(buffer_bytes <= keep_alive * 64L * 1024,
                        "Keep-alive clients retained large request buffers: " << buffer_bytes
                            << " bytes across " << keep_alive << " clients");
    tcp::socket reused = std::move(parked.front());
    Request request{http::verb::post, chat, 11};
    request.set(http::field::host, "127.0.0.1:" + std::to_string(endpoint.port()));
    request.set(http::field::authorization, first_key);
    request.set(http::field::content_type, "application/json");
    request.keep_alive(true);
    request.body() = prompt().dump();
    request.prepare_payload();
    http::write(reused, request);
    Exchange upstream(listener);
    upstream.complete("ok");
    const auto response = receive(reused);
    BOOST_CHECK_EQUAL(response.result_int(), 200u);
    BOOST_CHECK(response.keep_alive());
    proxy.terminate_cleanly();
}

BOOST_FIXTURE_TEST_CASE(keep_alive_idle_eviction, Fixture) {
    const auto root = "http://127.0.0.1:" + std::to_string(listener.local_endpoint().port());
    proxy.launch({{"disabled", {"aws"}},
                  {"patterns", {{"customer", "CUST-[0-9]{6}"}, {"domain", "intranet[.]corp[.]example"}}},
                  {"server", {{"workers", 1}, {"max_connections", 1}, {"max_concurrent_requests", 1},
                              {"client_timeout_seconds", 3}, {"keep_alive_timeout_seconds", 3}}}}, root);
    endpoint = {net::ip::address_v4::loopback(), proxy.port()};
    tcp::socket keep(io);
    keep.connect(endpoint);
    Request request{http::verb::post, chat, 11};
    request.set(http::field::host, "127.0.0.1:" + std::to_string(endpoint.port()));
    request.set(http::field::content_type, "application/json");
    request.keep_alive(true);
    request.body() = prompt().dump();
    request.prepare_payload();
    http::write(keep, request);
    Exchange first(listener);
    first.complete(first.token());
    const auto response = receive(keep);
    BOOST_CHECK_EQUAL(response.result_int(), 200u);
    BOOST_CHECK(response.keep_alive());
    unsigned health_status = 0;
    const auto health_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(120);
    while ((health_status = local(send({}, "/healthz", "", "application/json", http::verb::get)).result_int()) != 200u &&
           std::chrono::steady_clock::now() < health_deadline)
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    BOOST_CHECK_EQUAL(health_status, 200u);
    keep.non_blocking(true);
    char byte{};
    beast::error_code error;
    const auto closed = std::chrono::steady_clock::now() + std::chrono::seconds(120);
    std::size_t read = 0;
    while (std::chrono::steady_clock::now() < closed) {
        read = keep.read_some(net::buffer(&byte, 1), error);
        if (error == net::error::eof || error == net::error::connection_reset) break;
        if (error != net::error::would_block && error != net::error::try_again) break;
        error.clear();
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    BOOST_CHECK((error == net::error::eof || error == net::error::connection_reset) && read == 0);
    proxy.terminate_cleanly();
}

BOOST_FIXTURE_TEST_CASE(shutdown_grace_does_not_delay_idle_exit, Fixture) {
    const auto root = "http://127.0.0.1:" + std::to_string(listener.local_endpoint().port());
    proxy.launch({{"disabled", {"aws"}},
                  {"server", {{"workers", 1}, {"max_connections", 2}, {"max_concurrent_requests", 1},
                              {"shutdown_grace_seconds", 30}}}}, root);
    BOOST_CHECK_GT(proxy.port(), 0);
    const auto start = std::chrono::steady_clock::now();
    proxy.terminate_cleanly();
    const auto elapsed = std::chrono::steady_clock::now() - start;
    BOOST_CHECK_LT(std::chrono::duration_cast<std::chrono::seconds>(elapsed).count(), 5);
}

BOOST_FIXTURE_TEST_CASE(shutdown_grace_deadline_covers_slow_upload, Fixture) {
    const auto root = "http://127.0.0.1:" + std::to_string(listener.local_endpoint().port());
    proxy.launch({{"disabled", {"aws"}},
                  {"server", {{"workers", 1}, {"max_connections", 2}, {"max_concurrent_requests", 1},
                              {"shutdown_grace_seconds", 1}}}}, root);
    endpoint = {net::ip::address_v4::loopback(), proxy.port()};
    tcp::socket slow(io);
    slow.connect(endpoint);
    const std::string partial = "POST " + chat + " HTTP/1.1\r\nHost: localhost\r\n"
                                "Content-Type: application/json\r\nContent-Length: 1000\r\n\r\n{\"messages\":";
    net::write(slow, net::buffer(partial));
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    const auto start = std::chrono::steady_clock::now();
    proxy.terminate_cleanly();
    const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - start).count();
    BOOST_CHECK_GE(elapsed, 900);
    BOOST_CHECK_LT(elapsed, 4000);
}

BOOST_FIXTURE_TEST_CASE(shutdown_grace_completes_in_flight_upload, Fixture) {
    const auto root = "http://127.0.0.1:" + std::to_string(listener.local_endpoint().port());
    proxy.launch({{"disabled", {"aws"}},
                  {"patterns", {{"customer", "CUST-[0-9]{6}"},
                                {"domain", "intranet[.]corp[.]example"}}},
                  {"server", {{"workers", 1}, {"max_connections", 2}, {"max_concurrent_requests", 1},
                              {"shutdown_grace_seconds", 10}}}}, root);
    endpoint = {net::ip::address_v4::loopback(), proxy.port()};
    const auto body = prompt().dump();
    const auto headers = "POST " + chat + " HTTP/1.1\r\nHost: localhost\r\n"
                         "Content-Type: application/json\r\nContent-Length: " +
                         std::to_string(body.size()) + "\r\n\r\n";
    const auto split = body.size() / 2;
    tcp::socket slow(io);
    slow.connect(endpoint);
    net::write(slow, net::buffer(headers + body.substr(0, split)));
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    proxy.request_termination();
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    net::write(slow, net::buffer(body.substr(split)));
    Exchange upstream(listener);
    upstream.complete("safe");
    const auto response = receive(slow);
    BOOST_CHECK_EQUAL(response.result_int(), 200u);
    proxy.await_clean_exit();
}

BOOST_FIXTURE_TEST_CASE(shutdown_grace_drains_parked_keep_alive_request, Fixture) {
    const auto root = "http://127.0.0.1:" + std::to_string(listener.local_endpoint().port());
    proxy.launch({{"disabled", {"aws"}},
                  {"server", {{"workers", 1}, {"max_connections", 2}, {"max_concurrent_requests", 1},
                              {"keep_alive_timeout_seconds", 30},
                              {"shutdown_grace_seconds", 10}}}}, root);
    endpoint = {net::ip::address_v4::loopback(), proxy.port()};
    const auto request = [&] {
        Request value{http::verb::get, "/healthz", 11};
        value.set(http::field::host, "127.0.0.1:" + std::to_string(endpoint.port()));
        value.keep_alive(true);
        value.prepare_payload();
        return value;
    };
    tcp::socket keep(io);
    keep.connect(endpoint);
    http::write(keep, request());
    BOOST_REQUIRE_EQUAL(receive(keep).result_int(), 200u);
    http::write(keep, request());
    proxy.request_termination();
    BOOST_CHECK_EQUAL(receive(keep).result_int(), 200u);
    proxy.await_clean_exit();
}

BOOST_FIXTURE_TEST_CASE(shutdown_cancels_upstream_retry_wait, Fixture) {
    const auto root = "http://127.0.0.1:" + std::to_string(listener.local_endpoint().port());
    proxy.launch({{"disabled", {"aws"}},
                  {"providers", {{"mock", {{"base_url", root + "/v1"}, {"api_key_env", "FIRST_KEY"}}}}},
                  {"default_provider", "mock"}, {"fallback_provider", "mock"},
                  {"server", {{"workers", 1}, {"max_connections", 2}, {"max_concurrent_requests", 1},
                              {"upstream_max_attempts", 4}, {"upstream_retry_backoff_ms", 3000},
                              {"shutdown_grace_seconds", 0}}}}, root);
    endpoint = {net::ip::address_v4::loopback(), proxy.port()};
    auto client = send({}, "/v1/models", "", "application/json", http::verb::get);
    Exchange upstream(listener, http::verb::get);
    upstream.reply("{}", 503);
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    const auto start = std::chrono::steady_clock::now();
    proxy.terminate_cleanly();
    const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - start).count();
    BOOST_CHECK_LT(elapsed, 2500);
    pollfd pending{listener.native_handle(), POLLIN, 0};
    BOOST_CHECK_EQUAL(::poll(&pending, 1, 200), 0);
}

BOOST_FIXTURE_TEST_CASE(second_shutdown_signal_forces_immediate_exit, Fixture) {
    const auto root = "http://127.0.0.1:" + std::to_string(listener.local_endpoint().port());
    proxy.launch({{"disabled", {"aws"}},
                  {"server", {{"workers", 1}, {"max_connections", 2}, {"max_concurrent_requests", 1},
                              {"shutdown_grace_seconds", 30}}}}, root);
    endpoint = {net::ip::address_v4::loopback(), proxy.port()};
    tcp::socket slow(io);
    slow.connect(endpoint);
    const std::string partial = "POST " + chat + " HTTP/1.1\r\nHost: localhost\r\n"
                                "Content-Type: application/json\r\nContent-Length: 1000\r\n\r\n{\"messages\":";
    net::write(slow, net::buffer(partial));
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    proxy.request_termination();
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    const auto start = std::chrono::steady_clock::now();
    proxy.request_termination();
    proxy.await_clean_exit();
    const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - start).count();
    BOOST_CHECK_LT(elapsed, 4000);
}

BOOST_FIXTURE_TEST_CASE(keep_alive_max_requests_closes_connection, Fixture) {
    const auto root = "http://127.0.0.1:" + std::to_string(listener.local_endpoint().port());
    proxy.launch({{"disabled", {"aws"}},
                  {"server", {{"workers", 1}, {"max_connections", 2}, {"max_concurrent_requests", 1},
                              {"keep_alive_max_requests", 2}}}}, root);
    endpoint = {net::ip::address_v4::loopback(), proxy.port()};
    auto request = [&] {
        Request value{http::verb::get, "/healthz", 11};
        value.set(http::field::host, "127.0.0.1:" + std::to_string(endpoint.port()));
        value.keep_alive(true);
        value.prepare_payload();
        return value;
    };
    tcp::socket keep(io);
    keep.connect(endpoint);
    http::write(keep, request());
    const auto first = receive(keep);
    BOOST_REQUIRE_EQUAL(first.result_int(), 200u);
    BOOST_CHECK(first.keep_alive());
    http::write(keep, request());
    const auto second = receive(keep);
    BOOST_REQUIRE_EQUAL(second.result_int(), 200u);
    BOOST_CHECK(!second.keep_alive());
    keep.non_blocking(true);
    char byte{};
    beast::error_code error;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    std::size_t read = 0;
    while (std::chrono::steady_clock::now() < deadline) {
        read = keep.read_some(net::buffer(&byte, 1), error);
        if (error == net::error::eof || error == net::error::connection_reset) break;
        if (error != net::error::would_block && error != net::error::try_again) break;
        error.clear();
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    BOOST_CHECK((error == net::error::eof || error == net::error::connection_reset) && read == 0);
    proxy.terminate_cleanly();
}

BOOST_FIXTURE_TEST_CASE(overload_retry_after_header, Fixture) {
    const auto root = "http://127.0.0.1:" + std::to_string(listener.local_endpoint().port());
    proxy.launch({{"disabled", {"aws"}},
                  {"patterns", {{"customer", "CUST-[0-9]{6}"}, {"domain", "intranet[.]corp[.]example"}}},
                  {"providers", {{"mock", {{"base_url", root + "/v1"}, {"api_key_env", "FIRST_KEY"}}}}},
                  {"default_provider", "mock"}, {"fallback_provider", "mock"},
                  {"server", {{"workers", 2}, {"max_connections", 1}, {"max_concurrent_requests", 2},
                              {"overload_retry_after_seconds", 7}}}}, root);
    endpoint = {net::ip::address_v4::loopback(), proxy.port()};
    auto health = [&] {
        return local(send({}, "/healthz", "", "application/json", http::verb::get, true));
    };
    tcp::socket connection(io);
    connection.connect(endpoint);
    Request request{http::verb::post, chat, 11};
    request.set(http::field::host, "127.0.0.1:" + std::to_string(endpoint.port()));
    request.set(http::field::content_type, "application/json");
    request.set(http::field::connection, "close");
    request.body() = prompt().dump();
    request.prepare_payload();
    http::write(connection, request);
    Exchange upstream(listener);
    const auto rejected = health();
    BOOST_REQUIRE_EQUAL(rejected.result_int(), 503u);
    BOOST_CHECK_EQUAL(Json::parse(rejected.body()).at("error").at("code"), "overloaded");
    BOOST_CHECK_EQUAL(rejected["Retry-After"], "7");
    upstream.complete(upstream.token());
    BOOST_CHECK_EQUAL(receive(connection).result_int(), 200u);
    proxy.terminate_cleanly();
}

BOOST_FIXTURE_TEST_CASE(keep_alive_idle_timeout, Fixture) {
    const auto root = "http://127.0.0.1:" + std::to_string(listener.local_endpoint().port());
    proxy.launch({{"disabled", {"aws"}},
                  {"patterns", {{"customer", "CUST-[0-9]{6}"}, {"domain", "intranet[.]corp[.]example"}}},
                  {"server", {{"workers", 1}, {"max_connections", 2}, {"max_concurrent_requests", 1},
                              {"client_timeout_seconds", 30},
                              {"keep_alive_timeout_seconds", 1}}}}, root);
    endpoint = {net::ip::address_v4::loopback(), proxy.port()};
    tcp::socket keep(io);
    keep.connect(endpoint);
    Request request{http::verb::post, chat, 11};
    request.set(http::field::host, "127.0.0.1:" + std::to_string(endpoint.port()));
    request.set(http::field::content_type, "application/json");
    request.keep_alive(true);
    request.body() = prompt().dump();
    request.prepare_payload();
    http::write(keep, request);
    Exchange first(listener);
    first.complete(first.token());
    BOOST_REQUIRE_EQUAL(receive(keep).result_int(), 200u);
    keep.non_blocking(true);
    char byte{};
    beast::error_code error;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(120);
    std::size_t read = 0;
    while (std::chrono::steady_clock::now() < deadline) {
        read = keep.read_some(net::buffer(&byte, 1), error);
        if (error == net::error::eof || error == net::error::connection_reset) break;
        if (error != net::error::would_block && error != net::error::try_again) break;
        error.clear();
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    BOOST_CHECK((error == net::error::eof || error == net::error::connection_reset) && read == 0);
    proxy.terminate_cleanly();
}
BOOST_FIXTURE_TEST_CASE(passthrough_streaming, Fixture) {
    const auto root = "http://127.0.0.1:" + std::to_string(listener.local_endpoint().port());
    proxy.launch({{"management", {{"enabled", true}}},
                  {"enforcement", "passthrough"},
                  {"server", {{"workers", 1}, {"max_connections", 4}, {"max_concurrent_requests", 1},
                              {"stream_workers", 1}, {"client_timeout_seconds", 2}, {"upstream_timeout_seconds", 5}}}},
                 root);
    endpoint = {net::ip::address_v4::loopback(), proxy.port()};
    auto body = prompt("mock", true);
    body["stream_options"] = {{"include_usage", true}};
    auto client = send(body);
    test::ReadDeadline client_deadline(client.native_handle());
    tcp::socket provider = test::accept(listener);
    test::ReadDeadline provider_deadline(provider.native_handle());
    beast::flat_buffer upstream_buffer;
    Request upstream_request;
    http::read(provider, upstream_buffer, upstream_request);
    BOOST_CHECK(upstream_request.body().find(secret) != std::string::npos);
    BOOST_CHECK(upstream_request[http::field::accept] == "text/event-stream");
    const std::string headers = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nConnection: close\r\n\r\n";
    net::write(provider, net::buffer(headers + frame("passthrough stream")));
    beast::flat_buffer client_buffer;
    http::response_parser<http::string_body> parser;
    test::ReadDeadline read_deadline(client.native_handle());
    while (!parser.is_done() &&
           parser.get().body().find("passthrough stream") == std::string::npos) {
        http::read_some(client, client_buffer, parser);
    }
    BOOST_REQUIRE_EQUAL(parser.get().result_int(), 200u);
    BOOST_CHECK(parser.get()[http::field::content_type].starts_with("text/event-stream"));
    BOOST_CHECK(parser.get().body().find("passthrough stream") != std::string::npos);
    net::write(provider, net::buffer(frame("", "stop") + "data: [DONE]\n\n"));
    boost::system::error_code ignored;
    provider.shutdown(tcp::socket::shutdown_both, ignored);
    provider.close(ignored);
    http::read(client, client_buffer, parser);
    BOOST_CHECK(parser.get().body().ends_with("data: [DONE]\n\n"));
    proxy.terminate_cleanly();
}
BOOST_FIXTURE_TEST_CASE(passthrough_gemini_streaming, Fixture) {
    const auto root = "http://127.0.0.1:" + std::to_string(listener.local_endpoint().port());
    proxy.launch({{"management", {{"enabled", true}}},
                  {"enforcement", "passthrough"},
                  {"providers", {{"mock", {{"base_url", root + "/v1beta"}}}}},
                  {"default_provider", "mock"}, {"fallback_provider", "mock"}, {"gemini", "mock"},
                  {"server", {{"workers", 1}, {"max_connections", 4}, {"max_concurrent_requests", 1},
                              {"stream_workers", 1}, {"client_timeout_seconds", 2}, {"upstream_timeout_seconds", 5}}}},
                 root);
    endpoint = {net::ip::address_v4::loopback(), proxy.port()};
    Json body{{"contents", Json::array({{{"parts", Json::array({{{"text", "gemini passthrough"}}})}}})}};
    const std::string path = "/v1beta/models/gemini-2.5-flash:streamGenerateContent?alt=sse";
    auto client = send(body, path);
    test::ReadDeadline client_deadline(client.native_handle());
    tcp::socket provider = test::accept(listener);
    test::ReadDeadline provider_deadline(provider.native_handle());
    beast::flat_buffer upstream_buffer;
    Request upstream_request;
    http::read(provider, upstream_buffer, upstream_request);
    BOOST_CHECK(upstream_request.target() == path);
    BOOST_CHECK(upstream_request[http::field::accept] == "text/event-stream");
    const std::string headers = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nConnection: close\r\n\r\n";
    net::write(provider, net::buffer(headers + frame("passthrough gemini stream")));
    beast::flat_buffer client_buffer;
    http::response_parser<http::string_body> parser;
    test::ReadDeadline read_deadline(client.native_handle());
    while (!parser.is_done() &&
           parser.get().body().find("passthrough gemini stream") == std::string::npos) {
        http::read_some(client, client_buffer, parser);
    }
    BOOST_REQUIRE_EQUAL(parser.get().result_int(), 200u);
    BOOST_CHECK(parser.get()[http::field::content_type].starts_with("text/event-stream"));
    BOOST_CHECK(parser.get().body().find("passthrough gemini stream") != std::string::npos);
    net::write(provider, net::buffer(frame("", "stop") + "data: [DONE]\n\n"));
    boost::system::error_code ignored;
    provider.shutdown(tcp::socket::shutdown_both, ignored);
    provider.close(ignored);
    http::read(client, client_buffer, parser);
    BOOST_CHECK(parser.get().body().ends_with("data: [DONE]\n\n"));
    proxy.terminate_cleanly();
}
BOOST_FIXTURE_TEST_CASE(stream_handoff_frees_http_worker, Fixture) {
    const auto root = "http://127.0.0.1:" + std::to_string(listener.local_endpoint().port());
    proxy.launch({{"management", {{"enabled", true}}},
                  {"disabled", {"aws"}},
                  {"patterns", {{"customer", "CUST-[0-9]{6}"}, {"domain", "intranet[.]corp[.]example"}}},
                  {"server", {{"workers", 1}, {"max_connections", 4}, {"max_concurrent_requests", 1},
                              {"stream_workers", 1}, {"client_timeout_seconds", 2}, {"upstream_timeout_seconds", 5}}}},
                 root);
    endpoint = {net::ip::address_v4::loopback(), proxy.port()};
    auto body = prompt("mock", true);
    body["stream_options"] = {{"include_usage", true}};
    auto client = send(body);
    Exchange provider(listener);
    const auto id = provider.token();
    const std::string headers = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nConnection: close\r\n\r\n";
    provider.write(headers + frame("Result: " + id.substr(0, 10)));
    beast::flat_buffer buffer;
    http::response_parser<http::string_body> parser;
    test::ReadDeadline read_deadline(client.native_handle());
    while (!parser.is_done() && parser.get().body().find("\n\n") == std::string::npos)
        http::read_some(client, buffer, parser);
    BOOST_REQUIRE_EQUAL(parser.get().result_int(), 200u);
    BOOST_CHECK_EQUAL(local(send({}, "/healthz", "", "application/json", http::verb::get)).result_int(), 200u);
    auto rejected = local(send(prompt("mock", true)));
    BOOST_REQUIRE_EQUAL(rejected.result_int(), 503u);
    BOOST_CHECK(Json::parse(rejected.body()).at("error").at("code") == "overloaded");
    client.set_option(tcp::socket::linger(true, 0));
    client.close();
    provider.write(frame("late chunk"));
    pollfd released{provider.socket.native_handle(), POLLIN, 0};
    BOOST_REQUIRE_GT(::poll(&released, 1, 30000), 0);
    char byte{};
    beast::error_code ec;
    provider.socket.read_some(net::buffer(&byte, 1), ec);
    BOOST_CHECK(ec == net::error::eof || ec == net::error::connection_reset);
    proxy.terminate_cleanly();
}

BOOST_FIXTURE_TEST_CASE(stream_handoff, Fixture) {
    proxy.launch({{"management",{{"enabled",true},{"max_streams",4}}},
                  {"discovery",{{"enabled",true}}}},
                 "http://127.0.0.1:" + std::to_string(listener.local_endpoint().port()));
    endpoint = {net::ip::address_v4::loopback(), proxy.port()};
    auto get = [&](const char* path) {
        tcp::socket socket(io);
        socket.connect(endpoint);
        Request request{http::verb::get,path,11};
        request.set(http::field::host,"localhost");
        request.set(http::field::authorization,"Bearer admin-key");
        http::write(socket,request);
        return socket;
    };
    auto drained = [&] {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(120);
        for (;;) {
            // Wake management readers without waiting for the heartbeat.
            (void)local(get("/unknown-route"));
            auto response = local(get("/stats"));
            if (response.result_int()==200 && Json::parse(response.body()).at("streams")==0) return true;
            if (std::chrono::steady_clock::now() >= deadline) return false;
            usleep(20000);
        }
    };
    for (auto path : {"/logs/stream","/audit/stream","/discovery/stream"}) {
        auto socket = get(path);
        // Observe registration on a separate connection before resetting the unread stream.
        const auto deadline = std::chrono::steady_clock::now()+std::chrono::seconds(120);
        while (Json::parse(local(get("/stats")).body()).at("streams") != 1) {
            BOOST_REQUIRE(std::chrono::steady_clock::now()<deadline);
            usleep(10000);
        }
        socket.set_option(tcp::socket::linger(true,0));
        socket.close();
        BOOST_REQUIRE(drained());
    }
    std::vector<tcp::socket> streams;
    for (auto path : {"/logs/stream","/audit/stream","/discovery/stream"}) {
        auto& socket = streams.emplace_back(get(path));
        test::ReadDeadline deadline(socket.native_handle());
        beast::flat_buffer buffer;
        http::response_parser<http::string_body> parser;
        http::read_header(socket,buffer,parser);
        BOOST_REQUIRE_EQUAL(parser.get().result_int(),200u);
        http::read_some(socket,buffer,parser);
        socket.set_option(tcp::socket::linger(true,0));
    }
    BOOST_REQUIRE(Json::parse(local(get("/stats")).body()).at("streams")==3);
    streams.clear();
    BOOST_REQUIRE(drained());
    auto active_stream = get("/logs/stream");
    test::ReadDeadline deadline(active_stream.native_handle());
    beast::flat_buffer buffer;
    http::response_parser<http::string_body> parser;
    http::read_header(active_stream,buffer,parser);
    BOOST_REQUIRE_EQUAL(parser.get().result_int(),200u);
    auto starting_stream = get("/discovery/stream");
    test::ReadDeadline discovery_deadline(starting_stream.native_handle());
    beast::flat_buffer discovery_buffer;
    http::response_parser<http::string_body> discovery_parser;
    http::read_header(starting_stream,discovery_buffer,discovery_parser);
    BOOST_REQUIRE_EQUAL(discovery_parser.get().result_int(),200u);
    BOOST_REQUIRE(Json::parse(local(get("/stats")).body()).at("streams")==2);
    proxy.terminate_cleanly();
}
BOOST_AUTO_TEST_SUITE_END()
BOOST_FIXTURE_TEST_CASE(providers, Fixture) {
    check_providers(false);
}

BOOST_FIXTURE_TEST_CASE(gateway, Fixture) {
    check_providers(true);
}

BOOST_FIXTURE_TEST_CASE(sensitive_routing, Fixture) {
    const auto root = "http://127.0.0.1:" + std::to_string(listener.local_endpoint().port());
    proxy.launch({
        {"management", {{"enabled", true}}},
        {"patterns", {{"customer", "CUST-[0-9]{6}"}}},
        {"providers", {
            {"cloud", {{"base_url", root + "/cloud/v1"}, {"api_key_env", "FIRST_KEY"}}},
            {"local", {{"base_url", root + "/local/v1"}}}
        }},
        {"default_provider", "cloud"},
        {"sensitive_provider", "local"}
    }, root);
    endpoint = {net::ip::address_v4::loopback(), proxy.port()};
    auto token_of = [](const Json& body) {
        const auto text = body.at("messages")[0].at("content").get<std::string>();
        std::smatch match;
        BOOST_REQUIRE(std::regex_search(text, match, std::regex("CAMO_(?:[a-f0-9]{24}|[a-f0-9]{12}_000)_")));
        return match.str();
    };
    auto pii = send(prompt());
    Exchange local(listener);
    BOOST_CHECK(local.request.target() == "/local/v1/chat/completions");
    BOOST_CHECK(local.request[http::field::authorization].empty());
    const auto id = token_of(local.body);
    local.complete(id);
    auto restored = receive(pii);
    BOOST_REQUIRE_EQUAL(restored.result_int(), 200u);
    BOOST_CHECK(restored.body().contains(secret));
    Json clean{{"model", "mock"}, {"messages", Json::array({
        {{"role", "user"}, {"content", "Explain a neutral programming concept"}}
    })}};
    auto clean_client = send(clean);
    Exchange cloud(listener);
    BOOST_CHECK(cloud.request.target() == "/cloud/v1/chat/completions");
    BOOST_CHECK(cloud.request[http::field::authorization] == first_key);
    cloud.complete("plain");
    auto clean_response = receive(clean_client);
    BOOST_REQUIRE_EQUAL(clean_response.result_int(), 200u);
    BOOST_CHECK(clean_response.body().contains("plain"));
    auto streaming = send(prompt("mock", true));
    Exchange local_stream(listener);
    BOOST_CHECK(local_stream.request.target() == "/local/v1/chat/completions");
    const auto stream_id = token_of(local_stream.body);
    local_stream.write("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n" +
                       Fixture::frame("Result: " + stream_id) + "data: [DONE]\n\n");
    auto stream_response = receive(streaming);
    BOOST_REQUIRE_EQUAL(stream_response.result_int(), 200u);
    BOOST_CHECK(stream_response.body().find(secret) != std::string::npos);
    auto failed_client = send(prompt());
    Exchange local_fail(listener);
    BOOST_CHECK(local_fail.request.target() == "/local/v1/chat/completions");
    local_fail.reply("{}", 503);
    BOOST_CHECK_EQUAL(receive(failed_client).result_int(), 503u);
    pollfd pending{listener.native_handle(), POLLIN, 0};
    BOOST_CHECK_EQUAL(::poll(&pending, 1, 200), 0);
    const auto local_events = audit_events(io, endpoint, "local", 3);
    BOOST_REQUIRE_EQUAL(local_events.size(), 3u);
    std::size_t local_ok = 0;
    std::size_t local_failed = 0;
    for (const auto& event : local_events) {
        BOOST_CHECK(event.at("provider") == "local");
        BOOST_CHECK(event.at("transport") == "http");
        if (event.at("status") == 200) ++local_ok;
        if (event.at("decision") == "failed") ++local_failed;
    }
    BOOST_CHECK_EQUAL(local_ok, 2u);
    BOOST_CHECK_EQUAL(local_failed, 1u);
    const auto cloud_events = audit_events(io, endpoint, "cloud", 1);
    BOOST_REQUIRE_EQUAL(cloud_events.size(), 1u);
    BOOST_CHECK(cloud_events[0].at("provider") == "cloud");
    BOOST_CHECK(cloud_events[0].at("transport") == "http");
    BOOST_CHECK(cloud_events[0].at("decision") == "allowed");
}

BOOST_FIXTURE_TEST_CASE(sensitive_route_mode, Fixture) {
    const auto root = "http://127.0.0.1:" + std::to_string(listener.local_endpoint().port());
    proxy.launch({
        {"patterns", {{"customer", "CUST-[0-9]{6}"},
                      {"restricted", {{"literal", "Project [A]+"}, {"action", "block"}}}}},
        {"providers", {
            {"cloud", {{"base_url", root + "/cloud/v1"}, {"api_key_env", "FIRST_KEY"}}},
            {"local", {{"base_url", root + "/local/v1"}}}
        }},
        {"default_provider", "cloud"},
        {"sensitive_provider", "local"},
        {"sensitive_mode", "route"},
        {"privacy", {{"media", "reject"}}},
        {"restore", {{"fields", {{"Read", {{"private", false}}}}}}}
    }, root);
    endpoint = {net::ip::address_v4::loopback(), proxy.port()};
    auto read_request = [&](http::request<http::string_body>& request) {
        auto socket = test::accept(listener);
        beast::flat_buffer buffer;
        test::ReadDeadline deadline(socket.native_handle());
        http::read(socket, buffer, request);
        return socket;
    };
    auto reply = [](tcp::socket& socket, std::string data, unsigned status = 200,
                    std::string type = "application/json") {
        Response response{static_cast<http::status>(status), 11};
        response.keep_alive(false);
        response.set(http::field::content_type, std::move(type));
        response.body() = std::move(data);
        response.prepare_payload();
        http::write(socket, response);
    };
    const auto raw_prompt = prompt();
    auto pii = send(raw_prompt);
    http::request<http::string_body> local_req;
    auto local_socket = read_request(local_req);
    BOOST_CHECK(local_req.target() == "/local/v1/chat/completions");
    BOOST_CHECK(local_req[http::field::authorization].empty());
    BOOST_TEST(local_req.body() == raw_prompt.dump());
    BOOST_CHECK(local_req.body().contains(secret));
    BOOST_CHECK(local_req.body().contains("CUST-123456"));
    BOOST_CHECK(!local_req.body().contains("CAMO_"));
    reply(local_socket, Json{{"choices", Json::array({
        {{"message", {{"role", "assistant"}, {"content", "raw " + secret + " CUST-123456"}}}}})}}.dump());
    auto pii_response = receive(pii);
    BOOST_REQUIRE_EQUAL(pii_response.result_int(), 200u);
    BOOST_CHECK(pii_response.body().contains(secret));
    BOOST_CHECK(pii_response.body().contains("CUST-123456"));
    BOOST_CHECK(!pii_response.body().contains("CAMO_"));
    Json clean_body{{"model", "mock"}, {"messages", Json::array({
        {{"role", "user"}, {"content", "Explain a neutral programming concept"}}
    })}};
    auto clean = send(clean_body);
    http::request<http::string_body> cloud_req;
    auto cloud_socket = read_request(cloud_req);
    BOOST_CHECK(cloud_req.target() == "/cloud/v1/chat/completions");
    BOOST_CHECK(cloud_req[http::field::authorization] == first_key);
    BOOST_CHECK(!cloud_req.body().contains(secret));
    reply(cloud_socket, R"({"choices":[{"message":{"role":"assistant","content":"plain"}}]})");
    auto clean_response = receive(clean);
    BOOST_REQUIRE_EQUAL(clean_response.result_int(), 200u);
    BOOST_CHECK(clean_response.body().contains("plain"));
    Json streaming_body = prompt("mock", true);
    auto streaming = send(streaming_body);
    http::request<http::string_body> local_stream_req;
    auto stream_socket = read_request(local_stream_req);
    BOOST_CHECK(local_stream_req.target() == "/local/v1/chat/completions");
    BOOST_TEST(local_stream_req.body() == streaming_body.dump());
    BOOST_CHECK(!local_stream_req.body().contains("CAMO_"));
    reply(stream_socket, Fixture::frame("Result: " + secret) + "data: [DONE]\n\n", 200,
          "text/event-stream");
    auto stream_response = receive(streaming);
    BOOST_REQUIRE_EQUAL(stream_response.result_int(), 200u);
    BOOST_CHECK(stream_response.body().find(secret) != std::string::npos);
    BOOST_CHECK(stream_response.body().find("CAMO_") == std::string::npos);
    auto tool_event = [](std::string arguments, bool include_name, Json finish = nullptr) {
        Json function{{"arguments", std::move(arguments)}};
        if (include_name) function["name"] = "Read";
        Json call{{"index", 0}, {"function", std::move(function)}};
        Json choice{{"index", 0}, {"delta", {{"tool_calls", Json::array({std::move(call)})}}},
                    {"finish_reason", std::move(finish)}};
        return "data: " + Json{{"choices", Json::array({std::move(choice)})}}.dump() + "\n\n";
    };
    Json tool_body = prompt("mock", true);
    auto tool_streaming = send(tool_body);
    http::request<http::string_body> local_tool_req;
    auto tool_socket = read_request(local_tool_req);
    BOOST_CHECK(local_tool_req.target() == "/local/v1/chat/completions");
    BOOST_TEST(local_tool_req.body() == tool_body.dump());
    const std::string arg1 = R"({"public":"part1",)";
    const std::string arg2 = R"("private":"part2"})";
    reply(tool_socket, tool_event(arg1, true) + tool_event(arg2, false, "tool_calls") + "data: [DONE]\n\n",
          200, "text/event-stream");
    auto tool_response = receive(tool_streaming);
    BOOST_REQUIRE_EQUAL(tool_response.result_int(), 200u);
    std::vector<std::string> forwarded_args;
    std::istringstream lines(tool_response.body());
    for (std::string line; std::getline(lines, line);) {
        if (!line.starts_with("data: {")) continue;
        const auto chunk = Json::parse(line.substr(6));
        for (const auto& choice : chunk.at("choices"))
            for (const auto& call : choice.at("delta").at("tool_calls"))
                forwarded_args.push_back(call.at("function").at("arguments").get<std::string>());
    }
    BOOST_REQUIRE_EQUAL(forwarded_args.size(), 2u);
    BOOST_CHECK_EQUAL(forwarded_args[0], arg1);
    BOOST_CHECK_EQUAL(forwarded_args[1], arg2);
    Json blocked_body = prompt();
    blocked_body["messages"] = Json::array({{{"role", "user"}, {"content", "Project [A]+ " + secret}}});
    BOOST_CHECK_EQUAL(local(send(blocked_body)).result_int(), 403u);
    pollfd blocked_connection{listener.native_handle(), POLLIN, 0};
    BOOST_CHECK_EQUAL(::poll(&blocked_connection, 1, 100), 0);
    Json media_body = prompt();
    media_body["messages"][0]["content"] = Json::array({
        {{"type", "text"}, {"text", secret}},
        {{"type", "image_url"}, {"image_url", {{"url", "data:image/png;base64,AAAA"}}}}
    });
    BOOST_CHECK_EQUAL(local(send(media_body)).result_int(), 400u);
    pollfd media_connection{listener.native_handle(), POLLIN, 0};
    BOOST_CHECK_EQUAL(::poll(&media_connection, 1, 100), 0);
    auto failed_client = send(prompt());
    http::request<http::string_body> local_fail_req;
    auto fail_socket = read_request(local_fail_req);
    BOOST_CHECK(local_fail_req.target() == "/local/v1/chat/completions");
    reply(fail_socket, "{}", 503);
    BOOST_CHECK_EQUAL(receive(failed_client).result_int(), 503u);
    pollfd failed_connection{listener.native_handle(), POLLIN, 0};
    BOOST_CHECK_EQUAL(::poll(&failed_connection, 1, 100), 0);
}

BOOST_FIXTURE_TEST_CASE(sensitive_route_mode_protocols, Fixture) {
    const auto root = "http://127.0.0.1:" + std::to_string(listener.local_endpoint().port());
    proxy.launch({
        {"providers", {
            {"cloud", {{"base_url", root + "/cloud"}, {"api_key_env", "FIRST_KEY"}}},
            {"local", {{"base_url", root + "/local"}}}
        }},
        {"default_provider", "cloud"},
        {"sensitive_provider", "local"},
        {"sensitive_mode", "route"},
        {"responses", "cloud"},
        {"messages", "cloud"},
        {"gemini", "cloud"}
    }, root);
    endpoint = {net::ip::address_v4::loopback(), proxy.port()};
    auto exchange = [&](Json body, const std::string& path, const std::string& target,
                        const std::string& response_body) {
        auto client = send(body, path);
        auto provider = test::accept(listener);
        beast::flat_buffer buffer;
        Request request;
        test::ReadDeadline deadline(provider.native_handle());
        http::read(provider, buffer, request);
        BOOST_CHECK(request.target() == target);
        BOOST_TEST(request.body() == body.dump());
        BOOST_CHECK(!request.body().contains("CAMO_"));
        Response response{http::status::ok, 11};
        response.keep_alive(false);
        response.set(http::field::content_type, "application/json");
        response.body() = response_body;
        response.prepare_payload();
        http::write(provider, response);
        auto received = receive(client);
        BOOST_REQUIRE_EQUAL(received.result_int(), 200u);
        return received;
    };
    const auto raw = "Reply with " + secret;
    auto responses = exchange(
        {{"model", "mock"}, {"input", raw}},
        "/v1/responses", "/local/responses",
        Json{{"output_text", "raw " + secret}}.dump());
    BOOST_CHECK(Json::parse(responses.body()).at("output_text") == "raw " + secret);
    auto messages = exchange(
        {{"model", "mock"}, {"max_tokens", 16},
         {"messages", Json::array({{{"role", "user"}, {"content", raw}}})}},
        "/v1/messages", "/local/messages",
        Json{{"content", Json::array({{{"type", "text"}, {"text", "raw " + secret}}})}}.dump());
    BOOST_CHECK(Json::parse(messages.body()).at("content")[0]["text"] == "raw " + secret);
    Json gemini_part = {{"text", "raw " + secret}};
    Json gemini_content = {{"parts", Json::array({std::move(gemini_part)})}};
    Json gemini_reply = {{"candidates", Json::array({Json{{"content", std::move(gemini_content)}}})}};
    auto gemini = exchange(
        {{"contents", Json::array({{{"parts", Json::array({{{"text", raw}}})}}})}},
        "/v1beta/models/gemini-2.5-flash:generateContent",
        "/local/models/gemini-2.5-flash:generateContent",
        gemini_reply.dump());
    BOOST_CHECK(Json::parse(gemini.body()).at("candidates")[0]["content"]["parts"][0]["text"] == "raw " + secret);
}

BOOST_FIXTURE_TEST_CASE(sensitive_redacted_routing, Fixture) {
    const auto root = "http://127.0.0.1:" + std::to_string(listener.local_endpoint().port());
    proxy.launch({
        {"management", {{"enabled", true}, {"include_detection_counts", true}}},
        {"patterns", {{"redactable", {{"literal", "REDACTME-7F3A"}, {"action", "redact"}}}}},
        {"providers", {
            {"cloud", {{"base_url", root + "/cloud/v1"}, {"api_key_env", "FIRST_KEY"}}},
            {"local", {{"base_url", root + "/local/v1"}}}
        }},
        {"default_provider", "cloud"},
        {"sensitive_provider", "local"}
    }, root);
    endpoint = {net::ip::address_v4::loopback(), proxy.port()};
    Json body{{"model", "mock"}, {"messages", Json::array({
        {{"role", "user"}, {"content", "Explain REDACTME-7F3A"}}
    })}};
    auto client = send(body);
    Exchange local(listener);
    BOOST_CHECK(local.request.target() == "/local/v1/chat/completions");
    BOOST_CHECK(local.request[http::field::authorization].empty());
    BOOST_CHECK(local.body.at("messages")[0].at("content") == "Explain [REDACTED]");
    BOOST_CHECK(!local.body.dump().contains("REDACTME-7F3A"));
    BOOST_CHECK(!local.body.dump().contains("CAMO_"));
    local.reply(R"({"choices":[{"message":{"role":"assistant","content":"[REDACTED]"}}]})");
    auto response = receive(client);
    BOOST_REQUIRE_EQUAL(response.result_int(), 200u);
    BOOST_CHECK(response.body().contains("[REDACTED]"));
    const auto events = audit_events(io, endpoint, "local", 1);
    BOOST_REQUIRE_EQUAL(events.size(), 1u);
    BOOST_CHECK(events[0].at("provider") == "local");
    BOOST_CHECK(events[0].at("transport") == "http");
    BOOST_CHECK(events[0].at("decision") == "redacted");
    BOOST_CHECK_EQUAL(events[0].at("actions").at("masked").get<std::size_t>(), 0u);
    BOOST_CHECK_EQUAL(events[0].at("actions").at("redacted").get<std::size_t>(), 1u);
}

BOOST_FIXTURE_TEST_CASE(sensitive_redacted_route_mode, Fixture) {
    const auto root = "http://127.0.0.1:" + std::to_string(listener.local_endpoint().port());
    proxy.launch({
        {"management", {{"enabled", true}, {"include_detection_counts", true}}},
        {"patterns", {{"redactable", {{"literal", "REDACTME-7F3A"}, {"action", "redact"}}}}},
        {"providers", {
            {"cloud", {{"base_url", root + "/cloud/v1"}, {"api_key_env", "FIRST_KEY"}}},
            {"local", {{"base_url", root + "/local/v1"}}}
        }},
        {"default_provider", "cloud"},
        {"sensitive_provider", "local"},
        {"sensitive_mode", "route"}
    }, root);
    endpoint = {net::ip::address_v4::loopback(), proxy.port()};
    Json body{{"model", "mock"}, {"messages", Json::array({
        {{"role", "user"}, {"content", "Explain REDACTME-7F3A"}}
    })}};
    auto client = send(body);
    Exchange local(listener);
    BOOST_CHECK(local.request.target() == "/local/v1/chat/completions");
    BOOST_CHECK(local.request[http::field::authorization].empty());
    BOOST_TEST(local.request.body() == body.dump());
    BOOST_CHECK(local.request.body().contains("REDACTME-7F3A"));
    BOOST_CHECK(!local.request.body().contains("[REDACTED]"));
    BOOST_CHECK(!local.request.body().contains("CAMO_"));
    local.reply(R"({"choices":[{"message":{"role":"assistant","content":"raw REDACTME-7F3A"}}]})");
    auto response = receive(client);
    BOOST_REQUIRE_EQUAL(response.result_int(), 200u);
    BOOST_CHECK(response.body().contains("REDACTME-7F3A"));
    const auto events = audit_events(io, endpoint, "local", 1);
    BOOST_REQUIRE_EQUAL(events.size(), 1u);
    BOOST_CHECK(events[0].at("provider") == "local");
    BOOST_CHECK(events[0].at("decision") == "redacted");
    BOOST_CHECK_EQUAL(events[0].at("actions").at("masked").get<std::size_t>(), 0u);
    BOOST_CHECK_EQUAL(events[0].at("actions").at("redacted").get<std::size_t>(), 1u);
}

BOOST_FIXTURE_TEST_CASE(sensitive_alias_route, Fixture) {
    const auto root = "http://127.0.0.1:" + std::to_string(listener.local_endpoint().port());
    proxy.launch({
        {"patterns", {{"customer", "CUST-[0-9]{6}"}}},
        {"providers", {
            {"cloud", {{"base_url", root + "/cloud/v1"}, {"api_key_env", "FIRST_KEY"}}},
            {"local", {{"base_url", root + "/local/v1"}}}
        }},
        {"default_provider", "cloud"},
        {"sensitive_provider", "local"}
    }, root);
    endpoint = {net::ip::address_v4::loopback(), proxy.port()};
    auto pii = send(prompt(), "/cloud/v1/chat/completions");
    Exchange local(listener);
    BOOST_CHECK(local.request.target() == "/local/v1/chat/completions");
    BOOST_CHECK(local.request[http::field::authorization].empty());
    const auto text = local.body.at("messages")[0].at("content").get<std::string>();
    std::smatch match;
    BOOST_REQUIRE(std::regex_search(text, match, std::regex("CAMO_(?:[a-f0-9]{24}|[a-f0-9]{12}_000)_")));
    const auto id = match.str();
    BOOST_TEST(text == "Contact " + id + ", again " + id);
    local.reply(Json{{"choices", Json::array({{{"message", {{"role", "assistant"}, {"content", "Result: " + id}}}}})}}.dump());
    auto restored = receive(pii);
    BOOST_REQUIRE_EQUAL(restored.result_int(), 200u);
    BOOST_CHECK(restored.body().contains(secret));
    Json clean_body{{"model", "mock"}, {"messages", Json::array({
        {{"role", "user"}, {"content", "Explain a neutral programming concept"}}
    })}};
    auto clean = send(clean_body, "/cloud/v1/chat/completions");
    Exchange cloud(listener);
    BOOST_CHECK(cloud.request.target() == "/cloud/v1/chat/completions");
    BOOST_CHECK(cloud.request[http::field::authorization] == first_key);
    cloud.reply(R"({"choices":[{"message":{"role":"assistant","content":"plain"}}]})");
    auto clean_response = receive(clean);
    BOOST_REQUIRE_EQUAL(clean_response.result_int(), 200u);
    BOOST_CHECK(clean_response.body().contains("plain"));
}

BOOST_FIXTURE_TEST_CASE(sensitive_provider_rules, Fixture) {
    const auto root = "http://127.0.0.1:" + std::to_string(listener.local_endpoint().port());
    proxy.launch({
        {"management", {{"enabled", true}, {"include_detection_counts", true}}},
        {"provider_rules", {{"local", {{"local_rule", {{"literal", "LOCAL-RULE-SECRET"}, {"action", "mask"}}}}}}},
        {"providers", {
            {"cloud", {{"base_url", root + "/cloud/v1"}, {"api_key_env", "FIRST_KEY"}}},
            {"local", {{"base_url", root + "/local/v1"}}}
        }},
        {"default_provider", "cloud"},
        {"sensitive_provider", "local"}
    }, root);
    endpoint = {net::ip::address_v4::loopback(), proxy.port()};
    auto token_of = [](const Json& body) {
        const auto text = body.at("messages")[0].at("content").get<std::string>();
        std::smatch match;
        BOOST_REQUIRE(std::regex_search(text, match, std::regex("CAMO_(?:[a-f0-9]{24}|[a-f0-9]{12}_000)_")));
        return match.str();
    };
    Json sensitive{{"model", "mock"}, {"messages", Json::array({
        {{"role", "user"}, {"content", "Explain LOCAL-RULE-SECRET"}}
    })}};
    auto client = send(sensitive);
    Exchange local(listener);
    BOOST_CHECK(local.request.target() == "/local/v1/chat/completions");
    BOOST_CHECK(local.request[http::field::authorization].empty());
    const auto id = token_of(local.body);
    BOOST_CHECK(local.body.at("messages")[0].at("content") == "Explain " + id);
    BOOST_CHECK(!local.body.dump().contains("LOCAL-RULE-SECRET"));
    local.reply(Json{{"choices", Json::array({{{"message", {{"role", "assistant"}, {"content", "Result: " + id}}}}})}}.dump());
    auto response = receive(client);
    BOOST_REQUIRE_EQUAL(response.result_int(), 200u);
    BOOST_CHECK(response.body().contains("LOCAL-RULE-SECRET"));
    Json clean_body{{"model", "mock"}, {"messages", Json::array({
        {{"role", "user"}, {"content", "Explain a neutral programming concept"}}
    })}};
    auto clean = send(clean_body);
    Exchange cloud(listener);
    BOOST_CHECK(cloud.request.target() == "/cloud/v1/chat/completions");
    BOOST_CHECK(cloud.request[http::field::authorization] == first_key);
    cloud.reply(R"({"choices":[{"message":{"role":"assistant","content":"plain"}}]})");
    auto clean_response = receive(clean);
    BOOST_REQUIRE_EQUAL(clean_response.result_int(), 200u);
    BOOST_CHECK(clean_response.body().contains("plain"));
    const auto events = audit_events(io, endpoint, "local", 1);
    BOOST_REQUIRE_EQUAL(events.size(), 1u);
    BOOST_CHECK(events[0].at("provider") == "local");
    BOOST_CHECK(events[0].at("decision") == "masked");
    BOOST_CHECK_EQUAL(events[0].at("actions").at("masked").get<std::size_t>(), 1u);
}

BOOST_FIXTURE_TEST_CASE(sensitive_pseudonym_scope, Fixture) {
    const auto root = "http://127.0.0.1:" + std::to_string(listener.local_endpoint().port());
    auto config = Json{
        {"management", {{"enabled", true}}},
        {"pseudonyms", {{"key_env", "TEST_PSEUDONYM_KEY"}}},
        {"patterns", {{"customer", "CUST-[0-9]{6}"}}},
        {"providers", {
            {"cloud", {{"base_url", root + "/cloud/v1"}, {"api_key_env", "FIRST_KEY"}}},
            {"local", {{"base_url", root + "/local/v1"}}}
        }},
        {"default_provider", "cloud"},
        {"sensitive_provider", "local"}
    };
    proxy.launch(config, root);
    endpoint = {net::ip::address_v4::loopback(), proxy.port()};
    const auto key = camo::parse_pseudonym_key(std::string(64, 'a'));
    const auto local_id = camo::stable_token(key, "local/" + root + "/local/v1", secret);
    const auto cloud_id = camo::stable_token(key, "cloud/" + root + "/cloud/v1", secret);
    BOOST_CHECK(local_id != cloud_id);
    auto client = send(prompt());
    Exchange local(listener);
    BOOST_CHECK(local.request.target() == "/local/v1/chat/completions");
    BOOST_CHECK(local.request[http::field::authorization].empty());
    const auto text = local.body.at("messages")[0].at("content").get<std::string>();
    BOOST_TEST(text == "Contact " + local_id + ", again " + local_id);
    BOOST_CHECK(!local.body.dump().contains(cloud_id));
    local.reply(Json{{"choices", Json::array({{{"message", {{"role", "assistant"}, {"content", "Result: " + local_id}}}}})}}.dump());
    auto response = receive(client);
    BOOST_REQUIRE_EQUAL(response.result_int(), 200u);
    BOOST_CHECK(response.body().contains(secret));
    BOOST_CHECK(!response.body().contains(cloud_id));

    config["default_provider"] = "local";
    config["sensitive_provider"] = "cloud";
    proxy.reload(config);
    auto stats = [&] {
        tcp::socket socket(io);
        socket.connect(endpoint);
        Request request{http::verb::get, "/stats", 11};
        request.set(http::field::host, "localhost");
        request.set(http::field::authorization, "Bearer admin-key");
        http::write(socket, request);
        return receive(socket);
    };
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(120);
    for (;;) {
        const auto report = stats();
        BOOST_REQUIRE_EQUAL(report.result_int(), 200u);
        if (Json::parse(report.body()).at("reloads") == 1) break;
        BOOST_REQUIRE_MESSAGE(std::chrono::steady_clock::now() < deadline,
                              "Timed out waiting for configuration reload");
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    auto cloud_client = send(prompt());
    Exchange cloud(listener);
    BOOST_CHECK(cloud.request.target() == "/cloud/v1/chat/completions");
    BOOST_CHECK(cloud.request[http::field::authorization] == first_key);
    const auto cloud_text = cloud.body.at("messages")[0].at("content").get<std::string>();
    BOOST_TEST(cloud_text == "Contact " + cloud_id + ", again " + cloud_id);
    BOOST_CHECK(!cloud.body.dump().contains(local_id));
    cloud.reply(Json{{"choices", Json::array({{{"message", {{"role", "assistant"}, {"content", "Result: " + cloud_id}}}}})}}.dump());
    auto cloud_response = receive(cloud_client);
    BOOST_REQUIRE_EQUAL(cloud_response.result_int(), 200u);
    BOOST_CHECK(cloud_response.body().contains(secret));
    BOOST_CHECK(!cloud_response.body().contains(local_id));
}

BOOST_FIXTURE_TEST_CASE(sensitive_compressed_route_mode, Fixture) {
    const auto root = "http://127.0.0.1:" + std::to_string(listener.local_endpoint().port());
    proxy.launch({
        {"server", {{"max_request_bytes", 1024}}},
        {"providers", {
            {"cloud", {{"base_url", root + "/cloud/v1"}, {"api_key_env", "FIRST_KEY"}}},
            {"local", {{"base_url", root + "/local/v1"}}}
        }},
        {"default_provider", "cloud"},
        {"sensitive_provider", "local"},
        {"sensitive_mode", "route"}
    }, root);
    endpoint = {net::ip::address_v4::loopback(), proxy.port()};
    auto compress = [](std::string bytes, std::string codec) {
        std::string out(bytes.size() + 256, '\0');
        if (codec == "zstd") {
            auto size = ZSTD_compress(out.data(), out.size(), bytes.data(), bytes.size(), 1);
            BOOST_REQUIRE(!ZSTD_isError(size));
            out.resize(size);
        } else {
            z_stream z{};
            const int window = codec == "gzip" ? 31 : 15;
            BOOST_REQUIRE_EQUAL(deflateInit2(&z, 1, Z_DEFLATED, window, 8, Z_DEFAULT_STRATEGY), Z_OK);
            z.next_in = reinterpret_cast<Bytef*>(bytes.data());
            z.avail_in = bytes.size();
            z.next_out = reinterpret_cast<Bytef*>(out.data());
            z.avail_out = out.size();
            BOOST_REQUIRE_EQUAL(deflate(&z, Z_FINISH), Z_STREAM_END);
            out.resize(z.total_out);
            deflateEnd(&z);
        }
        return out;
    };
    auto post = [&](std::string codec, std::string bytes) {
        tcp::socket socket(io);
        socket.connect(endpoint);
        Request request{http::verb::post, chat, 11};
        request.set(http::field::host, "localhost");
        request.set(http::field::content_type, "application/json");
        request.set(http::field::content_encoding, codec);
        request.body() = std::move(bytes);
        request.prepare_payload();
        http::write(socket, request);
        return socket;
    };
    auto no_provider = [&] {
        pollfd pending{listener.native_handle(), POLLIN, 0};
        BOOST_CHECK_EQUAL(::poll(&pending, 1, 100), 0);
    };
    for (auto codec : {"gzip", "deflate", "zstd"}) {
        const auto raw = prompt();
        const auto compressed = compress(raw.dump(), codec);
        auto client = post(codec, compressed);
        auto provider = test::accept(listener);
        beast::flat_buffer buffer;
        http::request<http::string_body> request;
        { test::ReadDeadline deadline(provider.native_handle()); http::read(provider, buffer, request); }
        BOOST_CHECK(request.target() == "/local/v1/chat/completions");
        BOOST_CHECK(request[http::field::authorization].empty());
        BOOST_TEST(request.body() == raw.dump());
        BOOST_CHECK(request.body().contains(secret));
        BOOST_CHECK(request.body().contains("CUST-123456"));
        BOOST_CHECK(!request.body().contains("CAMO_"));
        Response reply{http::status::ok, 11};
        reply.keep_alive(false);
        reply.set(http::field::content_type, "application/json");
        reply.body() = Json{{"choices", Json::array({{{"message", {{"role", "assistant"}, {"content", "raw " + secret}}}}})}}.dump();
        reply.prepare_payload();
        http::write(provider, reply);
        auto response = receive(client);
        BOOST_REQUIRE_EQUAL(response.result_int(), 200u);
        BOOST_CHECK(response.body().contains(secret));
        BOOST_CHECK(!response.body().contains("CAMO_"));
        provider.close();

        auto malformed = local(post(codec, compressed + "X"));
        BOOST_CHECK_EQUAL(malformed.result_int(), 400u);
        BOOST_CHECK_EQUAL(Json::parse(malformed.body()).at("error").at("code").get<std::string>(), "invalid_compression");
        no_provider();
        auto truncated = local(post(codec, compressed.substr(0, compressed.size() / 2)));
        BOOST_CHECK_EQUAL(truncated.result_int(), 400u);
        BOOST_CHECK_EQUAL(Json::parse(truncated.body()).at("error").at("code").get<std::string>(), "invalid_compression");
        no_provider();
        auto empty = local(post(codec, ""));
        BOOST_CHECK_EQUAL(empty.result_int(), 400u);
        BOOST_CHECK_EQUAL(Json::parse(empty.body()).at("error").at("code").get<std::string>(), "invalid_compression");
        no_provider();
        auto oversize = local(post(codec, compress(std::string(5000, 'a'), codec)));
        BOOST_CHECK_EQUAL(oversize.result_int(), 413u);
        BOOST_CHECK_EQUAL(Json::parse(oversize.body()).at("error").at("code").get<std::string>(), "body_too_large");
        no_provider();
    }
    auto wrong_codec = local(post("br", "invalid"));
    BOOST_CHECK_EQUAL(wrong_codec.result_int(), 415u);
    BOOST_CHECK_EQUAL(Json::parse(wrong_codec.body()).at("error").at("code").get<std::string>(), "unsupported_media_type");
    no_provider();

    auto failed_client = post("gzip", compress(prompt().dump(), "gzip"));
    auto failed_provider = test::accept(listener);
    beast::flat_buffer failed_buffer;
    http::request<http::string_body> failed_request;
    { test::ReadDeadline deadline(failed_provider.native_handle()); http::read(failed_provider, failed_buffer, failed_request); }
    BOOST_CHECK(failed_request.target() == "/local/v1/chat/completions");
    Response failed_reply{http::status::service_unavailable, 11};
    failed_reply.keep_alive(false);
    failed_reply.set(http::field::content_type, "application/json");
    failed_reply.body() = "{}";
    failed_reply.prepare_payload();
    http::write(failed_provider, failed_reply);
    BOOST_CHECK_EQUAL(receive(failed_client).result_int(), 503u);
    failed_provider.close();
    no_provider();
}

BOOST_FIXTURE_TEST_CASE(stable, Fixture) {
    const auto root = "http://127.0.0.1:" + std::to_string(listener.local_endpoint().port());
    const auto key = camo::parse_pseudonym_key(std::string(64, 'a'));
    const auto expected = camo::stable_token(key, root + "/v1", secret);
    std::string saved;
    for (int run = 0; run < 2; ++run) {
        test::ProxyProcess instance;
        instance.launch({{"pseudonyms", {{"key_env", "TEST_PSEUDONYM_KEY"}}},
                         {"patterns", {{"customer","CUST-[0-9]{6}"}}}}, root);
        endpoint = {net::ip::address_v4::loopback(), instance.port()};
        auto client = send();
        Exchange upstream(listener);
        const auto text = upstream.body.at("messages")[0]["content"].get<std::string>();
        if (run == 0) saved = text;
        BOOST_TEST(text == saved);
        BOOST_CHECK_EQUAL(text, "Contact " + expected + ", again " + expected);
        BOOST_CHECK_NE(text, secret);
        BOOST_CHECK(!text.contains(secret));
        BOOST_CHECK(!upstream.request.body().contains(secret));
        upstream.complete(text);
        const auto response = receive(client);
        BOOST_REQUIRE_EQUAL(response.result_int(), 200u);
        BOOST_CHECK(Json::parse(response.body()).at("choices")[0]["message"]["content"] ==
                    "Result: Contact " + secret + ", again " + secret + " and Contact " + secret + ", again " + secret + ".");
        BOOST_CHECK(!response.body().contains(expected));
        BOOST_CHECK(!response.body().contains("CAMO_"));
    }
}

BOOST_FIXTURE_TEST_CASE(audit_records_model_and_effort, Fixture) {
    const auto root = "http://127.0.0.1:" + std::to_string(listener.local_endpoint().port());
    proxy.launch({{"management", {{"enabled", true}}},
                  {"providers", {{"mock", {{"base_url", root + "/v1"}}}}},
                  {"default_provider", "mock"}, {"fallback_provider", "mock"}}, root);
    endpoint = {net::ip::address_v4::loopback(), proxy.port()};
    auto complete = [&](Json body, std::string path, const std::string& reply) {
        auto client = send(std::move(body), std::move(path));
        Exchange upstream(listener);
        BOOST_CHECK(upstream.request.target() == "/v1/chat/completions" ||
                    upstream.request.target() == "/v1/responses");
        upstream.reply(reply);
        auto response = receive(client);
        BOOST_REQUIRE_EQUAL(response.result_int(), 200u);
    };
    const auto chat_reply = R"({"choices":[{"message":{"role":"assistant","content":"ok"}}]})";
    const auto responses_reply = R"({"output_text":"ok"})";
    auto chat_request = [&](const std::string& model, std::string effort) {
        Json body{{"model", model}, {"messages", Json::array({{{"role", "user"}, {"content", "hello"}}})}};
        body["reasoning_effort"] = std::move(effort);
        return body;
    };
    auto responses_request = [&](const std::string& model, Json reasoning = nullptr) {
        Json body{{"model", model}, {"input", "hello"}};
        if (!reasoning.is_null()) body["reasoning"] = std::move(reasoning);
        return body;
    };

    complete(chat_request("gpt-4o-telemetry", "high"), chat, chat_reply);
    const std::string raw_model = " \tgpt\x01-4o\x7f\n ";
    const std::string raw_effort = " \t\x02low\x03\n";
    complete(responses_request(raw_model, Json{{"effort", raw_effort}}), "/v1/responses", responses_reply);
    complete(responses_request("empty-effort-model", Json{{"effort", " \t\n "}}),
             "/v1/responses", responses_reply);
    complete(responses_request("blank-effort-model", Json{{"effort", ""}}),
             "/v1/responses", responses_reply);
    complete(responses_request("missing-effort-model"), "/v1/responses", responses_reply);

    auto rejected = [&](Json body) {
        auto client = send(std::move(body), "/v1/responses");
        auto response = receive(client);
        BOOST_REQUIRE_EQUAL(response.result_int(), 400u);
        BOOST_CHECK_EQUAL(Json::parse(response.body()).at("error").at("code").get<std::string>(),
                          "invalid_request");
    };
    rejected(Json{{"input", "hello"}});
    rejected(Json{{"model", ""}, {"input", "hello"}});

    const auto long_effort = std::string(100, 'e');
    complete(responses_request("long-effort-model", Json{{"effort", long_effort}}),
             "/v1/responses", responses_reply);
    const auto long_model = "long-" + std::string(295, 'x');
    const auto expected_long_model = "long-" + std::string(251, 'x');
    complete(responses_request(long_model), "/v1/responses", responses_reply);
    std::string utf8_effort;
    for (int i = 0; i < 40; ++i) utf8_effort += "\xC3\xA9";
    std::string expected_utf8_effort;
    for (int i = 0; i < 32; ++i) expected_utf8_effort += "\xC3\xA9";
    complete(responses_request("utf8-effort-model", Json{{"effort", utf8_effort}}),
             "/v1/responses", responses_reply);
    const auto exact_model = "exact-" + std::string(250, 'b');
    complete(responses_request(exact_model, Json{{"effort", "max"}}), "/v1/responses", responses_reply);

    const auto events = audit_events(io, endpoint, "mock", 11, 32);
    BOOST_REQUIRE_EQUAL(events.size(), 11u);
    auto by_model = [&](const std::string& model) -> const Json& {
        for (const auto& event : events) {
            if (event.contains("model") && event.at("model") == model) return event;
        }
        BOOST_FAIL("Missing audit event for model " + model);
        return events[0];
    };
    std::size_t rejected_count = 0;
    for (const auto& event : events) {
        BOOST_CHECK(event.at("status") == 200 || event.at("status") == 400);
        if (event.at("status") == 400) {
            ++rejected_count;
            BOOST_CHECK(event.at("error_code") == "invalid_request");
            BOOST_CHECK(!event.contains("model"));
            BOOST_CHECK(!event.contains("effort"));
        } else {
            BOOST_CHECK(event.contains("model"));
        }
    }
    BOOST_CHECK_EQUAL(rejected_count, 2u);

    const auto& gpt_event = by_model("gpt-4o-telemetry");
    BOOST_CHECK_EQUAL(gpt_event.at("effort"), "high");
    BOOST_CHECK(gpt_event.at("status") == 200);
    const auto& raw_event = by_model("gpt-4o");
    BOOST_CHECK_EQUAL(raw_event.at("effort"), "low");
    BOOST_CHECK(raw_event.at("status") == 200);
    for (const auto& model : {"empty-effort-model", "blank-effort-model", "missing-effort-model"}) {
        const auto& event = by_model(model);
        BOOST_CHECK(event.at("status") == 200);
        BOOST_CHECK(!event.contains("effort"));
    }
    const auto& long_effort_event = by_model("long-effort-model");
    BOOST_CHECK_EQUAL(long_effort_event.at("effort"), std::string(64, 'e'));
    BOOST_CHECK(long_effort_event.at("status") == 200);
    const auto& long_model_event = by_model(expected_long_model);
    BOOST_CHECK(!long_model_event.contains("effort"));
    BOOST_CHECK(long_model_event.at("status") == 200);
    const auto& utf8_event = by_model("utf8-effort-model");
    BOOST_CHECK_EQUAL(utf8_event.at("effort"), expected_utf8_effort);
    BOOST_CHECK(utf8_event.at("status") == 200);
    const auto& exact_event = by_model(exact_model);
    BOOST_CHECK_EQUAL(exact_event.at("effort"), "max");
    BOOST_CHECK(exact_event.at("status") == 200);
    BOOST_CHECK(!events.dump().contains("\\u0001"));
    BOOST_CHECK(!events.dump().contains("\\u0002"));
    BOOST_CHECK(!events.dump().contains("\\u0003"));

    auto get = [&](std::string target) {
        tcp::socket socket(io);
        socket.connect(endpoint);
        Request request{http::verb::get, std::move(target), 11};
        request.set(http::field::host, "localhost");
        request.set(http::field::authorization, "Bearer admin-key");
        http::write(socket, request);
        auto response = receive(socket);
        BOOST_REQUIRE_EQUAL(response.result_int(), 200u);
        return Json::parse(response.body());
    };
    auto has_facet = [](const Json& facets, const char* field, const std::string& value) {
        if (!facets.contains(field)) return false;
        const auto& list = facets.at(field);
        if (!list.is_array()) return false;
        for (const auto& item : list) {
            if (item.is_string() && item.get<std::string>() == value) return true;
        }
        return false;
    };
    const auto all = get("/audit?provider=mock&since=0&limit=32");
    const auto& facets = all.at("facets");
    for (const auto& value : {"gpt-4o-telemetry", "gpt-4o", "empty-effort-model",
                              "blank-effort-model", "missing-effort-model", "long-effort-model",
                              "utf8-effort-model"}) {
        BOOST_CHECK(has_facet(facets, "model", value));
    }
    for (const auto& value : {"high", "low", "max"}) {
        BOOST_CHECK(has_facet(facets, "effort", value));
    }
    for (const auto& value : {std::string(64, 'e'), expected_utf8_effort}) {
        BOOST_CHECK(has_facet(facets, "effort", value));
    }
    BOOST_CHECK(has_facet(facets, "model", expected_long_model));
    BOOST_CHECK(has_facet(facets, "model", exact_model));
    BOOST_CHECK(!has_facet(facets, "model", long_model));
    BOOST_CHECK(!has_facet(facets, "model", raw_model));
    BOOST_CHECK(!has_facet(facets, "effort", long_effort));
    BOOST_CHECK(!has_facet(facets, "effort", raw_effort));
    for (const auto& value : facets.at("model")) {
        const auto text = value.get<std::string>();
        BOOST_CHECK(text.find('\x01') == std::string::npos);
        BOOST_CHECK(text.find('\x7f') == std::string::npos);
        BOOST_CHECK_LE(text.size(), 256u);
    }
    for (const auto& value : facets.at("effort")) {
        const auto text = value.get<std::string>();
        BOOST_CHECK(text.find('\x02') == std::string::npos);
        BOOST_CHECK(text.find('\x03') == std::string::npos);
        BOOST_CHECK_LE(text.size(), 64u);
    }
    const auto filtered = get("/audit?model=gpt-4o-telemetry&effort=high");
    BOOST_REQUIRE_EQUAL(filtered.at("events").size(), 1u);
    BOOST_CHECK(filtered.at("facets").at("model").is_array());
    BOOST_CHECK(has_facet(filtered.at("facets"), "model", "gpt-4o-telemetry"));
    BOOST_CHECK_EQUAL(get("/audit?model=gpt-4o").at("events").size(), 1u);
    BOOST_CHECK_EQUAL(get("/audit?effort=low").at("events").size(), 1u);
    BOOST_CHECK_EQUAL(get("/audit?effort=high").at("events").size(), 1u);
    BOOST_CHECK(get("/audit?model=other").at("events").empty());
    BOOST_CHECK(get("/audit?model=gpt-4o-telemetry&effort=low").at("events").empty());
}
