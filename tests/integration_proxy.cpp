// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#define BOOST_TEST_MODULE CamoAI_HTTP
#include "integration_fixture.hpp"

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
        BOOST_REQUIRE_MESSAGE(::poll(waiting,2,5000) > 0 && (waiting[0].revents & POLLIN),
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
    proxy.launch({{"server", {{"workers", 2}, {"max_connections", 1}, {"max_concurrent_requests", 1}, {"stream_workers", 1}}}},
                 root);
    endpoint = {net::ip::address_v4::loopback(), proxy.port()};
    tcp::socket idle(io);
    idle.connect(endpoint);
    const std::string partial = "GET /healthz HTTP/1.1\r\nHost: localhost\r\n";
    net::write(idle, net::buffer(partial));
    auto health = [&] {
        return local(send({}, "/healthz", "", "application/json", http::verb::get)).result_int();
    };
    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    while (health() != 503u && std::chrono::steady_clock::now() < deadline)
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    BOOST_CHECK_EQUAL(health(), 503u);
    idle.close();
    deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    while (health() != 200u && std::chrono::steady_clock::now() < deadline)
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    BOOST_CHECK_EQUAL(health(), 200u);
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

BOOST_FIXTURE_TEST_CASE(keep_alive_idle_eviction, Fixture) {
    const auto root = "http://127.0.0.1:" + std::to_string(listener.local_endpoint().port());
    proxy.launch({{"disabled", {"aws"}},
                  {"patterns", {{"customer", "CUST-[0-9]{6}"}, {"domain", "intranet[.]corp[.]example"}}},
                  {"server", {{"workers", 1}, {"max_connections", 1}, {"max_concurrent_requests", 1},
                              {"client_timeout_seconds", 3}}}}, root);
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
    auto health = local(send({}, "/healthz", "", "application/json", http::verb::get));
    BOOST_CHECK_EQUAL(health.result_int(), 200u);
    keep.non_blocking(true);
    char byte{};
    beast::error_code error;
    const auto closed = std::chrono::steady_clock::now() + std::chrono::seconds(2);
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

BOOST_FIXTURE_TEST_CASE(keep_alive_idle_timeout, Fixture) {
    const auto root = "http://127.0.0.1:" + std::to_string(listener.local_endpoint().port());
    proxy.launch({{"disabled", {"aws"}},
                  {"patterns", {{"customer", "CUST-[0-9]{6}"}, {"domain", "intranet[.]corp[.]example"}}},
                  {"server", {{"workers", 1}, {"max_connections", 2}, {"max_concurrent_requests", 1},
                              {"client_timeout_seconds", 1}}}}, root);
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
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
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
    BOOST_REQUIRE_GT(::poll(&released, 1, 5000), 0);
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
        for (int i=0;i<150;++i) {
            // Wake management readers without waiting for the heartbeat.
            (void)local(get("/unknown-route"));
            auto response = local(get("/stats"));
            if (response.result_int()==200 && Json::parse(response.body()).at("streams")==0) return true;
            usleep(20000);
        }
        return false;
    };
    for (auto path : {"/logs/stream","/audit/stream","/discovery/stream"}) {
        auto socket = get(path);
        // Observe registration on a separate connection before resetting the unread stream.
        const auto deadline = std::chrono::steady_clock::now()+std::chrono::seconds(3);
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

BOOST_FIXTURE_TEST_CASE(stable, Fixture) {
    const auto root = "http://127.0.0.1:" + std::to_string(listener.local_endpoint().port());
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
        upstream.complete(text);
        BOOST_CHECK(receive(client).body().find(secret) != std::string::npos);
    }
}
