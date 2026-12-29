// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "integration_fixture.hpp"
#include "ner/ner.hpp"
#include "ner/ner_context.hpp"
#include "masking/masking.hpp"

#ifdef CAMOAI_TEST_NER_DIR
BOOST_FIXTURE_TEST_CASE(ner, Fixture) {
    const std::string folder = CAMOAI_TEST_NER_DIR;
    Json policy = {
        {"model", folder + "/model_quantized.onnx"}, {"vocab", folder + "/vocab.txt"},
        {"config", folder + "/config.json"}, {"threshold", 0.8}, {"max_tokens", 32},
        {"actions", {{"PER","mask"},{"ORG","redact"},{"LOC","block"},{"MISC","allow"}}}
    };
    const auto root = "http://127.0.0.1:" + std::to_string(listener.local_endpoint().port());
    for (const auto& change : std::vector<Json>{
        {{"actions", {{"PER","invalid"}}}}, {{"actions", {{"UNKNOWN","mask"}}}},
        {{"exceptions",{{"UNKNOWN",Json::array({"a"})}}}}, {{"exceptions",{{"LOC","a"}}}},
        {{"exceptions",{{"LOC",Json::array({"a b"})}}}}, {{"exceptions",{{"LOC",Json::array({"a","a"})}}}},
        {{"exceptions",{{"MISC",Json::array({"a"})}}}},
        {{"continuation_margin",true}}, {{"continuation_margin",-0.1}}, {{"continuation_margin",1.1}},
        {{"thresholds",{{"LOC",-0.1}}}}, {{"thresholds",{{"ORG",1.01}}}},
        {{"thresholds",{{"UNKNOWN",0.8}}}}, {{"thresholds",{{"LOC",true}}}}, {{"thresholds",Json::array()}},
        {{"max_tokens", 4}}, {{"max_tokens", 1.5}}, {{"threshold", 1.1}},
        {{"intra_op_threads", 0}}, {{"intra_op_threads", 65}}, {{"intra_op_threads", 1.5}},
        {{"vocab", "missing.txt"}}, {{"unknown", true}}
    }) {
        auto invalid = policy;
        invalid.update(change);
        test::ProxyProcess rejected;
        rejected.launch({{"ner", invalid}}, root);
        rejected.expect_failure();
    }
    proxy.launch({{"management",{{"enabled",true}}},{"ner",policy}, {"cache",{{"min_fragment_bytes",0}}},
                  {"parallelism",{{"min_parallel_bytes",0},{"max_workers_per_request",3}}}}, root);
    endpoint = {net::ip::address_v4::loopback(), proxy.port()};
    auto body = prompt();
    body["messages"] = Json::array({{{"role","user"},{"content","My name is Sarah and I live in London."}}});
    BOOST_REQUIRE_EQUAL(local(send(body)).result_int(), 403u);
    const auto blocked = recorded("policy_blocked");
    BOOST_CHECK(blocked.at("rules").at("ner") == 3);
    BOOST_CHECK(blocked.at("rules").at("total") == default_builtin_count() + 3);
    body["messages"][0]["content"] = "My name is Wolfgang and I work for Microsoft.";
    auto client = send(body);
    Exchange upstream(listener);
    const auto text = upstream.body.at("messages")[0]["content"].get<std::string>();
    BOOST_TEST_MESSAGE(text);
    BOOST_CHECK(text.find("Wolfgang") == std::string::npos);
    BOOST_CHECK(text.find("Microsoft") == std::string::npos);
    BOOST_CHECK(text.find("[REDACTED]") != std::string::npos);
    upstream.complete(text);
    const auto response = receive(client);
    BOOST_CHECK(response.body().find("Wolfgang") != std::string::npos);
    BOOST_CHECK(response.body().find("Microsoft") == std::string::npos);
    auto repeat = send(body);
    Exchange cached(listener);
    const auto masked = cached.body.at("messages")[0]["content"].get<std::string>();
    BOOST_CHECK_EQUAL(masked, text);
    BOOST_CHECK(masked.find("Wolfgang") == std::string::npos);
    cached.complete(masked);
    BOOST_CHECK(receive(repeat).body().find("Wolfgang") != std::string::npos);
    auto metrics = [&] {
        return local(send({}, "/metrics", "", "application/json", http::verb::get)).body();
    };
    const auto stats = metrics();
    BOOST_CHECK(stats.find("camoai_cache_hits_total 4\n") != std::string::npos);
    BOOST_CHECK(stats.find("camoai_ner_inferences_total 3\n") != std::string::npos);
    BOOST_CHECK(stats.find("Wolfgang") == std::string::npos);
    body["messages"][0]["content"] = "🙂 Café — dzień dobry. My name is Wolfgang and I work for Microsoft.";
    BOOST_REQUIRE_EQUAL(local(send(body)).result_int(),403u);
    body["messages"][0]["content"] = "🙂 — My name is Wolfgang and I work for Microsoft.";
    auto unicode_client = send(body);
    Exchange unicode_upstream(listener);
    const auto unicode = unicode_upstream.body.at("messages")[0].at("content").get<std::string>();
    BOOST_CHECK(!unicode.contains("Wolfgang"));
    BOOST_CHECK(unicode.contains("🙂"));
    unicode_upstream.complete(unicode);
    const auto restored = receive(unicode_client);
    BOOST_CHECK(restored.body().contains("Wolfgang"));
    BOOST_CHECK(!restored.body().contains("Microsoft"));
    for (int words : {25,26,27}) {
        std::string prefix;
        for (int i=0;i<words;++i) prefix += "hello ";
        body["messages"][0]["content"] = prefix + "I live in London.";
        BOOST_CHECK_EQUAL(local(send(body)).result_int(),403u);
    }
    std::string long_prompt;
    for (int i = 0; i < 50; ++i) long_prompt += "Hello. ";
    body["messages"][0]["content"] = long_prompt + "I live in London.";
    BOOST_CHECK_EQUAL(local(send(body)).result_int(), 403u);

    const auto report = metrics();
    std::smatch assisted;
    BOOST_REQUIRE(std::regex_search(report,assisted,std::regex(R"((?:^|\n)camoai_assisted_tasks_total ([0-9]+)\n)")));
    BOOST_CHECK_GT(std::stoull(assisted[1].str()),0u);
    auto admin_stats = [&] {
        tcp::socket socket(io);
        socket.connect(endpoint);
        Request request{http::verb::get,"/stats",11};
        request.set(http::field::host,"localhost");
        request.set(http::field::authorization,"Bearer admin-key");
        http::write(socket,request);
        return Json::parse(receive(socket).body());
    };
    const auto before_reload = admin_stats();
    auto missing = policy;
    missing["model"] = folder + "/missing-model-fixture.onnx";
    proxy.reload({{"management",{{"enabled",true}}},{"ner",missing},
                  {"parallelism",{{"min_parallel_bytes",0},{"max_workers_per_request",3}}}});
    Json failed_reload = Json::object();
    wait_until("failed NER configuration reload", [&] {
        failed_reload = admin_stats();
        return failed_reload.at("reload_failures").get<unsigned>() >
               before_reload.at("reload_failures").get<unsigned>();
    }, [&] { return failed_reload.dump(); });
    BOOST_CHECK_GE(failed_reload.at("reload_failures").get<unsigned>(), 1u);
    BOOST_CHECK_EQUAL(failed_reload.at("reloads"), before_reload.at("reloads"));
    body["messages"][0]["content"] = "I live in London.";
    BOOST_REQUIRE_EQUAL(local(send(body)).result_int(),403u);
    {
        const auto original = endpoint;
        test::ProxyProcess native;
        native.launch({{"ner",policy},{"providers",{{"mock",{{"base_url",root+"/v1"}}}}},
                       {"default_provider","mock"},{"fallback_provider","mock"},{"messages","mock"}},root);
        endpoint = {net::ip::address_v4::loopback(), native.port()};
        auto input = Json::parse(R"({"model":"mock","input":[{"type":"message","role":"user","name":"London","content":"hello"}]})");
        BOOST_CHECK_EQUAL(local(send(input,"/v1/responses")).result_int(),403u);
        input["input"][0].erase("name");
        input["input"][0]["John Smith"] = "x";
        BOOST_CHECK_EQUAL(local(send(input,"/v1/responses")).result_int(),403u);
        auto history = Json::parse(R"({"model":"mock","max_tokens":10,"messages":[{"role":"assistant","content":[{"type":"thinking","thinking":"Wolfgang","signature":"opaque"}]}]})");
        BOOST_CHECK_EQUAL(local(send(history,"/v1/messages")).result_int(),403u);
        history["messages"][0]["content"][0] = {{"type","thinking"},{"thinking","hello"},{"signature","London"}};
        BOOST_CHECK_EQUAL(local(send(history,"/v1/messages")).result_int(),403u);
        auto tools = Json::parse(R"({"model":"mock","messages":[{"role":"user","content":"hello"}],"tools":[{"type":"function","function":{"name":"Wolfgang"}}]})");
        auto request = send(tools);
        Exchange upstream(listener);
        BOOST_CHECK(upstream.body.at("tools")[0].at("function").at("name").get<std::string>().starts_with("CAMO_"));
        BOOST_CHECK(!upstream.body.dump().contains("Wolfgang"));
        upstream.complete("ok");
        BOOST_CHECK_EQUAL(receive(request).result_int(),200u);
        endpoint = original;
    }
    const std::string multilingual = "🙂 Café — dzień dobry. My name is Wolfgang and I work for Microsoft.";
    {
        const auto original = endpoint;
        auto masking = policy;
        masking["actions"]["LOC"] = "mask";
        test::ProxyProcess masked_words;
        masked_words.launch({{"ner",masking}},root);
        endpoint = {net::ip::address_v4::loopback(), masked_words.port()};
        body["messages"][0]["content"] = multilingual;
        auto request = send(body);
        Exchange upstream(listener);
        const auto text = upstream.body.at("messages")[0].at("content").get<std::string>();
        BOOST_CHECK(std::regex_match(text,std::regex(R"(🙂 Café — CAMO_[A-Za-z0-9_]+ dobry\. My name is CAMO_[A-Za-z0-9_]+ and I work for \[REDACTED\]\.)")));
        upstream.complete(text);
        BOOST_CHECK(receive(request).body().contains("🙂 Café — dzień dobry. My name is Wolfgang and I work for [REDACTED]."));
        endpoint = original;
    }
    const Json reviewed = Json::array({
        {{"text",multilingual},{"word","dzień"},{"category","LOC"},{"expected",false}},
        {{"text","I live in London."},{"word","London"},{"category","LOC"},{"expected",true}},
        {{"text","I live in London."},{"word","live"},{"category","LOC"},{"expected",false}},
        {{"text",multilingual},{"word","Wolfgang"},{"category","PER"},{"expected",true}}
    });
    BOOST_CHECK(!metrics().contains("camoai_ner_verified_"));
    for (const auto& samples : std::vector<Json>{Json::array(), Json::array({reviewed[0],reviewed[0]}),
            Json::array({{{"text","London London"},{"word","London"},{"category","LOC"},{"expected",true}}}),
            Json::array({{{"text","London"},{"word","Lon"},{"category","LOC"},{"expected",false}}}),
            Json::array({{{"text","London"},{"word","London"},{"category","BAD"},{"expected",true}}}),
            Json::array({{{"text","London"},{"word","London"},{"category","LOC"},{"expected",true},{"language","pl bad"}}}),
            Json::array({{{"text","London"},{"word","London"},{"category","LOC"},{"expected",true},{"language",7}}}),
            Json::array({{{"text","London"},{"word","London"},{"category","LOC"},{"expected",true},{"language","en"},{"extra",true}}})}) {
        auto invalid = policy;
        invalid["verified_samples"] = samples;
        test::ProxyProcess rejected;
        rejected.launch({{"ner",invalid}},root);
        rejected.expect_failure();
    }
    {
        auto baseline = policy;
        baseline["verified_samples"] = reviewed;
        test::ProxyProcess measured;
        measured.launch({{"ner",baseline}},root);
        endpoint = {net::ip::address_v4::loopback(), measured.port()};
        const auto result = metrics();
        BOOST_CHECK(result.contains("camoai_ner_verified_samples 4\n"));
        BOOST_CHECK(result.contains("camoai_ner_verified_false_positives 1\n"));
        BOOST_CHECK(result.contains("camoai_ner_verified_true_negatives 1\n"));
        BOOST_CHECK(result.contains("camoai_ner_verified_false_positive_ratio 0.500000\n"));
        BOOST_CHECK(result.contains("camoai_ner_verified_true_positives 2\n"));
        BOOST_CHECK(result.contains("camoai_ner_verified_false_negatives 0\n"));
        BOOST_CHECK(result.contains("camoai_ner_inferences_total 0\n"));
        BOOST_CHECK(!result.contains("dzień") && !result.contains("Wolfgang"));
    }
    {
        auto corpus = policy;
        Json locations = Json::array();
        auto positive = [&](const char* text, const char* word) {
            locations.push_back({{"text",text},{"word",word},{"category","LOC"},{"expected",true}});
        };
        positive("Mieszkam w Warszawie.","Warszawie");
        positive("Ich wohne in Berlin.","Berlin");
        positive("Je vis à Paris.","Paris");
        positive("Vivo en Madrid.","Madrid");
        positive("Vivo a Roma.","Roma");
        positive("Я живу в Москве.","Москве");
        locations.push_back(reviewed[0]); // Polish greeting, a known false positive.
        locations.push_back(reviewed[2]); // English verb, a true negative.
        corpus["verified_samples"] = locations;
        test::ProxyProcess languages;
        languages.launch({{"ner",corpus}},root);
        endpoint = {net::ip::address_v4::loopback(), languages.port()};
        const auto result = metrics();
        // Review changes to the pinned model's confusion matrix explicitly.
        BOOST_CHECK(result.contains("camoai_ner_verified_samples 8\n"));
        BOOST_CHECK(result.contains("camoai_ner_verified_true_positives 4\n"));
        BOOST_CHECK(result.contains("camoai_ner_verified_false_negatives 2\n"));
        BOOST_CHECK(result.contains("camoai_ner_verified_false_positives 1\n"));
        BOOST_CHECK(result.contains("camoai_ner_verified_true_negatives 1\n"));
        BOOST_CHECK(result.contains("camoai_ner_verified_false_positive_ratio 0.500000\n"));
    }
    auto verify_override = [&](Json options) {
        options["verified_samples"] = reviewed;
        test::ProxyProcess tuned;
        tuned.launch({{"ner",options}},root);
        endpoint = {net::ip::address_v4::loopback(), tuned.port()};
        BOOST_CHECK(metrics().contains("camoai_ner_verified_false_positives 0\n"));
        BOOST_CHECK(metrics().contains("camoai_ner_verified_true_positives 2\n"));
        body["messages"][0]["content"] = multilingual;
        auto request = send(body);
        Exchange upstream(listener);
        const auto text = upstream.body.at("messages")[0].at("content").get<std::string>();
        BOOST_CHECK(text.starts_with("🙂 Café — dzień dobry. My name is CAMO_"));
        BOOST_CHECK(!text.contains("Wolfgang"));
        BOOST_CHECK(text.ends_with("and I work for [REDACTED]."));
        upstream.complete(text);
        BOOST_CHECK(receive(request).body().contains("dzień dobry. My name is Wolfgang"));
        body["messages"][0]["content"] = "I live in London.";
        BOOST_CHECK_EQUAL(local(send(body)).result_int(),403u);
    };
    ::camoai::detail::ContinuationContext context;
    BOOST_CHECK(!context.accept("I-LOC", .8, .9, .15, true, true));
    BOOST_CHECK(context.accept("B-LOC", .95, .9, .15, true, true));
    BOOST_CHECK(context.accept("I-LOC", .8, .9, .15, true, true));
    BOOST_CHECK(!context.accept("I-LOC", .8, .9, .15, true, true));
    BOOST_CHECK(context.accept("B-LOC", .95, .9, .15, true, true));
    BOOST_CHECK(!context.accept("I-ORG", .8, .9, .15, true, true));
    BOOST_CHECK(!context.accept("B-LOC", .95, .9, .15, false, true));
    BOOST_CHECK(!context.accept("I-LOC", .8, .9, .15, true, true));
    auto tuned = policy;
    tuned["continuation_margin"] = 0.15;
    tuned["thresholds"] = {{"LOC",0.9}};
    verify_override(tuned);
    tuned = policy;
    tuned["exceptions"] = {{"LOC",Json::array({"dzień","Wolfgang","Lon"})}};
    verify_override(tuned);
    policy["actions"]["LOC"] = "allow";
    test::ProxyProcess allowed;
    allowed.launch({{"ner", policy}}, root);
    endpoint = {net::ip::address_v4::loopback(), allowed.port()};
    body["messages"][0]["content"] = "I live in London. Email alice@example.org";
    auto contact = send(body);
    Exchange visible(listener);
    const auto outgoing = visible.body.at("messages")[0]["content"].get<std::string>();
    BOOST_CHECK(outgoing.find("London") != std::string::npos);
    BOOST_CHECK(outgoing.find("alice@example.org") == std::string::npos);
    visible.complete(outgoing);
    BOOST_CHECK(receive(contact).body().find("alice@example.org") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(ner_privacy_profile_actions) {
    const std::string folder = CAMOAI_TEST_NER_DIR;
    Json base = {
        {"model", folder + "/model_quantized.onnx"}, {"vocab", folder + "/vocab.txt"},
        {"config", folder + "/config.json"}, {"threshold", 0.8}, {"max_tokens", 32u}
    };
    auto rules = [&](std::string_view profile, Json extra = Json::object()) {
        auto options = base;
        options.update(extra);
        return camo::load_ner(options, folder, {}, profile)->active_rules();
    };
    BOOST_CHECK_EQUAL(rules("balanced"), 1u);
    BOOST_CHECK_EQUAL(rules("strict"), 3u);
    BOOST_CHECK_EQUAL(rules("maximum"), 4u);
    BOOST_CHECK_EQUAL(rules(""), 4u);
    BOOST_CHECK_EQUAL(rules("balanced", {{"actions", {{"PER", "allow"}, {"LOC", "mask"}}}}), 1u);
    BOOST_CHECK_EQUAL(rules("strict", {{"actions", {{"MISC", "mask"}}}}), 4u);
    BOOST_CHECK_EXCEPTION(rules("invalid"), std::invalid_argument, [](const std::invalid_argument& error) {
        return std::string(error.what()).contains("Unknown privacy profile");
    });
}
#endif
