// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "detection/detection_cache.hpp"
#include "masking/masking.hpp"
#include "detection/work_sharing.hpp"

#include <boost/test/unit_test.hpp>
#include <nlohmann/json.hpp>

#include <future>
#include <thread>

namespace {
using namespace std::chrono_literals;
using camo::DetectionCache;
using camo::Detections;
using Json = nlohmann::json;

const Json small_cache{{"min_fragment_bytes", 0}, {"shards", 1}, {"max_entries", 2}, {"ttl_seconds", 5}};

bool has_metric(const DetectionCache& cache, const std::string& sample) {
    return cache.metrics().find("camoai_cache_" + sample + "\n") != std::string::npos;
}

// Masking instances intentionally randomize the 12-hex-digit token prefix per
// instance; canonicalize it so separate instances can be compared structurally.
std::string canonicalize_token_prefixes(std::string text) {
    constexpr std::string_view marker = "CAMO_";
    constexpr std::size_t hex_digits = 12;
    for (std::size_t pos = 0; (pos = text.find(marker, pos)) != std::string::npos;
         pos += marker.size() + hex_digits + 1) {
        const auto start = pos + marker.size();
        if (start + hex_digits >= text.size() || text[start + hex_digits] != '_') continue;
        bool hex = true;
        for (std::size_t i = 0; i < hex_digits; ++i) {
            const char c = text[start + i];
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) { hex = false; break; }
        }
        if (hex) text.replace(start, hex_digits, "000000000000");
    }
    return text;
}

BOOST_AUTO_TEST_CASE(lru_expiry_and_negative_entries) {
    auto now = DetectionCache::Clock::now();
    DetectionCache cache(small_cache, [&] { return now; });
    unsigned calls = 0;
    auto scan = [&] { ++calls; return Detections{}; };
    for (auto text : {"a", "b", "a", "c", "a", "b"}) cache.detect(text, false, scan);
    BOOST_TEST(calls == 4u);
    BOOST_CHECK(has_metric(cache, "hits_total 2"));
    BOOST_CHECK(has_metric(cache, "entries 2"));
    BOOST_CHECK(has_metric(cache, "evictions_total 2"));
    now += 5s;
    cache.detect("b", false, scan);
    BOOST_TEST(calls == 5u);
    BOOST_CHECK(has_metric(cache, "evictions_total 3"));
    cache.detect("b", true, scan);
    BOOST_TEST(calls == 6u);
}

BOOST_AUTO_TEST_CASE(cache_bypasses_and_memory_bound) {
    for (auto overrides : std::vector<Json>{
        {{"enabled",false}}, {{"negative_caching",false}}, {{"detectors",{{"regex",false}}}},
        {{"min_fragment_bytes",100}}
    }) {
        auto options = small_cache;
        options.update(overrides);
        DetectionCache cache(options);
        unsigned calls = 0;
        for (int i = 0; i < 2; ++i) {
            cache.detect("test", false, [&] { ++calls; return Detections{}; });
        }
        BOOST_TEST(calls == 2u);
        BOOST_CHECK(has_metric(cache, "entries 0"));
    }
    DetectionCache cache({{"max_memory_mb",1},{"shards",1},{"min_fragment_bytes",0},{"single_flight",false}});
    cache.detect("a", false, [] { return Detections(30000); });
    cache.detect("b", false, [] { return Detections(30000); });
    BOOST_CHECK(has_metric(cache, "evictions_total 1"));
    cache.detect("huge", false, [] { return Detections(100000); });
    BOOST_CHECK(has_metric(cache, "entries 1"));
    BOOST_CHECK(cache.metrics().find("huge") == std::string::npos);
}

BOOST_AUTO_TEST_CASE(reject_invalid_settings) {
    for (const auto& options : std::vector<Json>{
        {{"ttl_seconds",0}}, {{"strategy","other"}}, {{"detectors",{{"unknown",true}}}},
        {{"max_entries",-1}}, {{"other",3}}, Json::array()
    }) {
        BOOST_CHECK_THROW(DetectionCache{options}, std::invalid_argument);
    }
    for (const auto& settings : std::vector<Json>{
        {{"mode","unknown"}}, {{"max_workers_per_request",5}}, {{"reserved_workers",4}},
        {{"parallel_regex",true},{"unknown",true}}, {{"min_parallel_bytes",-1}}
    }) {
        BOOST_CHECK_THROW(camo::WorkSharing(settings, 4), std::invalid_argument);
    }
}

BOOST_AUTO_TEST_CASE(expiration_during_unrelated_computation) {
    std::atomic_int seconds{0};
    DetectionCache cache(small_cache,[&]{return DetectionCache::Clock::time_point{} + std::chrono::seconds(seconds.load());});
    unsigned scans = 0;
    auto compute = [&]{ ++scans; return Detections{}; };
    cache.detect("existing",false,compute);
    std::promise<void> start,finish;
    auto gate = finish.get_future();
    auto slow = std::async(std::launch::async,[&]{
        return cache.detect("slow",false,[&]{ start.set_value(); gate.wait(); return Detections{{0,1,true}}; });
    });
    start.get_future().wait();
    seconds = 5;
    cache.detect("existing",false,compute);
    finish.set_value();
    BOOST_REQUIRE(slow.get().front().redact);
    seconds = 9;
    BOOST_CHECK_EQUAL(cache.detect("slow",false,compute).size(),1u);
    BOOST_CHECK_EQUAL(scans,2u);
    seconds = 10;
    BOOST_CHECK(cache.detect("slow",false,compute).empty());
}

BOOST_AUTO_TEST_CASE(concurrent_eviction_in_one_shard) {
    DetectionCache cache(small_cache);
    std::promise<void> start;
    auto gate = start.get_future().share();
    std::vector<std::future<bool>> requests;
    for (unsigned i=0;i<8;++i) requests.push_back(std::async(std::launch::async,[&,i]{
        gate.wait();
        for (unsigned j=0;j<100;++j) {
            auto value = cache.detect(std::to_string(i)+"-"+std::to_string(j),false,[i]{return Detections{{0,1,bool(i%2)}};});
            if (value.size()!=1 || value.front().redact != bool(i%2)) return false;
        }
        return true;
    }));
    start.set_value();
    for (auto& request : requests) BOOST_CHECK(request.get());
    BOOST_CHECK(has_metric(cache,"entries 2"));
    BOOST_CHECK(has_metric(cache,"evictions_total 798"));
}

BOOST_AUTO_TEST_CASE(single_flight_success_and_failure) {
    for (bool fail : {false,true}) {
        DetectionCache cache(small_cache);
        std::promise<void> release;
        auto gate = release.get_future().share();
        std::atomic_uint calls = 0;
        auto read = [&] {
            return cache.detect("shared", true, [&] {
                ++calls;
                gate.wait();
                if (fail) throw camo::PolicyBlocked();
                return Detections{{1,4,true}};
            });
        };
        std::vector<std::future<Detections>> readers;
        for (int i = 0; i < 8; ++i) readers.push_back(std::async(std::launch::async, read));
        const auto deadline = DetectionCache::Clock::now() + 30s;
        while (!has_metric(cache, "singleflight_waits_total 7") && DetectionCache::Clock::now() < deadline) {
            std::this_thread::yield();
        }
        release.set_value();
        BOOST_CHECK(has_metric(cache, "singleflight_waits_total 7"));
        for (auto& reader : readers) {
            if (fail) BOOST_CHECK_THROW(static_cast<void>(reader.get()), camo::PolicyBlocked);
            else BOOST_CHECK(reader.get().at(0).redact);
        }
        BOOST_TEST(calls.load() == 1u);
        if (fail) {
            BOOST_CHECK_THROW(read(), camo::PolicyBlocked);
            BOOST_TEST(calls.load() == 2u);
        }
    }
}

BOOST_AUTO_TEST_CASE(cache_keeps_masks_request_local) {
    camo::DetectionPolicy policy{camo::default_patterns(), {}, std::make_shared<DetectionCache>(small_cache), {}};
    camo::Masking first(policy);
    camo::Masking second(policy);
    const auto a = first.mask("test@example.org");
    const auto b = second.mask("test@example.org");
    BOOST_TEST(a != b);
    BOOST_TEST(second.restore(a) == a);
    BOOST_TEST(second.restore(b) == "test@example.org");
    BOOST_CHECK(has_metric(*policy.cache, "hits_total 1"));
}

BOOST_AUTO_TEST_CASE(idle_worker_helps_and_propagates_errors) {
    camo::WorkSharing pool({{"reserved_workers",1},{"min_parallel_bytes",10}}, 3);
    BOOST_REQUIRE(pool.acquire_accept());
    std::jthread helper([&] { pool.acquire_accept(); });
    std::promise<void> claimed;
    auto started = claimed.get_future();
    bool helped = false;
    pool.run(2, 20, true, [&](std::size_t i) {
        if (i == 0) helped = started.wait_for(30s) == std::future_status::ready;
        else claimed.set_value();
    });
    const auto launch = [&] {
        pool.run(2, 20, true, [](std::size_t i) {
            if (i == 1) throw camo::PolicyBlocked();
        });
    };
    bool caught = false;
    try { launch(); } catch (const camo::PolicyBlocked&) { caught = true; }
    pool.stop();
    helper.join();
    BOOST_CHECK(caught);
    BOOST_CHECK(helped);
    BOOST_CHECK(pool.assisted() > 0);
    pool.release_accept();
}

BOOST_AUTO_TEST_CASE(serial_paths_and_parallel_regex) {
    camo::WorkSharing scheduler(Json::object(), 1);
    int calls = 0;
    scheduler.run(5, 8000, true, [&](std::size_t) { ++calls; });
    BOOST_TEST(calls == 5);
    auto workers = std::make_shared<camo::WorkSharing>(
        Json{{"mode","fixed"},{"reserved_workers",1},{"parallel_regex",true}}, 3);
    auto patterns = camo::load_patterns({{"patterns",{{"customer","CUST-[0-9]+"}}}});
    camo::DetectionPolicy policy{patterns, {}, {}, workers};
    camo::Masking masking(policy);
    const auto text = std::string(65536,' ') + "CUST-1234 mail@example.org";
    BOOST_REQUIRE(workers->acquire_accept());
    std::jthread helper([&]{ workers->acquire_accept(); });
    struct Stop { camo::WorkSharing& pool; ~Stop(){ pool.stop(); } } stop{*workers};
    std::string hidden;
    auto deadline = std::chrono::steady_clock::now() + 3s;
    do { hidden = masking.mask(text); }
    while (!workers->assisted() && std::chrono::steady_clock::now() < deadline);
    BOOST_REQUIRE_GT(workers->assisted(),0u);
    BOOST_CHECK(!hidden.contains("mail@example.org"));
    BOOST_CHECK(hidden.find("CUST") == std::string::npos);
    BOOST_TEST(masking.restore(hidden) == text);
}

BOOST_AUTO_TEST_CASE(sharded_builtins_match_serial_detection) {
    const auto options = Json::parse(R"({
        "builtin_actions":{"email":"redact","aws":"block"},
        "patterns":{
            "customer":{"regex":"CUST-[0-9]+","action":"mask"},
            "project":{"literal":"Project [A]+","action":"block"}
        }
    })");
    const std::vector<std::string> inputs{
        "name@example.org CUST-12 192.168.1.10 Project AAA",
        "contact: first.last+tag@sub.example.org, ip 10.0.0.1",
        "CUST-1 CUST-2 m@example.org",
    };
    for (bool classify : {false, true}) {
        const auto serial = camo::load_patterns(options, classify);
        for (std::size_t shards : {2u, 4u, 8u}) {
            const auto split = camo::load_patterns(options, classify, nullptr, shards);
            for (const auto& input : inputs) {
                camo::Masking expected(serial);
                camo::Masking actual(split);
                const auto expected_text = expected.mask(input);
                const auto actual_text = actual.mask(input);
                BOOST_TEST(canonicalize_token_prefixes(actual_text) ==
                           canonicalize_token_prefixes(expected_text));
                BOOST_TEST(actual.restore(actual_text) == expected.restore(expected_text));
                BOOST_TEST(actual.counts.masked == expected.counts.masked);
                BOOST_TEST(actual.counts.redacted == expected.counts.redacted);
                BOOST_CHECK(actual.counts.types == expected.counts.types);
                BOOST_CHECK_THROW(actual.mask("AKIA0000000000000000"), camo::PolicyBlocked);
                BOOST_CHECK_THROW(actual.mask("Project [A]+"), camo::PolicyBlocked);
            }
        }
    }
}
} // namespace

BOOST_AUTO_TEST_CASE(regex_policy_actions_survive_cache_and_overlaps) {
    auto options = Json::parse(R"({
        "builtin_actions":{"aws":"block","email":"redact"},
        "patterns":{
            "project":{"literal":"Project [A]+","action":"block"},
            "domain":{"regex":"example[.]org","action":"mask"},
            "code":{"regex":"CUST-[0-9]+","action":"redact"},
            "exact":{"literal":"[X]"}
        }
    })");
    for (bool classify : {false,true}) {
        camo::DetectionPolicy policy{camo::load_patterns(options, classify), {},
            std::make_shared<DetectionCache>(small_cache), {}};
        for (int i = 0; i < 2; ++i) {
            camo::Masking m(policy);
            auto text = m.mask("name@example.org CUST-12 [X] Project AAA");
            BOOST_CHECK(m.restore(text) == "[REDACTED] [REDACTED] [X] Project AAA");
            BOOST_CHECK(m.counts.redacted == 2);
            BOOST_CHECK(m.counts.masked == 1);
            BOOST_CHECK_THROW(m.mask("AKIA0000000000000000@example.org"), camo::PolicyBlocked);
            BOOST_CHECK(m.counts.hits == (i ? 2u : 0u));
            if (classify) {
                BOOST_CHECK(m.counts.types.at("email") == 1);
                BOOST_CHECK(m.counts.types.at("aws") == 1);
            }
        }
        camo::Masking m(policy);
        BOOST_CHECK_THROW(m.mask("Project [A]+"), camo::PolicyBlocked);
    }
    for (auto data : {
        R"({"builtin_actions":{"aws":"ignore"}})",
        R"({"builtin_actions":{"unknown":"block"}})",
        R"({"builtin_actions":false})",
        R"({"disabled":["aws"],"builtin_actions":{"aws":"mask"}})",
        R"({"patterns":{"bad":{"regex":"x","literal":"y"}}})",
        R"({"patterns":{"bad":{"regex":"x","extra":1}}})",
        R"({"patterns":{"bad":{"literal":1}}})",
        R"({"patterns":{"bad":{"literal":""}}})",
        R"({"patterns":{"bad":{"regex":"x","action":"ignore"}}})"
    }) {
        BOOST_CHECK_THROW(camo::load_patterns(Json::parse(data)), std::exception);
    }
}

BOOST_AUTO_TEST_CASE(allowlist_is_exact_and_rule_scoped) {
    auto options = Json::parse(R"({
        "patterns":{"customer":"CUST-[0-9]+","restricted":{"literal":"secret","action":"block"}},
        "allowlist":{"builtin":{"email":["public@example.org","secret@example.org"]},"custom":{"customer":["CUST-10"]}}
    })");
    for (bool classify : {false,true}) {
        camo::Masking m(camo::load_patterns(options, classify));
        BOOST_CHECK(!m.contains_secret("public@example.org CUST-10"));
        BOOST_CHECK(m.contains_secret("public@example.org CUST-100"));
        BOOST_CHECK_EQUAL(m.mask("public@example.org CUST-10"), "public@example.org CUST-10");
        BOOST_CHECK(m.mask("PUBLIC@example.org").starts_with("CAMO_"));
        BOOST_CHECK_THROW(m.mask("secret@example.org"), camo::PolicyBlocked);
    }
    options["builtin_actions"]["email"] = "block";
    BOOST_CHECK_THROW(camo::load_patterns(options), std::invalid_argument);
    for (auto invalid : {R"({"unknown":[]})", R"({"builtin":[]})", R"({"custom":{"missing":["x"]}})",
                         R"({"builtin":{"email":[""]}})", R"({"builtin":{"missing":["x"]}})"}) {
        BOOST_CHECK_THROW(camo::load_patterns({{"allowlist",Json::parse(invalid)}}), std::invalid_argument);
    }
}
