// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "detection/detection_cache.hpp"
#include "masking/masking.hpp"
#include "detection/work_sharing.hpp"

#include <boost/test/unit_test.hpp>
#include "core/json.hpp"

#include <atomic>
#include <chrono>
#include <functional>
#include <future>
#include <mutex>
#include <string_view>
#include <thread>

namespace {
using namespace std::chrono_literals;
using camo::DetectionCache;
using camo::Detections;
using Json = camo::Json;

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

void default_overlap_detections(std::string_view text, Detections& matches) {
    auto add = [&](std::string_view needle, bool redact, float confidence) {
        for (auto pos = text.find(needle); pos != std::string_view::npos;
             pos = text.find(needle, pos + needle.size())) {
            auto& span = matches.emplace_back(pos, pos + needle.size());
            span.redact = redact;
            span.confidence = confidence;
            span.source = camo::DetectionSource::ner;
        }
    };
    add("Alice", false, 0.97f);
    add("Bob", true, 0.93f);
    add("Charlie", false, 0.88f);
}

struct FakeNerDetector : camo::EntityDetector {
    bool ane = false;
    mutable std::atomic_uint calls{0};
    mutable std::atomic_uint active{0};
    mutable std::atomic_uint finished{0};
    mutable std::atomic_bool ran_inline{false};
    mutable std::chrono::milliseconds delay{0};
    mutable std::function<void(std::string_view, Detections&)> compute;
    std::thread::id caller{};

    bool uses_neural_engine() const override { return ane; }

    void detect(std::string_view text, std::vector<camo::Detection>& matches) const override {
        ++active;
        ++calls;
        ran_inline = std::this_thread::get_id() == caller;
        if (delay.count()) std::this_thread::sleep_for(delay);
        try {
            if (compute) compute(text, matches);
            else default_overlap_detections(text, matches);
        } catch (...) {
            --active;
            ++finished;
            throw;
        }
        --active;
        ++finished;
    }
};

const Json overlap_cache_options{
    {"min_fragment_bytes", 0}, {"shards", 1}, {"max_entries", 32}, {"ttl_seconds", 60}};

camo::Patterns overlap_patterns() {
    return camo::load_patterns(Json::parse(R"({
        "builtin_actions":{"email":"redact"},
        "patterns":{
            "customer":{"regex":"CUST-[0-9]+","action":"mask"},
            "project":{"literal":"Project [A]+","action":"block"}
        }
    })"), true);
}

void check_same_counts(const camo::DetectionCounts& a, const camo::DetectionCounts& b) {
    BOOST_TEST(a.hits == b.hits);
    BOOST_TEST(a.misses == b.misses);
    BOOST_TEST(a.waits == b.waits);
    BOOST_TEST(a.regex == b.regex);
    BOOST_TEST(a.ner == b.ner);
    BOOST_TEST(a.masked == b.masked);
    BOOST_TEST(a.redacted == b.redacted);
    BOOST_TEST(a.would_masked == b.would_masked);
    BOOST_TEST(a.would_redacted == b.would_redacted);
    BOOST_TEST(a.would_blocked == b.would_blocked);
    BOOST_TEST(a.shadow_errors == b.shadow_errors);
    BOOST_CHECK(a.types == b.types);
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
    // Each entry fits under the 1 MiB budget, but two together require eviction.
    cache.detect("a", false, [] { return Detections(12000); });
    cache.detect("b", false, [] { return Detections(12000); });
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

BOOST_AUTO_TEST_CASE(single_flight_shutdown_unblocks_waiters_during_compute) {
    DetectionCache cache(small_cache);
    std::promise<void> release;
    auto gate = release.get_future().share();
    std::atomic_uint calls = 0;
    const auto compute = [&] {
        ++calls;
        gate.wait();
        return Detections{{1, 4, true}};
    };
    auto producer = std::async(std::launch::async, [&] {
        return cache.detect("during", true, compute);
    });
    const auto deadline = DetectionCache::Clock::now() + 30s;
    while (calls.load() != 1u && DetectionCache::Clock::now() < deadline)
        std::this_thread::yield();
    BOOST_REQUIRE_EQUAL(calls.load(), 1u);

    std::vector<std::future<Detections>> waiters;
    for (int i = 0; i < 7; ++i)
        waiters.push_back(std::async(std::launch::async, [&] {
            return cache.detect("during", true, compute);
        }));
    while (!has_metric(cache, "singleflight_waits_total 7") &&
           DetectionCache::Clock::now() < deadline) {
        std::this_thread::yield();
    }
    BOOST_REQUIRE(has_metric(cache, "singleflight_waits_total 7"));

    cache.shutdown();
    for (auto& waiter : waiters) {
        BOOST_REQUIRE(waiter.wait_for(2s) == std::future_status::ready);
        BOOST_CHECK_EXCEPTION(static_cast<void>(waiter.get()), std::runtime_error,
            [](const std::runtime_error& error) {
                return std::string_view(error.what()).find("shut down") != std::string_view::npos;
            });
    }

    // New calls bypass the cache after shutdown; the running producer still
    // receives its own result but does not retain it.
    const auto direct = cache.detect("after", true, [] {
        return Detections{{2, 3, false}};
    });
    BOOST_REQUIRE_EQUAL(direct.size(), 1u);
    BOOST_CHECK_EQUAL(direct.front().start, 2u);
    BOOST_CHECK_EQUAL(calls.load(), 1u);

    release.set_value();
    const auto produced = producer.get();
    BOOST_REQUIRE_EQUAL(produced.size(), 1u);
    BOOST_CHECK(produced.front().redact);
    BOOST_CHECK(has_metric(cache, "entries 0"));
    BOOST_CHECK(has_metric(cache, "hits_total 0"));
    BOOST_CHECK(has_metric(cache, "misses_total 1"));
    BOOST_CHECK(has_metric(cache, "singleflight_waits_total 7"));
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

BOOST_AUTO_TEST_CASE(ane_overlap_matches_serial_detection_and_counts) {
    const auto patterns = overlap_patterns();
    const std::vector<std::string> inputs{
        "Alice met Bob and Alice again",
        "Bob@example.org CUST-12 Charlie",
        "Alice Smith contacted Charlie about Bob",
    };
    for (bool use_cache : {false, true}) {
        for (bool repeated : {false, true}) {
            std::string serial_outputs, overlap_outputs;
            std::string serial_restored, overlap_restored;
            camo::DetectionCounts serial_counts, overlap_counts;
            std::string serial_metrics, overlap_metrics;
            for (int variant = 0; variant < 2; ++variant) {
                auto detector = std::make_shared<FakeNerDetector>();
                detector->ane = variant == 1;
                detector->caller = std::this_thread::get_id();
                auto cache = use_cache
                    ? std::make_shared<DetectionCache>(overlap_cache_options) : nullptr;
                camo::DetectionPolicy policy{patterns, detector, cache, {}};
                policy.privacy.repeated_mentions = repeated;
                camo::Masking masking(policy);
                std::string outputs, restored;
                for (const auto& input : inputs) {
                    auto output = masking.mask(input);
                    outputs += canonicalize_token_prefixes(output) + "\n";
                    restored += masking.restore(output) + "\n";
                }
                if (variant == 0) {
                    serial_outputs = std::move(outputs);
                    serial_restored = std::move(restored);
                    serial_counts = masking.counts;
                    if (cache) serial_metrics = cache->metrics();
                } else {
                    overlap_outputs = std::move(outputs);
                    overlap_restored = std::move(restored);
                    overlap_counts = masking.counts;
                    if (cache) overlap_metrics = cache->metrics();
                }
            }
            BOOST_TEST(overlap_outputs == serial_outputs);
            BOOST_TEST(overlap_restored == serial_restored);
            check_same_counts(serial_counts, overlap_counts);
            BOOST_TEST(overlap_metrics == serial_metrics);
        }
    }
}

BOOST_AUTO_TEST_CASE(ane_overlap_uses_dedicated_worker_and_only_enables_for_ane) {
    const auto patterns = overlap_patterns();
    auto check = [&](bool ane, bool inspect_entities, const std::string& input) {
        auto detector = std::make_shared<FakeNerDetector>();
        detector->ane = ane;
        detector->caller = std::this_thread::get_id();
        auto cache = std::make_shared<DetectionCache>(overlap_cache_options);
        camo::DetectionPolicy policy{patterns, detector, cache, {}};
        camo::Masking masking(policy);
        auto output = masking.mask(input, inspect_entities);
        BOOST_TEST(masking.restore(output) == input);
        BOOST_TEST(detector->calls.load() == (inspect_entities ? 1u : 0u));
        BOOST_TEST(detector->finished.load() == detector->calls.load());
        BOOST_TEST(detector->active.load() == 0u);
        if (inspect_entities) BOOST_TEST(detector->ran_inline.load() == !ane);
    };
    check(false, true, "Alice serial");
    check(true, true, "Alice overlap");
    check(true, false, "Alice not inspected");
    check(false, false, "Charlie not inspected");

    camo::Masking without_ner(patterns);
    BOOST_CHECK_EQUAL(without_ner.mask("Alice"), "Alice");
}

BOOST_AUTO_TEST_CASE(ane_overlap_propagates_errors_and_respects_shadow) {
    for (bool policy_error : {false, true}) {
        for (bool shadow : {false, true}) {
            auto detector = std::make_shared<FakeNerDetector>();
            detector->ane = true;
            detector->caller = std::this_thread::get_id();
            std::atomic_bool fail{true};
            detector->compute = [&](std::string_view text, Detections& matches) {
                if (fail.load()) {
                    if (policy_error) throw camo::PolicyBlocked();
                    throw camo::InferenceFailed();
                }
                default_overlap_detections(text, matches);
            };
            auto cache = std::make_shared<DetectionCache>(overlap_cache_options);
            camo::DetectionPolicy policy{overlap_patterns(), detector, cache, {}};
            camo::Masking masking(policy);
            masking.set_shadow(shadow);
            if (shadow) {
                BOOST_CHECK_NO_THROW(static_cast<void>(masking.mask("Alice")));
                if (policy_error) BOOST_TEST(masking.counts.would_blocked == 1u);
                else BOOST_TEST(masking.counts.shadow_errors == 1u);
            } else if (policy_error) {
                BOOST_CHECK_THROW(static_cast<void>(masking.mask("Alice")), camo::PolicyBlocked);
            } else {
                BOOST_CHECK_THROW(static_cast<void>(masking.mask("Alice")), camo::InferenceFailed);
            }
            BOOST_TEST(detector->calls.load() == 1u);
            BOOST_TEST(detector->finished.load() == 1u);
            BOOST_TEST(detector->active.load() == 0u);
            BOOST_TEST(detector->ran_inline.load() == false);

            fail = false;
            auto output = masking.mask("Alice");
            BOOST_TEST(masking.restore(output) == "Alice");
            BOOST_TEST(detector->calls.load() == 2u);
            BOOST_TEST(detector->finished.load() == 2u);
            BOOST_TEST(detector->active.load() == 0u);
        }
    }
}

BOOST_AUTO_TEST_CASE(ane_overlap_early_policy_block_waits_for_ner) {
    auto detector = std::make_shared<FakeNerDetector>();
    detector->ane = true;
    detector->caller = std::this_thread::get_id();
    detector->delay = std::chrono::milliseconds(50);
    auto cache = std::make_shared<DetectionCache>(overlap_cache_options);
    camo::DetectionPolicy policy{overlap_patterns(), detector, cache, {}};
    camo::Masking masking(policy);
    BOOST_CHECK_THROW(static_cast<void>(masking.mask(std::string("Project [A]+ Alice"))),
                      camo::PolicyBlocked);
    BOOST_TEST(detector->calls.load() == 1u);
    BOOST_TEST(detector->finished.load() == 1u);
    BOOST_TEST(detector->active.load() == 0u);
    BOOST_TEST(detector->ran_inline.load() == false);

    auto serial_detector = std::make_shared<FakeNerDetector>();
    serial_detector->ane = false;
    serial_detector->caller = std::this_thread::get_id();
    camo::DetectionPolicy serial_policy{
        overlap_patterns(), serial_detector, std::make_shared<DetectionCache>(overlap_cache_options), {}};
    camo::Masking serial(serial_policy);
    BOOST_CHECK_THROW(static_cast<void>(serial.mask("Project [A]+ Alice")), camo::PolicyBlocked);
    BOOST_TEST(serial_detector->calls.load() == 0u);
}

BOOST_AUTO_TEST_CASE(ane_overlap_concurrent_masking_is_cache_safe) {
    auto detector = std::make_shared<FakeNerDetector>();
    detector->ane = true;
    detector->delay = std::chrono::milliseconds(1);
    auto cache = std::make_shared<DetectionCache>(overlap_cache_options);
    camo::DetectionPolicy policy{overlap_patterns(), detector, cache, {}};
    std::promise<void> start;
    auto gate = start.get_future().share();
    std::vector<std::future<bool>> requests;
    for (unsigned i = 0; i < 4; ++i) {
        requests.push_back(std::async(std::launch::async, [&, i] {
            gate.wait();
            camo::Masking masking(policy);
            for (unsigned j = 0; j < 5; ++j) {
                const auto input = "Alice Charlie CUST-" + std::to_string(i) +
                                   " item" + std::to_string(j);
                auto output = masking.mask(input);
                if (masking.restore(output) != input) return false;
            }
            return true;
        }));
    }
    start.set_value();
    for (auto& request : requests) BOOST_CHECK(request.get());
    BOOST_TEST(detector->active.load() == 0u);
    BOOST_TEST(detector->finished.load() == detector->calls.load());
}
