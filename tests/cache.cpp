// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "detection/adaptive_scheduler.hpp"
#include "detection/detection_cache.hpp"
#include "masking/masking.hpp"
#include "detection/work_sharing.hpp"

#include <boost/test/unit_test.hpp>
#include "core/json.hpp"

#include <atomic>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <re2/re2.h>
#include <functional>
#include <future>
#include <limits>
#include <memory>
#include <mutex>
#include <set>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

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

struct TestScheduler {
    std::shared_ptr<camo::AdaptiveScheduler> scheduler;
    std::shared_ptr<camo::AdaptiveWeights> weights;
};

TestScheduler make_test_scheduler(
    const std::vector<std::vector<std::pair<std::string, double>>>& shards,
    camo::AdaptiveOptions options = {},
    camo::PatternAction action = camo::PatternAction::mask) {
    auto weights = std::make_shared<camo::AdaptiveWeights>();
    std::vector<camo::AdaptiveDetector> detectors;
    std::vector<camo::AdaptiveShardLayout> layout;
    for (std::size_t i = 0; i < shards.size(); ++i) {
        camo::AdaptiveShardLayout shard;
        shard.action = action;
        shard.key = "s" + std::to_string(i);
        for (const auto& [name, weight] : shards[i]) {
            camo::Pattern pattern;
            pattern.action = action;
            pattern.estimated_cost = static_cast<std::size_t>(weight);
            detectors.push_back(camo::AdaptiveDetector{name, std::move(pattern)});
            shard.detectors.push_back(name);
            weights->inject_weight(name, weight);
        }
        layout.push_back(std::move(shard));
    }
    return TestScheduler{
        std::make_shared<camo::AdaptiveScheduler>(
            std::move(detectors), std::move(layout), weights, options),
        std::move(weights)};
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
        {{"parallel_regex",true},{"unknown",true}}, {{"min_parallel_bytes",-1}},
        {{"parallel_strategy","unknown"}}, {{"parallel_strategy",1}}
    }) {
        BOOST_CHECK_THROW(camo::WorkSharing(settings, 4), std::invalid_argument);
    }
}

BOOST_AUTO_TEST_CASE(parallel_strategy_dispatch_order) {
    camo::WorkSharing serial(Json::object(), 1);
    camo::WorkSharing lpt(Json{{"parallel_strategy","lpt"}}, 1);
    camo::WorkSharing adaptive(Json{{"parallel_strategy","adaptive"}}, 1);
    BOOST_CHECK(serial.parallel_strategy() == camo::ParallelStrategy::serial);
    BOOST_CHECK(lpt.parallel_strategy() == camo::ParallelStrategy::lpt);
    BOOST_CHECK(adaptive.parallel_strategy() == camo::ParallelStrategy::adaptive);
    const std::vector<std::size_t> costs{1,4,2,3};
    std::vector<std::size_t> order;
    serial.run(costs.size(), 0, true, [&](std::size_t i) { order.push_back(i); }, costs);
    BOOST_CHECK(order == (std::vector<std::size_t>{0,1,2,3}));
    order.clear();
    lpt.run(costs.size(), 0, true, [&](std::size_t i) { order.push_back(i); }, costs);
    BOOST_CHECK(order == (std::vector<std::size_t>{1,3,2,0}));
    order.clear();
    adaptive.run(costs.size(), 0, true, [&](std::size_t i) { order.push_back(i); }, costs);
    BOOST_CHECK(order == (std::vector<std::size_t>{1,3,2,0}));
    order.clear();
    const std::vector<std::size_t> ties{5,5,5};
    lpt.run(ties.size(), 0, true, [&](std::size_t i) { order.push_back(i); }, ties);
    BOOST_CHECK(order == (std::vector<std::size_t>{0,1,2}));
    BOOST_CHECK_THROW(lpt.run(2, 0, true, [](std::size_t) {}, costs), std::invalid_argument);
}

BOOST_AUTO_TEST_CASE(adaptive_weights_cold_start_and_clamping) {
    camo::AdaptiveWeights weights(3, 0.5, 4.0);
    BOOST_CHECK_CLOSE(weights.effective_weight("det", 123.0), 123.0, 0.001);
    BOOST_CHECK(!weights.ready("det"));
    weights.record_ns("det", 100.0);
    weights.record_ns("det", 100.0);
    BOOST_CHECK(!weights.ready("det"));
    BOOST_CHECK_CLOSE(weights.effective_weight("det", 123.0), 123.0, 0.001);
    weights.record_ns("det", 100.0);
    BOOST_CHECK(weights.ready("det"));
    BOOST_CHECK_EQUAL(weights.sample_count("det"), 3u);
    BOOST_CHECK_CLOSE(weights.detector_ema("det"), 100.0, 0.001);
    BOOST_CHECK_CLOSE(weights.effective_weight("det", 123.0), 100.0, 0.001);
    // A single spike is clamped to 4x the current EMA before smoothing.
    weights.record_ns("det", 100000.0);
    BOOST_CHECK_CLOSE(weights.detector_ema("det"), 250.0, 0.001);
    weights.record_shard_ns("shard", 50.0);
    BOOST_CHECK_CLOSE(weights.shard_ema("shard"), 50.0, 0.001);
    weights.inject_weight("seeded", 77.0);
    BOOST_CHECK(weights.ready("seeded"));
    BOOST_CHECK_CLOSE(weights.effective_weight("seeded", 1.0), 77.0, 0.001);
    weights.reset();
    BOOST_CHECK_EQUAL(weights.total_samples(), 0u);
    BOOST_CHECK_CLOSE(weights.effective_weight("seeded", 9.0), 9.0, 0.001);
}

BOOST_AUTO_TEST_CASE(adaptive_weights_reject_invalid_and_nonfinite_values) {
    const double nan = std::numeric_limits<double>::quiet_NaN();
    const double inf = std::numeric_limits<double>::infinity();
    BOOST_CHECK_THROW(camo::AdaptiveWeights(3, 0.0, 4.0), std::invalid_argument);
    BOOST_CHECK_THROW(camo::AdaptiveWeights(3, 0.5, 0.5), std::invalid_argument);
    BOOST_CHECK_THROW(camo::AdaptiveWeights(3, nan, 4.0), std::invalid_argument);
    BOOST_CHECK_THROW(camo::AdaptiveWeights(3, 0.5, nan), std::invalid_argument);
    BOOST_CHECK_THROW(camo::AdaptiveWeights(3, 0.5, inf), std::invalid_argument);

    camo::AdaptiveWeights weights(3, 0.5, 4.0);
    BOOST_CHECK_THROW(weights.inject_weight("det", nan), std::invalid_argument);
    BOOST_CHECK_THROW(weights.inject_weight("det", inf), std::invalid_argument);
    BOOST_CHECK_THROW(weights.inject_weight("det", -inf), std::invalid_argument);
    BOOST_CHECK_THROW(weights.inject_weight("det", -1.0), std::invalid_argument);
    BOOST_CHECK(!weights.ready("det"));
    BOOST_CHECK_EQUAL(weights.sample_count("det"), 0u);

    weights.record_ns("det", nan);
    weights.record_ns("det", inf);
    weights.record_ns("det", -inf);
    weights.record_shard_ns("shard", nan);
    weights.record_shard_ns("shard", inf);
    BOOST_CHECK_EQUAL(weights.sample_count("det"), 0u);
    BOOST_CHECK_EQUAL(weights.detector_ema("det"), 0.0);
    BOOST_CHECK_EQUAL(weights.shard_ema("shard"), 0.0);

    for (int i = 0; i < 3; ++i) weights.record_ns("det", 10.0);
    BOOST_CHECK(weights.ready("det"));
    weights.record_ns("det", nan);
    weights.record_ns("det", inf);
    BOOST_CHECK_EQUAL(weights.sample_count("det"), 3u);
    BOOST_CHECK_CLOSE(weights.detector_ema("det"), 10.0, 0.001);
    BOOST_CHECK_CLOSE(weights.effective_weight("det", 123.0), 10.0, 0.001);

    BOOST_CHECK_EQUAL(weights.effective_weight("cold", nan), 0.0);
    BOOST_CHECK_EQUAL(weights.effective_weight("cold", inf), 0.0);
    BOOST_CHECK_EQUAL(weights.effective_weight("cold", -inf), 0.0);
    BOOST_CHECK_EQUAL(weights.effective_weight("cold", -5.0), 0.0);
    BOOST_CHECK_CLOSE(weights.effective_weight("cold", 12.0), 12.0, 0.001);
}

BOOST_AUTO_TEST_CASE(adaptive_scheduler_validates_layout_and_options) {
    auto detector = [](std::string id, camo::PatternAction action = camo::PatternAction::mask) {
        camo::Pattern pattern;
        pattern.action = action;
        pattern.estimated_cost = 1;
        return camo::AdaptiveDetector{std::move(id), std::move(pattern)};
    };
    auto shard = [](std::string key, camo::PatternAction action, std::vector<std::string> ids) {
        camo::AdaptiveShardLayout layout;
        layout.key = std::move(key);
        layout.action = action;
        layout.detectors = std::move(ids);
        return layout;
    };
    auto weights = std::make_shared<camo::AdaptiveWeights>();
    const auto mask = camo::PatternAction::mask;
    const auto redact = camo::PatternAction::redact;
    const double nan = std::numeric_limits<double>::quiet_NaN();
    const double inf = std::numeric_limits<double>::infinity();

    BOOST_CHECK_THROW(camo::AdaptiveScheduler({}, {}, weights), std::invalid_argument);
    BOOST_CHECK_THROW(camo::AdaptiveScheduler({}, {shard("s0", mask, {})}, weights),
                      std::invalid_argument);
    for (double hysteresis : {-0.1, 1.0, nan, inf}) {
        camo::AdaptiveOptions options;
        options.hysteresis = hysteresis;
        BOOST_CHECK_THROW(
            camo::AdaptiveScheduler({detector("a")}, {shard("s0", mask, {"a"})}, weights, options),
            std::invalid_argument);
    }
    BOOST_CHECK_THROW(
        camo::AdaptiveScheduler({detector("")}, {shard("s0", mask, {""})}, weights),
        std::invalid_argument);
    BOOST_CHECK_THROW(
        camo::AdaptiveScheduler({detector("a"), detector("a")}, {shard("s0", mask, {"a"})}, weights),
        std::invalid_argument);
    BOOST_CHECK_THROW(
        camo::AdaptiveScheduler({detector("a")}, {shard("", mask, {"a"})}, weights),
        std::invalid_argument);
    BOOST_CHECK_THROW(
        camo::AdaptiveScheduler({detector("a"), detector("b")},
                                {shard("s0", mask, {"a"}), shard("s0", mask, {"b"})}, weights),
        std::invalid_argument);
    BOOST_CHECK_THROW(
        camo::AdaptiveScheduler({detector("a")}, {shard("s0", mask, {})}, weights),
        std::invalid_argument);
    BOOST_CHECK_THROW(
        camo::AdaptiveScheduler({detector("a")}, {shard("s0", mask, {"missing"})}, weights),
        std::invalid_argument);
    BOOST_CHECK_THROW(
        camo::AdaptiveScheduler({detector("a")}, {shard("s0", redact, {"a"})}, weights),
        std::invalid_argument);
    BOOST_CHECK_THROW(
        camo::AdaptiveScheduler({detector("a"), detector("b")},
                                {shard("s0", mask, {"a", "a"}), shard("s1", mask, {"b"})},
                                weights),
        std::invalid_argument);
    BOOST_CHECK_THROW(
        camo::AdaptiveScheduler({detector("a"), detector("b")}, {shard("s0", mask, {"a"})}, weights),
        std::invalid_argument);

    auto scheduler = std::make_shared<camo::AdaptiveScheduler>(
        std::vector<camo::AdaptiveDetector>{detector("a"), detector("b", redact)},
        std::vector<camo::AdaptiveShardLayout>{shard("s0", mask, {"a"}),
                                               shard("s1", redact, {"b"})},
        weights);
    BOOST_CHECK(scheduler->shard_of("a") == 0u);
    BOOST_CHECK(scheduler->shard_of("b") == 1u);
    BOOST_CHECK(!scheduler->shard_of("missing").has_value());
    BOOST_CHECK_EQUAL(scheduler->effective_detector_cost("missing"), 0.0);
    BOOST_CHECK_EQUAL(scheduler->generation(), 1u);
}

BOOST_AUTO_TEST_CASE(adaptive_scheduler_rebalance_rules) {
    auto make = [](const std::vector<std::vector<std::pair<std::string, double>>>& shards,
                   camo::AdaptiveOptions options = {}) {
        return make_test_scheduler(shards, options);
    };

    {
        auto test = make({{{"a", 60}, {"b", 30}, {"x", 10}}, {{"c", 10}}});
        BOOST_CHECK(test.scheduler->maybe_rebalance(true));
        BOOST_CHECK_EQUAL(test.scheduler->moves_committed(), 1u);
        BOOST_CHECK_EQUAL(test.scheduler->generation(), 2u);
        BOOST_CHECK(test.scheduler->shard_of("a") == 1u);
    }
    {
        // The 80-cost destination would become the new maximum; the 10-cost
        // destination is selected instead.
        auto test = make({{{"a", 50}, {"x", 50}}, {{"b", 80}}, {{"c", 10}}});
        BOOST_CHECK(test.scheduler->maybe_rebalance(true));
        BOOST_CHECK(test.scheduler->shard_of("a") == 2u);
        BOOST_CHECK(test.scheduler->shard_of("x") == 0u);
    }
    {
        // No single move improves, but swapping the 55-cost detector with the
        // 30-cost detector rebalances both shards.
        auto test = make({{{"a", 55}, {"b", 45}}, {{"c", 30}, {"d", 20}}});
        BOOST_CHECK(test.scheduler->maybe_rebalance(true));
        BOOST_CHECK_EQUAL(test.scheduler->moves_committed(), 1u);
        BOOST_CHECK(test.scheduler->shard_of("a") == 1u);
        BOOST_CHECK(test.scheduler->shard_of("c") == 0u);
    }
    {
        auto test = make({{{"a", 50}, {"b", 50}}, {{"c", 50}, {"d", 50}}});
        BOOST_CHECK(!test.scheduler->maybe_rebalance(true));
        BOOST_CHECK_EQUAL(test.scheduler->moves_committed(), 0u);
        BOOST_CHECK_EQUAL(test.scheduler->generation(), 1u);
    }
    {
        // 8% predicted max improvement is below the 12% hysteresis threshold.
        auto test = make({{{"a", 92}, {"b", 8}}, {{"c", 20}}});
        BOOST_CHECK(!test.scheduler->maybe_rebalance(true));
        BOOST_CHECK_EQUAL(test.scheduler->moves_committed(), 0u);
        camo::AdaptiveOptions no_hysteresis;
        no_hysteresis.hysteresis = 0.0;
        auto eager = make({{{"a", 92}, {"b", 8}}, {{"c", 20}}}, no_hysteresis);
        BOOST_CHECK(eager.scheduler->maybe_rebalance(true));
        BOOST_CHECK(eager.scheduler->shard_of("b") == 1u);
    }
    {
        // Cooldown keeps the just-moved detector from moving again immediately,
        // even after its measured weight changes.
        auto no_cooldown = make({{{"a", 60}, {"b", 40}}, {{"c", 10}}, {{"d", 10}}},
                                camo::AdaptiveOptions{0.12, 0, 48});
        auto with_cooldown = make({{{"a", 60}, {"b", 40}}, {{"c", 10}}, {{"d", 10}}},
                                  camo::AdaptiveOptions{0.12, 3, 48});
        BOOST_REQUIRE(no_cooldown.scheduler->maybe_rebalance(true));
        BOOST_REQUIRE(with_cooldown.scheduler->maybe_rebalance(true));
        BOOST_REQUIRE(no_cooldown.scheduler->shard_of("b") == 1u);
        BOOST_REQUIRE(with_cooldown.scheduler->shard_of("b") == 1u);
        for (auto* test : {&no_cooldown, &with_cooldown}) {
            test->weights->inject_weight("a", 60.0);
            test->weights->inject_weight("b", 30.0);
            test->weights->inject_weight("c", 50.0);
            test->weights->inject_weight("d", 20.0);
        }
        BOOST_CHECK(no_cooldown.scheduler->maybe_rebalance(true));
        BOOST_CHECK(with_cooldown.scheduler->maybe_rebalance(true));
        BOOST_CHECK(no_cooldown.scheduler->shard_of("b") == 2u);
        BOOST_CHECK(with_cooldown.scheduler->shard_of("b") == 1u);
        BOOST_CHECK(with_cooldown.scheduler->shard_of("c") == 2u);
    }
}

BOOST_AUTO_TEST_CASE(adaptive_samples_and_cache_hits) {
    const auto options = Json::parse(R"({
        "patterns":{"customer":{"regex":"CUST-[0-9]+","action":"mask"}}
    })");
    auto patterns = camo::load_patterns(options, false, nullptr, 4,
                                        camo::ParallelStrategy::adaptive);
    BOOST_REQUIRE(!patterns.empty());
    auto scheduler = patterns.front().adaptive_scheduler;
    BOOST_REQUIRE(scheduler);
    camo::DetectionPolicy policy{patterns, {}, std::make_shared<DetectionCache>(small_cache), {}};
    camo::Masking masking(policy);
    const auto first = masking.mask("name@example.org CUST-12");
    BOOST_CHECK(first.find("name@example.org") == std::string::npos);
    const auto total_after_first = scheduler->weights()->total_samples();
    const auto email_samples = scheduler->weights()->sample_count("builtin:email");
    BOOST_CHECK_GT(total_after_first, 0u);
    BOOST_CHECK_GT(email_samples, 0u);
    // Detectors skipped by their guard must not record an execution sample.
    BOOST_CHECK_EQUAL(scheduler->weights()->sample_count("builtin:openai"), 0u);
    const auto second = masking.mask("name@example.org CUST-12");
    BOOST_CHECK_EQUAL(second, first);
    BOOST_CHECK_EQUAL(scheduler->weights()->total_samples(), total_after_first);
    BOOST_CHECK_EQUAL(scheduler->weights()->sample_count("builtin:email"), email_samples);
}

BOOST_AUTO_TEST_CASE(adaptive_scoped_extras_merge_with_snapshot) {
    const auto options = Json::parse(R"({"patterns":{"customer":{"regex":"CUST-[0-9]+"}}})");
    auto patterns = camo::load_patterns(options, true, nullptr, 4,
                                        camo::ParallelStrategy::adaptive);
    auto extras = camo::extra_patterns({{"scoped", {{"literal", "EXTRA-1"}}}});
    patterns.insert(patterns.end(), extras.begin(), extras.end());
    camo::Masking masking(patterns);
    const auto masked = masking.mask("name@example.org CUST-1 EXTRA-1");
    BOOST_CHECK(masked.find("name@example.org") == std::string::npos);
    BOOST_CHECK(masked.find("CUST-1") == std::string::npos);
    BOOST_CHECK(masked.find("EXTRA-1") == std::string::npos);
    BOOST_CHECK(masking.restore(masked) == "name@example.org CUST-1 EXTRA-1");
    BOOST_CHECK(masking.contains_secret("EXTRA-1"));
}

BOOST_AUTO_TEST_CASE(adaptive_scheduler_pending_samples_and_concurrent_recording) {
    camo::AdaptiveOptions options;
    options.rebalance_interval = 3;
    auto test = make_test_scheduler({{{"a", 60}, {"b", 40}}, {{"c", 10}}}, options);
    const std::vector<camo::DetectorSample> two{
        {"a", std::chrono::nanoseconds{15}},
        {"b", std::chrono::nanoseconds{15}},
    };
    test.scheduler->record_samples(two);
    BOOST_CHECK_EQUAL(test.scheduler->pending_sample_count(), 2u);
    BOOST_CHECK(!test.scheduler->maybe_rebalance(false));
    BOOST_CHECK_EQUAL(test.scheduler->pending_sample_count(), 2u);
    BOOST_CHECK_EQUAL(test.scheduler->generation(), 1u);
    const std::vector<camo::DetectorSample> one{{"c", std::chrono::nanoseconds{15}}};
    test.scheduler->record_samples(one);
    BOOST_CHECK_EQUAL(test.scheduler->pending_sample_count(), 3u);
    BOOST_CHECK(test.scheduler->maybe_rebalance(false));
    BOOST_CHECK_EQUAL(test.scheduler->pending_sample_count(), 0u);
    BOOST_CHECK_EQUAL(test.scheduler->generation(), 2u);

    auto forced = make_test_scheduler({{{"a", 60}, {"b", 40}}, {{"c", 10}}}, options);
    forced.scheduler->record_samples(one);
    BOOST_CHECK(!forced.scheduler->maybe_rebalance(false));
    BOOST_CHECK_EQUAL(forced.scheduler->pending_sample_count(), 1u);
    BOOST_CHECK(forced.scheduler->maybe_rebalance(true));
    BOOST_CHECK_EQUAL(forced.scheduler->pending_sample_count(), 0u);

    camo::AdaptiveOptions immediate;
    immediate.rebalance_interval = 0;
    auto eager = make_test_scheduler({{{"a", 60}, {"b", 40}}, {{"c", 10}}}, immediate);
    BOOST_CHECK(eager.scheduler->maybe_rebalance(false));
    BOOST_CHECK_EQUAL(eager.scheduler->pending_sample_count(), 0u);

    auto single = make_test_scheduler({{{"a", 60}, {"b", 40}}}, options);
    single.scheduler->record_samples(one);
    BOOST_CHECK(!single.scheduler->maybe_rebalance(true));
    BOOST_CHECK_EQUAL(single.scheduler->pending_sample_count(), 0u);

    auto threaded = make_test_scheduler({{{"a", 60}, {"b", 40}}, {{"c", 10}}}, options);
    std::atomic<bool> stop{false};
    std::thread rebalancer([&] {
        while (!stop.load(std::memory_order_relaxed)) {
            (void)threaded.scheduler->maybe_rebalance(false);
            std::this_thread::yield();
        }
    });
    std::vector<std::thread> recorders;
    for (int t = 0; t < 4; ++t) {
        recorders.emplace_back([&] {
            for (int i = 0; i < 250; ++i) {
                const camo::DetectorSample sample{"a", std::chrono::nanoseconds{15}};
                threaded.scheduler->record_samples(std::span<const camo::DetectorSample>(&sample, 1));
            }
        });
    }
    for (auto& thread : recorders) thread.join();
    stop = true;
    rebalancer.join();
    (void)threaded.scheduler->maybe_rebalance(false);
    BOOST_CHECK_LT(threaded.scheduler->pending_sample_count(), 3u);
    BOOST_CHECK_EQUAL(threaded.weights->sample_count("a"), 1003u);
}

BOOST_AUTO_TEST_CASE(adaptive_patterns_contains_secret_and_mixed_order) {
    const auto options = Json::parse(R"({"patterns":{"customer":{"regex":"CUST-[0-9]+"}}})");
    const auto adaptive = camo::load_patterns(options, true, nullptr, 4,
                                              camo::ParallelStrategy::adaptive);
    camo::Masking adaptive_masking(adaptive);
    BOOST_CHECK(adaptive_masking.contains_secret("name@example.org"));
    BOOST_CHECK(adaptive_masking.contains_secret("CUST-12"));
    BOOST_CHECK(!adaptive_masking.contains_secret("just some text"));

    auto front = camo::extra_patterns({{"front", {{"literal", "FRONT-0"}}}});
    auto back = camo::extra_patterns({{"back", {{"literal", "BACK-0"}}}});
    camo::Patterns mixed;
    mixed.insert(mixed.end(), front.begin(), front.end());
    mixed.insert(mixed.end(), adaptive.begin(), adaptive.end());
    mixed.insert(mixed.end(), back.begin(), back.end());
    BOOST_REQUIRE(!mixed.empty());
    BOOST_CHECK(mixed.front().adaptive_scheduler == nullptr);
    BOOST_CHECK(mixed.back().adaptive_scheduler == nullptr);
    camo::Masking masking(mixed);
    const auto input = std::string{"name@example.org CUST-12 FRONT-0 BACK-0"};
    const auto masked = masking.mask(input);
    BOOST_CHECK(masked.find("name@example.org") == std::string::npos);
    BOOST_CHECK(masked.find("CUST-12") == std::string::npos);
    BOOST_CHECK(masked.find("FRONT-0") == std::string::npos);
    BOOST_CHECK(masked.find("BACK-0") == std::string::npos);
    BOOST_CHECK(masking.contains_secret("FRONT-0"));
    BOOST_CHECK(masking.contains_secret("name@example.org"));
    BOOST_CHECK(masking.contains_secret("BACK-0"));
    BOOST_CHECK(masking.restore(masked) == input);
    auto check_types = [](const camo::Patterns& patterns) {
        camo::Masking counted(patterns);
        counted.mask("name@example.org CUST-12 FRONT-0 BACK-0");
        BOOST_CHECK_EQUAL(counted.counts.types.size(), 1u);
        BOOST_CHECK_EQUAL(counted.counts.types.at("email"), 1u);
    };
    // Scoped/external extras may precede the adaptive snapshot.
    check_types(mixed);
    // Production ordering appends extras after the adaptive snapshot.
    camo::Patterns trailing;
    trailing.insert(trailing.end(), adaptive.begin(), adaptive.end());
    trailing.insert(trailing.end(), front.begin(), front.end());
    trailing.insert(trailing.end(), back.begin(), back.end());
    check_types(trailing);
}

BOOST_AUTO_TEST_CASE(adaptive_regex_shards_across_action_groups) {
    const auto options = Json::parse(R"({
        "builtin_actions":{"email":"redact","aws":"block","github":"flag"},
        "patterns":{"customer":{"regex":"CUST-[0-9]+","action":"mask"}}
    })");
    const auto serial = camo::load_patterns(options, true);
    std::set<int> serial_actions;
    for (const auto& pattern : serial)
        serial_actions.insert(static_cast<int>(pattern.action));
    for (std::size_t shards : {1u, 4u, 8u, 64u}) {
        const auto patterns = camo::load_patterns(options, true, nullptr, shards,
                                                  camo::ParallelStrategy::adaptive);
        BOOST_REQUIRE(!patterns.empty());
        auto scheduler = patterns.front().adaptive_scheduler;
        BOOST_REQUIRE(scheduler);
        const auto layout = scheduler->shard_layout();
        BOOST_REQUIRE_EQUAL(layout.size(), patterns.size());
        std::set<std::string> keys;
        std::set<std::string> detectors;
        std::set<int> actions;
        std::size_t total_detectors = 0;
        for (const auto& shard : layout) {
            BOOST_CHECK(!shard.key.empty());
            BOOST_CHECK(keys.insert(shard.key).second);
            BOOST_CHECK(!shard.detectors.empty());
            actions.insert(static_cast<int>(shard.action));
            total_detectors += shard.detectors.size();
            for (const auto& id : shard.detectors)
                BOOST_CHECK(detectors.insert(id).second);
        }
        BOOST_CHECK_LE(layout.size(), total_detectors);
        for (const auto& pattern : patterns) {
            BOOST_REQUIRE(pattern.adaptive_shard);
            BOOST_CHECK(pattern.action == pattern.adaptive_shard->action);
            for (const auto& detector : pattern.adaptive_shard->detectors)
                BOOST_CHECK(detector.action == pattern.adaptive_shard->action);
        }
        BOOST_CHECK(actions == serial_actions);
        BOOST_CHECK(actions.contains(static_cast<int>(camo::PatternAction::mask)));
        BOOST_CHECK(actions.contains(static_cast<int>(camo::PatternAction::redact)));
        BOOST_CHECK(actions.contains(static_cast<int>(camo::PatternAction::block)));
        BOOST_CHECK(actions.contains(static_cast<int>(camo::PatternAction::flag)));
    }
}

BOOST_AUTO_TEST_CASE(adaptive_scheduler_export_requires_shared_ownership) {
    auto weights = std::make_shared<camo::AdaptiveWeights>();
    auto make_detector = [](std::string id) {
        camo::Pattern pattern;
        pattern.action = camo::PatternAction::mask;
        pattern.estimated_cost = 1;
        return camo::AdaptiveDetector{std::move(id), std::move(pattern)};
    };
    camo::AdaptiveShardLayout layout;
    layout.action = camo::PatternAction::mask;
    layout.key = "s0";
    layout.detectors = {"a"};
    camo::AdaptiveScheduler stack({make_detector("a")}, {layout}, weights);
    BOOST_CHECK_THROW(stack.export_patterns(), std::logic_error);

    auto owned = make_test_scheduler({{{"a", 1}}});
    auto exported = owned.scheduler->export_patterns();
    BOOST_REQUIRE(!exported.empty());
    BOOST_CHECK(exported.front().adaptive_scheduler == owned.scheduler);
    BOOST_CHECK(exported.front().action == camo::PatternAction::mask);
}

BOOST_AUTO_TEST_CASE(adaptive_rebalance_preserves_guard_and_scan_results) {
    auto make_detector = [](std::string id, const std::string& expression, std::size_t cost,
                            const std::string& literal) {
        camo::Pattern pattern;
        pattern.expression = std::make_shared<re2::RE2>(expression);
        pattern.groups = std::make_shared<std::vector<std::string>>(
            std::vector<std::string>{id});
        pattern.builtin_count = 1;
        pattern.capture_count = 1;
        pattern.action = camo::PatternAction::mask;
        pattern.estimated_cost = cost;
        pattern.detector_id = id;
        if (!literal.empty()) {
            auto guard = std::make_shared<camo::PatternGuard>();
            camo::GuardClause clause;
            clause.literals = {literal};
            guard->clauses.push_back(std::move(clause));
            pattern.guard = std::move(guard);
        }
        return camo::AdaptiveDetector{std::move(id), std::move(pattern)};
    };
    auto make_layout = [](std::string key, std::vector<std::string> detectors) {
        camo::AdaptiveShardLayout layout;
        layout.key = std::move(key);
        layout.action = camo::PatternAction::mask;
        layout.detectors = std::move(detectors);
        return layout;
    };
    auto weights = std::make_shared<camo::AdaptiveWeights>();
    weights->inject_weight("a", 100.0);
    weights->inject_weight("b", 50.0);
    weights->inject_weight("c", 10.0);
    std::vector<camo::AdaptiveDetector> detectors{
        make_detector("a", "AAA-[0-9]+", 100, "AAA"),
        make_detector("b", "BBB-[0-9]+", 50, "BBB"),
        make_detector("c", "CCC-[0-9]+", 10, "CCC")};
    std::vector<camo::AdaptiveShardLayout> layout{
        make_layout("s0", {"a", "b"}), make_layout("s1", {"c"})};
    auto scheduler = std::make_shared<camo::AdaptiveScheduler>(
        std::move(detectors), std::move(layout), weights);
    const auto patterns = scheduler->export_patterns();
    BOOST_REQUIRE(scheduler->shard_of("b") == 0u);

    const auto input = std::string{"AAA-1 BBB-2 CCC-3"};
    std::string before;
    std::size_t before_count = 0;
    {
        camo::Masking masking(patterns);
        before = masking.mask(input);
        before_count = masking.counts.masked;
        BOOST_CHECK(masking.contains_secret(input));
        BOOST_CHECK_EQUAL(masking.restore(before), input);
    }
    BOOST_CHECK_EQUAL(before_count, 3u);
    BOOST_CHECK(before.find("AAA-1") == std::string::npos);
    BOOST_CHECK(before.find("BBB-2") == std::string::npos);
    BOOST_CHECK(before.find("CCC-3") == std::string::npos);

    BOOST_REQUIRE(scheduler->maybe_rebalance(true));
    BOOST_CHECK(scheduler->shard_of("b") == 1u);
    BOOST_CHECK_GT(scheduler->generation(), 1u);

    std::string after;
    std::size_t after_count = 0;
    {
        camo::Masking masking(patterns);
        after = masking.mask(input);
        after_count = masking.counts.masked;
        BOOST_CHECK(masking.contains_secret(input));
        BOOST_CHECK_EQUAL(masking.restore(after), input);
        for (const auto* secret : {"AAA-1", "BBB-2", "CCC-3"}) {
            BOOST_CHECK(masking.contains_secret(secret));
            BOOST_CHECK(masking.mask(secret).find(secret) == std::string::npos);
        }
    }
    BOOST_CHECK_EQUAL(after_count, before_count);
    BOOST_CHECK_EQUAL(after.size(), before.size());
}

BOOST_AUTO_TEST_CASE(adaptive_active_pattern_cache_invalidates_on_rebalance) {
    auto make_detector = [](std::string id, const std::string& expression, std::size_t cost) {
        camo::Pattern pattern;
        pattern.expression = std::make_shared<re2::RE2>(expression);
        pattern.groups = std::make_shared<std::vector<std::string>>(
            std::vector<std::string>{id});
        pattern.builtin_count = 1;
        pattern.capture_count = 1;
        pattern.action = camo::PatternAction::mask;
        pattern.estimated_cost = cost;
        pattern.detector_id = id;
        return camo::AdaptiveDetector{std::move(id), std::move(pattern)};
    };
    auto make_layout = [](std::string key, std::vector<std::string> detectors) {
        camo::AdaptiveShardLayout layout;
        layout.key = std::move(key);
        layout.action = camo::PatternAction::mask;
        layout.detectors = std::move(detectors);
        return layout;
    };
    auto weights = std::make_shared<camo::AdaptiveWeights>();
    weights->inject_weight("a", 100.0);
    weights->inject_weight("b", 50.0);
    weights->inject_weight("c", 10.0);
    auto scheduler = std::make_shared<camo::AdaptiveScheduler>(
        std::vector<camo::AdaptiveDetector>{
            make_detector("a", "AAA-[0-9]+", 100),
            make_detector("b", "BBB-[0-9]+", 50),
            make_detector("c", "CCC-[0-9]+", 10)},
        std::vector<camo::AdaptiveShardLayout>{
            make_layout("s0", {"a", "b"}), make_layout("s1", {"c"})},
        weights);
    const auto adaptive = scheduler->export_patterns();
    const auto extras = camo::extra_patterns({{"extra", {{"literal", "EXTRA-0"}}}});
    camo::Patterns mixed;
    mixed.insert(mixed.end(), extras.begin(), extras.end());
    mixed.insert(mixed.end(), adaptive.begin(), adaptive.end());

    camo::Masking masking(mixed);
    camo::Masking copy(masking);
    const auto input = std::string{"AAA-1 BBB-2 CCC-3 EXTRA-0"};
    const auto first = masking.mask(input);
    const auto copy_first = copy.mask(input);
    BOOST_REQUIRE_EQUAL(masking.counts.masked, 4u);
    BOOST_CHECK_EQUAL(copy.counts.masked, 4u);
    BOOST_CHECK_EQUAL(masking.restore(first), input);
    BOOST_CHECK_EQUAL(copy.restore(copy_first), input);
    BOOST_CHECK(masking.contains_secret(input));
    BOOST_CHECK(copy.contains_secret("BBB-2"));
    const auto before_active = masking.debug_active_patterns();
    BOOST_CHECK(before_active == copy.debug_active_patterns());

    BOOST_REQUIRE(scheduler->maybe_rebalance(true));
    BOOST_CHECK(scheduler->shard_of("b") == 1u);
    const auto second = masking.mask(input);
    const auto copy_second = copy.mask(input);
    BOOST_CHECK(masking.debug_active_patterns() != before_active);
    BOOST_CHECK(masking.debug_active_patterns() == copy.debug_active_patterns());
    for (const auto* secret : {"AAA-1", "BBB-2", "CCC-3", "EXTRA-0"}) {
        BOOST_CHECK(second.find(secret) == std::string::npos);
        BOOST_CHECK(copy_second.find(secret) == std::string::npos);
        BOOST_CHECK(masking.contains_secret(secret));
        BOOST_CHECK(copy.contains_secret(secret));
    }
    BOOST_CHECK_EQUAL(masking.restore(second), input);
    BOOST_CHECK_EQUAL(copy.restore(copy_second), input);
    BOOST_CHECK_EQUAL(second.size(), first.size());
    BOOST_CHECK_EQUAL(copy_second.size(), copy_first.size());
}

BOOST_AUTO_TEST_CASE(adaptive_builtin_allowlist_matches_serial) {
    const auto options = Json::parse(R"({
        "allowlist":{"builtin":{"email":["name@example.org"]}}
    })");
    const auto serial = camo::load_patterns(options, true);
    const auto adaptive = camo::load_patterns(options, true, nullptr, 4,
                                              camo::ParallelStrategy::adaptive);
    const auto input = std::string{"name@example.org other@example.org"};
    camo::Masking serial_masking(serial);
    camo::Masking adaptive_masking(adaptive);
    const auto serial_mask = serial_masking.mask(input);
    const auto adaptive_mask = adaptive_masking.mask(input);
    BOOST_CHECK(serial_mask.find("name@example.org") != std::string::npos);
    BOOST_CHECK(adaptive_mask.find("name@example.org") != std::string::npos);
    BOOST_CHECK(serial_mask.find("other@example.org") == std::string::npos);
    BOOST_CHECK(adaptive_mask.find("other@example.org") == std::string::npos);
    BOOST_CHECK_EQUAL(serial_masking.restore(serial_mask), input);
    BOOST_CHECK_EQUAL(adaptive_masking.restore(adaptive_mask), input);
    BOOST_CHECK_EQUAL(serial_masking.counts.masked, adaptive_masking.counts.masked);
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
        std::mutex entry_mutex;
        std::condition_variable entry_cv;
        unsigned entered = 0;
        DetectionCache cache(small_cache, DetectionCache::Clock::now, [&] {
            std::lock_guard lock(entry_mutex);
            ++entered;
            entry_cv.notify_all();
        });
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
        std::unique_lock lock(entry_mutex);
        BOOST_REQUIRE(entry_cv.wait_for(lock, 30s, [&] { return entered == 7u; }));
        lock.unlock();
        for (auto& reader : readers)
            BOOST_CHECK(reader.wait_for(0s) == std::future_status::timeout);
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
            BOOST_CHECK(has_metric(cache, "entries 0"));
        } else {
            BOOST_CHECK(read().at(0).redact);
            BOOST_TEST(calls.load() == 1u);
            BOOST_CHECK(has_metric(cache, "entries 1"));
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
        for (auto strategy : {camo::ParallelStrategy::serial, camo::ParallelStrategy::lpt,
                              camo::ParallelStrategy::adaptive}) {
            for (std::size_t shards : {2u, 4u, 8u}) {
                const auto split = camo::load_patterns(options, classify, nullptr, shards, strategy);
                if (strategy == camo::ParallelStrategy::lpt) {
                    const auto serial_split = camo::load_patterns(
                        options, classify, nullptr, shards, camo::ParallelStrategy::serial);
                    BOOST_CHECK_EQUAL(split.size(), serial_split.size());
                    for (std::size_t i = 1; i < split.size(); ++i) {
                        BOOST_CHECK_GE(split[i - 1].estimated_cost, split[i].estimated_cost);
                    }
                }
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
