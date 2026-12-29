// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "core/json.hpp"
#include "core/json_filter.hpp"
#include "core/notifications.hpp"
#include "core/test_hooks.hpp"
#include "ner/ner.hpp"

#include <boost/test/unit_test.hpp>

#include <chrono>
#include <map>
#include <syslog.h>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace {

using Json = camo::Json;

struct DefaultDetector final : camo::EntityDetector {
    void detect(std::string_view text, std::vector<camo::Detection>& matches) const override {
        if (text == "hit") matches.push_back({0, 3});
    }
};

} // namespace

BOOST_AUTO_TEST_CASE(ner_policy_types_and_detector_defaults) {
    camo::PolicyBlocked blocked;
    BOOST_CHECK_EQUAL(std::string(blocked.what()), "Request blocked by local policy");

    for (auto kind : {camo::ProtectedField::Kind::key, camo::ProtectedField::Kind::signed_history,
                      camo::ProtectedField::Kind::opaque, camo::ProtectedField::Kind::encoded,
                      camo::ProtectedField::Kind::identifier}) {
        camo::ProtectedField field(kind);
        BOOST_CHECK(field.kind == kind);
        BOOST_CHECK(dynamic_cast<const camo::PolicyBlocked*>(&field) != nullptr);
    }

    camo::InferenceFailed failed;
    BOOST_CHECK_EQUAL(std::string(failed.what()), "Local NER inference failed");

    BOOST_CHECK_EQUAL(camo::canonical_detection_label("PER"), "person");
    BOOST_CHECK_EQUAL(camo::canonical_detection_label("PERSON"), "person");
    BOOST_CHECK_EQUAL(camo::canonical_detection_label("NAME"), "person");
    BOOST_CHECK_EQUAL(camo::canonical_detection_label("ORG"), "org");
    BOOST_CHECK_EQUAL(camo::canonical_detection_label("Location"), "location");
    BOOST_CHECK_EQUAL(camo::canonical_detection_label("MixedCase"), "mixedcase");
    BOOST_CHECK_EQUAL(camo::canonical_detection_label(""), "");

    DefaultDetector detector;
    BOOST_CHECK(detector.quality_metrics().empty());
    BOOST_CHECK_EQUAL(detector.active_rules(), 0u);
    BOOST_CHECK_EQUAL(detector.inferences(), 0u);
    BOOST_CHECK(!detector.uses_neural_engine());
    std::vector<camo::Detection> matches;
    detector.detect("miss", matches);
    BOOST_CHECK(matches.empty());
    detector.detect("hit", matches);
    BOOST_REQUIRE_EQUAL(matches.size(), 1u);
    BOOST_CHECK_EQUAL(matches[0].start, 0u);
    BOOST_CHECK_EQUAL(matches[0].end, 3u);
}

BOOST_AUTO_TEST_CASE(ner_loader_validation_and_tokenizer_failure) {
    BOOST_CHECK_THROW(camo::load_ner(Json::array(), {}), std::invalid_argument);
    BOOST_CHECK_THROW(camo::load_ner(Json{{"models", Json::array()}}, {}), std::invalid_argument);
    BOOST_CHECK_THROW(camo::load_ner(Json{{"models", Json::object()}}, {}), std::invalid_argument);

    Json too_many = Json::object();
    for (std::size_t i = 0; i < 17; ++i)
        too_many["model" + std::to_string(i)] = Json::object();
    BOOST_CHECK_THROW(camo::load_ner(Json{{"models", too_many}}, {}), std::invalid_argument);

    for (const std::string name : {std::string{}, std::string(65, 'a'), std::string("bad name"),
                                   std::string("bad/name")}) {
        Json models = Json::object();
        models[name] = Json::object();
        BOOST_CHECK_THROW(camo::load_ner(Json{{"models", models}}, {}), std::invalid_argument);
    }

#ifdef CAMOAI_WITH_ONNX
    BOOST_CHECK_THROW(camo::tokenize_ner_file("missing.vocab", "Alice"), std::invalid_argument);
#else
    BOOST_CHECK_THROW(camo::tokenize_ner_file("missing.vocab", "Alice"), std::runtime_error);
#endif
}

BOOST_AUTO_TEST_CASE(json_filter_lookup_and_value_matching) {
    const Json document = {
        {"nested", {{"text", "alpha"}, {"number", 42}, {"negative", -7},
                     {"fraction", 1.5}, {"flag", true}, {"optional", nullptr},
                     {"list", Json::array({1, "two", false, nullptr})}}},
        {"empty", Json::object()}
    };
    using namespace camo::json_filter;
    BOOST_REQUIRE(lookup(document, "nested.text") != nullptr);
    BOOST_CHECK_EQUAL(lookup(document, "nested.text")->get<std::string>(), "alpha");
    BOOST_CHECK(lookup(document, "nested.missing") == nullptr);
    BOOST_CHECK(lookup(document, "") == nullptr);
    BOOST_CHECK(lookup(document, "nested.") == nullptr);
    BOOST_CHECK(lookup(document, ".nested") == nullptr);
    BOOST_CHECK(lookup(document, "nested.text.deep") == nullptr);
    BOOST_CHECK(lookup(document["nested"]["text"], "x") == nullptr);

    BOOST_CHECK(matches_value(Json("value"), "value"));
    BOOST_CHECK(!matches_value(Json("value"), "other"));
    BOOST_CHECK(matches_value(Json(true), "true"));
    BOOST_CHECK(!matches_value(Json(true), "false"));
    BOOST_CHECK(matches_value(Json(false), "false"));

    BOOST_CHECK(matches_value(Json(42u), "42"));
    BOOST_CHECK(!matches_value(Json(42u), "43"));
    BOOST_CHECK(!matches_value(Json(42u), "42x"));
    BOOST_CHECK(!matches_value(Json(42u), "-1"));
    BOOST_CHECK(!matches_value(Json(42u), "99999999999999999999999999"));

    BOOST_CHECK(matches_value(Json(-7), "-7"));
    BOOST_CHECK(!matches_value(Json(-7), "7"));
    BOOST_CHECK(!matches_value(Json(-7), "7x"));
    BOOST_CHECK(!matches_value(Json(-7), "99999999999999999999999999"));

    BOOST_CHECK(matches_value(Json(1.5), "1.5"));
    BOOST_CHECK(!matches_value(Json(1.5), "1.50x"));
    BOOST_CHECK(!matches_value(Json(1.5), "nan"));
    BOOST_CHECK(!matches_value(Json(1.5), "inf"));
    BOOST_CHECK(!matches_value(Json(1.5), ""));

    const Json list = Json::array({1, "two", false, nullptr});
    BOOST_CHECK(matches_value(list, "two"));
    BOOST_CHECK(matches_value(list, "1"));
    BOOST_CHECK(matches_value(list, "false"));
    BOOST_CHECK(matches_value(list, "null"));
    BOOST_CHECK(!matches_value(list, "three"));
    BOOST_CHECK(!matches_value(Json::object({{"a", 1}}), "a"));
    BOOST_CHECK(matches_value(Json(nullptr), "null"));
    BOOST_CHECK(!matches_value(Json(nullptr), "NULL"));
    BOOST_CHECK(!matches_value(Json(nullptr), ""));

    const std::map<std::string, std::vector<std::string>> filters{
        {"nested.flag", {"false", "true"}},
        {"nested.optional", {"null"}},
        {"nested.list", {"two", "three", "null"}}
    };
    BOOST_CHECK(matches(document, filters));
    BOOST_CHECK(!matches(document, {{"nested.flag", {"false"}}}));
    BOOST_CHECK(!matches(document, {{"nested.optional", {"false", "0"}}}));
    BOOST_CHECK(!matches(document, {{"nested.missing", {"x"}}}));
    BOOST_CHECK(matches(document, {}));
}

BOOST_AUTO_TEST_CASE(json_parse_callback_lvalue_reference_and_no_copy) {
    using ParseStringView = Json (*)(std::string_view, const Json::parser_callback_t&, bool);
    using ParseIstream = Json (*)(std::istream&, const Json::parser_callback_t&, bool);
    static_assert(requires {
        static_cast<ParseStringView>(&Json::parse);
        static_cast<ParseIstream>(&Json::parse);
    });

    struct CountingCallback {
        std::shared_ptr<int> copies = std::make_shared<int>(0);
        std::shared_ptr<int> calls = std::make_shared<int>(0);
        CountingCallback() = default;
        CountingCallback(const CountingCallback& other) : copies(other.copies), calls(other.calls) {
            ++*copies;
        }
        CountingCallback(CountingCallback&&) = default;
        CountingCallback& operator=(const CountingCallback&) = default;
        CountingCallback& operator=(CountingCallback&&) = default;
        bool operator()(int, Json::parse_event_t, Json&) const {
            ++*calls;
            return true;
        }
    };

    auto callable = CountingCallback{};
    const Json::parser_callback_t callback(callable);
    *callable.copies = 0;

    const auto parsed = Json::parse(R"({"answer":42})", callback, false);
    BOOST_CHECK_EQUAL(parsed.at("answer").get<int>(), 42);
    BOOST_CHECK_EQUAL(*callable.copies, 0);
    BOOST_CHECK(*callable.calls > 0);

    *callable.calls = 0;
    std::istringstream stream(R"([1,2])");
    const auto streamed = Json::parse(stream, callback, false);
    BOOST_CHECK_EQUAL(streamed.size(), 2u);
    BOOST_CHECK_EQUAL(*callable.copies, 0);
    BOOST_CHECK(*callable.calls > 0);
}

BOOST_AUTO_TEST_CASE(notifications_copy_move_limiter_and_emit) {
    camo::Notifications::Limiter limiter;
    const auto start = camo::Notifications::Limiter::Clock::time_point{};
    BOOST_CHECK(limiter.acquire(camo::Notifications::Kind::blocked, 60, start));
    BOOST_CHECK(!limiter.acquire(camo::Notifications::Kind::blocked, 60, start + std::chrono::seconds(59)));
    BOOST_CHECK(limiter.acquire(camo::Notifications::Kind::detection, 60, start));
    BOOST_CHECK(!limiter.acquire(camo::Notifications::Kind::detection, 60, start + std::chrono::seconds(30)));
    BOOST_CHECK(limiter.acquire(camo::Notifications::Kind::blocked, 60, start + std::chrono::seconds(60)));

    camo::Notifications original(std::make_shared<camo::Notifications::Limiter>());
    original.enabled = true;
    original.system_log = false;
    original.interval_seconds = 30;
    camo::Notifications copy(original);
    BOOST_CHECK(copy == original);
    camo::Notifications assigned;
    assigned = copy;
    BOOST_CHECK(assigned == original);
    camo::Notifications moved(std::move(copy));
    BOOST_CHECK(moved == original);
    camo::Notifications move_assigned;
    move_assigned = std::move(moved);
    BOOST_CHECK(move_assigned == original);
    BOOST_CHECK(move_assigned.enabled);
    BOOST_CHECK(!move_assigned.system_log);
    BOOST_CHECK_EQUAL(move_assigned.interval_seconds, 30u);

    camo::Notifications disabled;
    disabled.enabled = false;
    BOOST_CHECK(!disabled.emit(camo::Notifications::Kind::blocked));

    original.enabled = true;
    BOOST_CHECK(original.emit(camo::Notifications::Kind::blocked));
    BOOST_CHECK(!original.emit(camo::Notifications::Kind::blocked));
    BOOST_CHECK(original.emit(camo::Notifications::Kind::detection));

    auto first = camo::Notifications::process_limiter();
    auto second = camo::Notifications::process_limiter();
    BOOST_CHECK(first == second);

    std::vector<std::pair<int, std::string>> syslog_entries;
    camo::detail::set_syslog_sink([&](int priority, std::string_view message) {
        syslog_entries.emplace_back(priority, std::string(message));
    });
    struct ClearSyslogSink {
        ~ClearSyslogSink() { camo::detail::set_syslog_sink({}); }
    } clear_syslog_sink;

    camo::Notifications syslog_notify(std::make_shared<camo::Notifications::Limiter>());
    syslog_notify.enabled = true;
    syslog_notify.system_log = true;
    BOOST_CHECK(syslog_notify.emit(camo::Notifications::Kind::detection));
    BOOST_CHECK(syslog_notify.emit(camo::Notifications::Kind::blocked));
    BOOST_REQUIRE_EQUAL(syslog_entries.size(), 2u);
    BOOST_CHECK_EQUAL(syslog_entries[0].first, LOG_WARNING);
    BOOST_CHECK_EQUAL(syslog_entries[0].second, "CamoAI: local detector failed");
    BOOST_CHECK_EQUAL(syslog_entries[1].first, LOG_WARNING);
    BOOST_CHECK_EQUAL(syslog_entries[1].second, "CamoAI: request blocked by policy");
}
