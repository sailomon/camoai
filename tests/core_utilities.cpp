// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "core/json_filter.hpp"
#include "core/notifications.hpp"
#include "ner/ner.hpp"

#include <boost/test/unit_test.hpp>
#include <nlohmann/json.hpp>

#include <chrono>
#include <map>
#include <memory>
#include <string>
#include <vector>

namespace {

using Json = nlohmann::json;

struct DefaultDetector final : camo::EntityDetector {
    void detect(std::string_view text, std::vector<camo::Detection>& matches) const override {
        if (text == "hit") matches.push_back({0, 3});
    }
};

} // namespace

BOOST_AUTO_TEST_CASE(ner_policy_types_and_detector_defaults) {
    camo::PolicyBlocked blocked;
    BOOST_CHECK_EQUAL(std::string(blocked.what()), "Request blocked by local policy");
    BOOST_CHECK_THROW(throw camo::PolicyBlocked(), camo::PolicyBlocked);

    for (auto kind : {camo::ProtectedField::Kind::key, camo::ProtectedField::Kind::signed_history,
                      camo::ProtectedField::Kind::opaque, camo::ProtectedField::Kind::encoded,
                      camo::ProtectedField::Kind::identifier}) {
        camo::ProtectedField field(kind);
        BOOST_CHECK(field.kind == kind);
        BOOST_CHECK(dynamic_cast<const camo::PolicyBlocked*>(&field) != nullptr);
    }

    camo::InferenceFailed failed;
    BOOST_CHECK_EQUAL(std::string(failed.what()), "Local NER inference failed");

    DefaultDetector detector;
    BOOST_CHECK(detector.quality_metrics().empty());
    BOOST_CHECK_EQUAL(detector.active_rules(), 0u);
    BOOST_CHECK_EQUAL(detector.inferences(), 0u);
    std::vector<camo::Detection> matches;
    detector.detect("miss", matches);
    BOOST_CHECK(matches.empty());
    detector.detect("hit", matches);
    BOOST_REQUIRE_EQUAL(matches.size(), 1u);
    BOOST_CHECK_EQUAL(matches[0].start, 0u);
    BOOST_CHECK_EQUAL(matches[0].end, 3u);
}

BOOST_AUTO_TEST_CASE(json_filter_lookup_and_value_matching) {
    const Json document = {
        {"nested", {{"text", "alpha"}, {"number", 42}, {"negative", -7},
                     {"fraction", 1.5}, {"flag", true}, {"list", Json::array({1, "two", false})}}},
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

    const Json list = Json::array({1, "two", false});
    BOOST_CHECK(matches_value(list, "two"));
    BOOST_CHECK(matches_value(list, "1"));
    BOOST_CHECK(matches_value(list, "false"));
    BOOST_CHECK(!matches_value(list, "three"));
    BOOST_CHECK(!matches_value(Json::object({{"a", 1}}), "a"));
    BOOST_CHECK(!matches_value(Json(nullptr), "null"));

    const std::map<std::string, std::vector<std::string>> filters{
        {"nested.flag", {"false", "true"}},
        {"nested.list", {"two", "three"}}
    };
    BOOST_CHECK(matches(document, filters));
    BOOST_CHECK(!matches(document, {{"nested.flag", {"false"}}}));
    BOOST_CHECK(!matches(document, {{"nested.missing", {"x"}}}));
    BOOST_CHECK(matches(document, {}));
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

    camo::Notifications syslog_notify(std::make_shared<camo::Notifications::Limiter>());
    syslog_notify.enabled = true;
    syslog_notify.system_log = true;
    BOOST_CHECK(syslog_notify.emit(camo::Notifications::Kind::detection));
}
