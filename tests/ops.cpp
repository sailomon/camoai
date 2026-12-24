// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "ops/management.hpp"

#include <boost/test/unit_test.hpp>

namespace {

camo::ManagementSettings audit_settings() {
    camo::ManagementSettings settings;
    settings.bearer = "admin";
    settings.logs = false;
    settings.audit = true;
    settings.counts = true;
    settings.timings = false;
    return settings;
}

camo::Provider provider_with_rules() {
    camo::Provider provider;
    provider.rule_counts = {{"builtin", 1}, {"custom", 0}, {"ner", 0}, {"total", 1}};
    return provider;
}

} // namespace

BOOST_AUTO_TEST_CASE(management_audit_detection_counts) {
    auto settings = audit_settings();
    camo::Management management(settings);
    auto provider = provider_with_rules();
    camo::RequestEvent discovery;
    discovery.provider = &provider;
    discovery.status = 200;
    discovery.counts.types["project_secret"] = 1;
    management.record(discovery);
    camo::RequestEvent custom;
    custom.provider = &provider;
    custom.status = 200;
    custom.counts.regex = 4;
    custom.counts.types["email"] = 1;
    custom.counts.types["custom"] = 1;
    custom.counts.ner = 2;
    management.record(custom);
    auto page = management.read(camo::EventQuery("/audit"));
    BOOST_REQUIRE_EQUAL(page.events.size(), 2u);
    const auto& first = page.events[0]->at("detections");
    BOOST_CHECK_EQUAL(first.at("project_secret").get<std::size_t>(), 1u);
    BOOST_CHECK_EQUAL(first.at("custom").get<std::size_t>(), 0u);
    BOOST_CHECK_EQUAL(first.at("ner").get<std::size_t>(), 0u);
    const auto& second = page.events[1]->at("detections");
    BOOST_CHECK_EQUAL(second.at("email").get<std::size_t>(), 1u);
    BOOST_CHECK_EQUAL(second.at("custom").get<std::size_t>(), 3u);
    BOOST_CHECK_EQUAL(second.at("ner").get<std::size_t>(), 2u);
}
