// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "ops/management.hpp"
#include "ops/diagnostics.hpp"

#include <boost/test/unit_test.hpp>

#include <chrono>
#include <cstdlib>
#include <future>
#include <iostream>
#include <memory>
#include <optional>
#include <sstream>
#include <streambuf>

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

BOOST_AUTO_TEST_CASE(management_query_decodes_percent_encoding) {
    auto query = camo::EventQuery("/logs?application=foo%2Dbar&%70rovider=a%20b");
    BOOST_CHECK_EQUAL(query.filters.at("application"), "foo-bar");
    BOOST_CHECK_EQUAL(query.filters.at("provider"), "a b");
    BOOST_CHECK_THROW(camo::EventQuery("/logs?application=%2"), std::invalid_argument);
    BOOST_CHECK_THROW(camo::EventQuery("/logs?application=%zz"), std::invalid_argument);
    auto settings = audit_settings();
    settings.logs = true;
    camo::Management management(settings);
    auto provider = provider_with_rules();
    camo::RequestEvent event;
    event.provider = &provider;
    event.status = 200;
    event.application = "foo-bar";
    management.record(event);
    auto page = management.read(camo::EventQuery("/logs?application=foo%2Dbar"));
    BOOST_REQUIRE_EQUAL(page.events.size(), 1u);
    BOOST_CHECK_EQUAL(page.events.front()->at("application"), "foo-bar");
}

BOOST_AUTO_TEST_CASE(management_query_allows_empty_pairs) {
    BOOST_CHECK(camo::EventQuery("/logs?").filters.empty());
    BOOST_CHECK(camo::EventQuery("/logs?&").filters.empty());
    auto trailing = camo::EventQuery("/logs?application=foo&");
    BOOST_CHECK_EQUAL(trailing.filters.size(), 1u);
    BOOST_CHECK_EQUAL(trailing.filters.at("application"), "foo");
}

BOOST_AUTO_TEST_CASE(diagnostics_reports_output_failure) {
    struct FailingBuffer : std::streambuf {
        int overflow(int) override { return traits_type::eof(); }
        std::streamsize xsputn(const char*, std::streamsize) override { return 0; }
    };
    FailingBuffer buffer;
    std::ostream failing(&buffer);
    BOOST_CHECK(!camo::emit_diagnostics(failing, "{}"));
    std::ostringstream successful;
    BOOST_CHECK(camo::emit_diagnostics(successful, "{}"));
    BOOST_CHECK_EQUAL(successful.str(), "{}\n");
}

BOOST_AUTO_TEST_CASE(diagnostics_restores_config_environment) {
    std::optional<std::string> original;
    if (const char* value = std::getenv("CAMOAI_CONFIG")) original = value;
    auto restore = [&] {
        if (original) setenv("CAMOAI_CONFIG", original->c_str(), 1);
        else unsetenv("CAMOAI_CONFIG");
    };
    unsetenv("CAMOAI_CONFIG");
    {
        camo::ConfigEnvironmentGuard guard("/tmp/first.json");
        BOOST_CHECK_EQUAL(std::getenv("CAMOAI_CONFIG"), std::string("/tmp/first.json"));
    }
    BOOST_CHECK(std::getenv("CAMOAI_CONFIG") == nullptr);
    setenv("CAMOAI_CONFIG", "/tmp/original.json", 1);
    {
        camo::ConfigEnvironmentGuard guard("/tmp/second.json");
        BOOST_CHECK_EQUAL(std::getenv("CAMOAI_CONFIG"), std::string("/tmp/second.json"));
    }
    BOOST_CHECK_EQUAL(std::getenv("CAMOAI_CONFIG"), std::string("/tmp/original.json"));
    BOOST_CHECK_THROW(camo::ConfigEnvironmentGuard{""}, std::invalid_argument);
    restore();
}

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

BOOST_AUTO_TEST_CASE(management_initial_page_gap) {
    auto settings = audit_settings();
    settings.logs = true;
    settings.capacity = 3;
    camo::Management management(settings);
    auto provider = provider_with_rules();
    for (unsigned i = 0; i < 3; ++i) {
        camo::RequestEvent event;
        event.provider = &provider;
        event.status = 200;
        management.record(event);
    }
    auto complete = management.read(camo::EventQuery("/logs"));
    BOOST_CHECK(!complete.gap);
    BOOST_CHECK_EQUAL(complete.events.size(), 3u);
    auto truncated = management.read(camo::EventQuery("/logs?limit=1"));
    BOOST_CHECK(truncated.gap);
    BOOST_CHECK_EQUAL(truncated.events.size(), 1u);
    camo::RequestEvent extra;
    extra.provider = &provider;
    extra.status = 200;
    management.record(extra);
    auto evicted = management.read(camo::EventQuery("/logs"));
    BOOST_CHECK(evicted.gap);
    BOOST_CHECK_EQUAL(evicted.events.size(), 3u);
}

BOOST_AUTO_TEST_CASE(management_initial_page_gap_respects_query) {
    auto settings = audit_settings();
    settings.logs = true;
    settings.capacity = 2;
    camo::Management management(settings);
    camo::Provider dropped;
    dropped.name = "dropped";
    dropped.rule_counts = {{"builtin", 1}, {"custom", 0}, {"ner", 0}, {"total", 1}};
    camo::Provider retained;
    retained.name = "retained";
    retained.rule_counts = {{"builtin", 1}, {"custom", 0}, {"ner", 0}, {"total", 1}};
    auto record = [&](camo::Provider& provider) {
        camo::RequestEvent event;
        event.provider = &provider;
        event.status = 200;
        management.record(event);
    };
    record(dropped);
    record(retained);
    record(retained);
    auto complete = management.read(camo::EventQuery("/logs"));
    BOOST_CHECK(complete.gap);
    BOOST_REQUIRE_EQUAL(complete.events.size(), 2u);
    auto filtered = management.read(camo::EventQuery("/logs?provider=retained"));
    BOOST_CHECK(!filtered.gap);
    BOOST_CHECK_EQUAL(filtered.events.size(), 2u);
    auto matching = management.read(camo::EventQuery("/logs?provider=dropped"));
    BOOST_CHECK(matching.gap);
    BOOST_CHECK(matching.events.empty());
    const auto since = complete.events.back()->at("timestamp").get<std::uint64_t>() + 1;
    auto future = management.read(camo::EventQuery("/logs?since=" + std::to_string(since)));
    BOOST_CHECK(!future.gap);
    BOOST_CHECK(future.events.empty());
}

BOOST_AUTO_TEST_CASE(management_stream_batch_respects_limit) {
    auto settings = audit_settings();
    settings.logs = true;
    camo::Management management(settings);
    auto provider = provider_with_rules();
    auto record = [&](unsigned count) {
        for (unsigned i = 0; i < count; ++i) {
            camo::RequestEvent event;
            event.provider = &provider;
            event.status = 200;
            management.record(event);
        }
    };
    record(1);
    auto query = camo::EventQuery("/logs?limit=1");
    auto first = management.read(query);
    BOOST_REQUIRE_EQUAL(first.events.size(), 1u);
    record(3);
    auto next = management.read(query, first.cursor);
    BOOST_CHECK_EQUAL(next.events.size(), 1u);
    BOOST_CHECK(next.gap);
    BOOST_CHECK_EQUAL(next.events.front()->at("request_id"), "4");
}

BOOST_AUTO_TEST_CASE(management_copies_settings) {
    camo::Management management(audit_settings());
    BOOST_CHECK(management.authorized("admin"));
    auto provider = provider_with_rules();
    camo::RequestEvent event;
    event.provider = &provider;
    event.status = 200;
    management.record(event);
    auto page = management.read(camo::EventQuery("/audit"));
    BOOST_CHECK_EQUAL(page.events.size(), 1u);
}

BOOST_AUTO_TEST_CASE(management_handles_incomplete_rule_counts) {
    auto settings = audit_settings();
    camo::Management management(settings);
    camo::Provider provider;
    provider.rule_counts = {{"builtin", 2}, {"custom", "unexpected"}, {"total", nullptr}};
    camo::RequestEvent event;
    event.provider = &provider;
    event.status = 200;
    event.app_rules = 3;
    management.record(event);
    auto page = management.read(camo::EventQuery("/audit"));
    BOOST_REQUIRE_EQUAL(page.events.size(), 1u);
    const auto& rules = page.events.front()->at("rules");
    BOOST_CHECK_EQUAL(rules.at("builtin").get<std::size_t>(), 2u);
    BOOST_CHECK_EQUAL(rules.at("custom").get<std::size_t>(), 3u);
    BOOST_CHECK_EQUAL(rules.at("ner").get<std::size_t>(), 0u);
    BOOST_CHECK_EQUAL(rules.at("total").get<std::size_t>(), 3u);
    provider.rule_counts = camo::Json::array();
    event.app_rules = 1;
    management.record(event);
    auto second = management.read(camo::EventQuery("/audit"));
    BOOST_REQUIRE_EQUAL(second.events.size(), 2u);
    const auto& fallback = second.events.back()->at("rules");
    for (auto key : {"builtin", "ner"})
        BOOST_CHECK_EQUAL(fallback.at(key).get<std::size_t>(), 0u);
    BOOST_CHECK_EQUAL(fallback.at("custom").get<std::size_t>(), 1u);
    BOOST_CHECK_EQUAL(fallback.at("total").get<std::size_t>(), 1u);
    provider.rule_counts = {{"builtin", -2}, {"custom", 1}, {"ner", "unexpected"}, {"total", 4}};
    event.app_rules = 2;
    management.record(event);
    auto third = management.read(camo::EventQuery("/audit"));
    BOOST_REQUIRE_EQUAL(third.events.size(), 3u);
    const auto& normalized = third.events.back()->at("rules");
    BOOST_CHECK_EQUAL(normalized.at("builtin").get<std::size_t>(), 0u);
    BOOST_CHECK_EQUAL(normalized.at("custom").get<std::size_t>(), 3u);
    BOOST_CHECK_EQUAL(normalized.at("ner").get<std::size_t>(), 0u);
    BOOST_CHECK_EQUAL(normalized.at("total").get<std::size_t>(), 6u);
}

BOOST_AUTO_TEST_CASE(management_destructor_stops_streams) {
    auto settings = audit_settings();
    std::promise<void> started;
    std::promise<void> finished;
    auto started_future = started.get_future();
    auto finished_future = finished.get_future();
    {
        auto management = std::make_unique<camo::Management>(settings);
        auto* stream = management.get();
        BOOST_REQUIRE(management->subscribe([&, stream] {
            started.set_value();
            while (!stream->stopping) stream->wait_for_change(std::chrono::milliseconds(10));
            finished.set_value();
        }));
        BOOST_REQUIRE(started_future.wait_for(std::chrono::seconds(2)) == std::future_status::ready);
    }
    BOOST_CHECK(finished_future.wait_for(std::chrono::seconds(2)) == std::future_status::ready);
}
