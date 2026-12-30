// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "ops/management.hpp"
#include "ops/diagnostics.hpp"
#include "core/query.hpp"

#include <boost/test/unit_test.hpp>

#include <algorithm>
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
    BOOST_CHECK_EQUAL(query.filters.at("application").at(0), "foo-bar");
    BOOST_CHECK_EQUAL(query.filters.at("provider").at(0), "a b");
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
    BOOST_CHECK_EQUAL(trailing.filters.at("application").at(0), "foo");
    auto repeated = camo::EventQuery("/logs?provider=a&provider=b&application=c");
    BOOST_CHECK_EQUAL(repeated.filters.at("provider").size(), 2u);
    BOOST_CHECK_THROW(camo::EventQuery("/logs?bad%20key=x"), std::invalid_argument);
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

BOOST_AUTO_TEST_CASE(management_audit_timings_include_attempts_and_backoff) {
    auto settings = audit_settings();
    settings.timings = true;
    camo::Management management(settings);
    auto provider = provider_with_rules();
    camo::RequestEvent event;
    event.provider = &provider;
    event.status = 200;
    event.upstream_ms = 123.5;
    event.upstream_attempts = 4;
    event.upstream_backoff_ms = 1400.0;
    event.processing_ms = 45.25;
    management.record(event);
    auto audit = management.read(camo::EventQuery("/audit"));
    BOOST_REQUIRE_EQUAL(audit.events.size(), 1u);
    BOOST_CHECK_CLOSE(audit.events[0]->at("upstream_ms").get<double>(), 123.5, 0.001);
    BOOST_CHECK_EQUAL(audit.events[0]->at("upstream_attempts").get<unsigned>(), 4u);
    BOOST_CHECK_CLOSE(audit.events[0]->at("upstream_backoff_ms").get<double>(), 1400.0, 0.001);
    BOOST_CHECK_CLOSE(audit.events[0]->at("processing_ms").get<double>(), 45.25, 0.001);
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

BOOST_AUTO_TEST_CASE(management_shadow_audit_actions) {
    auto settings = audit_settings();
    camo::Management management(settings);
    auto provider = provider_with_rules();
    auto local = provider_with_rules();
    local.name = "local";
    camo::RequestEvent event;
    event.provider = &provider;
    event.status = 200;
    event.shadow = true;
    event.counts.would_masked = 2;
    event.counts.would_routed = 1;
    event.counts.shadow_errors = 1;
    event.counts.regex = 2;
    event.counts.types["email"] = 2;
    event.would_route_provider = &local;
    management.record(event);
    auto page = management.read(camo::EventQuery("/audit?mode=shadow&would_decision=routed"));
    BOOST_REQUIRE_EQUAL(page.events.size(), 1u);
    const auto& recorded = *page.events.front();
    BOOST_CHECK(recorded.at("mode") == "shadow");
    BOOST_CHECK(recorded.at("decision") == "allowed");
    BOOST_CHECK(recorded.at("would_decision") == "routed");
    BOOST_CHECK(recorded.at("would_route") == true);
    BOOST_CHECK(recorded.at("would_route_provider") == "local");
    BOOST_CHECK_EQUAL(recorded.at("would_actions").at("masked").get<std::size_t>(), 2u);
    BOOST_CHECK_EQUAL(recorded.at("would_actions").at("redacted").get<std::size_t>(), 0u);
    BOOST_CHECK_EQUAL(recorded.at("would_actions").at("blocked").get<std::size_t>(), 0u);
    BOOST_CHECK_EQUAL(recorded.at("would_actions").at("flagged").get<std::size_t>(), 0u);
    BOOST_CHECK_EQUAL(recorded.at("shadow_errors").get<std::size_t>(), 1u);
    BOOST_CHECK(management.read(camo::EventQuery("/audit?mode=enforce")).events.empty());
    BOOST_CHECK(management.read(camo::EventQuery("/audit?would_decision=blocked")).events.empty());
    camo::RequestEvent blocked;
    blocked.provider = &provider;
    blocked.status = 200;
    blocked.shadow = true;
    blocked.counts.would_blocked = 1;
    blocked.counts.would_masked = 1;
    management.record(blocked);
    auto blocked_page = management.read(camo::EventQuery("/audit?mode=shadow&would_decision=blocked"));
    BOOST_REQUIRE_EQUAL(blocked_page.events.size(), 1u);
    BOOST_CHECK(blocked_page.events.front()->at("would_decision") == "blocked");
    camo::RequestEvent flagged;
    flagged.provider = &provider;
    flagged.status = 200;
    flagged.shadow = true;
    flagged.counts.would_flagged = 1;
    management.record(flagged);
    auto flagged_page = management.read(camo::EventQuery("/audit?mode=shadow&would_decision=flagged"));
    BOOST_REQUIRE_EQUAL(flagged_page.events.size(), 1u);
    BOOST_CHECK(flagged_page.events.front()->at("would_decision") == "flagged");
    BOOST_CHECK_EQUAL(flagged_page.events.front()->at("would_actions").at("flagged").get<std::size_t>(), 1u);
    camo::RequestEvent enforced;
    enforced.provider = &provider;
    enforced.status = 200;
    management.record(enforced);
    auto enforced_page = management.read(camo::EventQuery("/audit?mode=enforce"));
    BOOST_REQUIRE_EQUAL(enforced_page.events.size(), 1u);
    BOOST_CHECK(enforced_page.events.front()->at("mode") == "enforce");
    BOOST_CHECK(!enforced_page.events.front()->contains("would_decision"));
    const auto stats = management.stats(0);
    BOOST_CHECK_EQUAL(stats.at("shadow").at("would_act").get<std::size_t>(), 3u);
    BOOST_CHECK_EQUAL(stats.at("shadow").at("would_masked").get<std::size_t>(), 3u);
    BOOST_CHECK_EQUAL(stats.at("shadow").at("would_blocked").get<std::size_t>(), 1u);
    BOOST_CHECK_EQUAL(stats.at("shadow").at("would_flagged").get<std::size_t>(), 1u);
    BOOST_CHECK_EQUAL(stats.at("shadow").at("would_routed").get<std::size_t>(), 1u);
    BOOST_CHECK_EQUAL(stats.at("shadow").at("errors").get<std::size_t>(), 1u);
    BOOST_CHECK(stats.at("detections").empty());
    const auto metrics = management.usage_metrics();
    BOOST_CHECK(metrics.find("camoai_shadow_would_act_total 3\n") != std::string::npos);
    BOOST_CHECK(metrics.find("camoai_shadow_would_masked_total 3\n") != std::string::npos);
    BOOST_CHECK(metrics.find("camoai_masked_secrets_by_type_total") == std::string::npos);
    BOOST_CHECK(metrics.find("camoai_shadow_would_blocked_total 1\n") != std::string::npos);
    BOOST_CHECK(metrics.find("camoai_shadow_would_flagged_total 1\n") != std::string::npos);
    BOOST_CHECK(metrics.find("camoai_shadow_would_routed_total 1\n") != std::string::npos);
    BOOST_CHECK(metrics.find("camoai_shadow_errors_total 1\n") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(management_token_impact) {
    auto management = std::make_unique<camo::Management>(audit_settings());
    camo::Provider provider;
    provider.name = "local";
    camo::RequestEvent shrunk;
    shrunk.provider = &provider;
    shrunk.status = 200;
    shrunk.prompt_bytes = 400;
    shrunk.sent_bytes = 300;
    management->record(shrunk);
    auto stats = management->stats(0);
    BOOST_CHECK_EQUAL(stats.at("token_baseline_tokens").get<std::uint64_t>(), 100u);
    BOOST_CHECK_EQUAL(stats.at("token_sent_tokens").get<std::uint64_t>(), 75u);
    BOOST_CHECK_EQUAL(stats.at("token_impact_reports").get<std::uint64_t>(), 1u);
    BOOST_CHECK_CLOSE(stats.at("token_impact_pct").get<double>(), -25.0, 0.01);
    camo::RequestEvent grown;
    grown.provider = &provider;
    grown.status = 200;
    grown.prompt_bytes = 100;
    grown.sent_bytes = 200;
    management->record(grown);
    camo::RequestEvent blocked;
    blocked.provider = &provider;
    blocked.status = 403;
    blocked.blocked = true;
    blocked.prompt_bytes = 400;
    blocked.sent_bytes = 0;
    management->record(blocked);
    stats = management->stats(0);
    BOOST_CHECK_EQUAL(stats.at("token_baseline_tokens").get<std::uint64_t>(), 225u);
    BOOST_CHECK_EQUAL(stats.at("token_sent_tokens").get<std::uint64_t>(), 125u);
    BOOST_CHECK_EQUAL(stats.at("token_impact_reports").get<std::uint64_t>(), 3u);
    BOOST_CHECK_CLOSE(stats.at("token_impact_pct").get<double>(), -44.44, 0.01);
    BOOST_CHECK_EQUAL(stats.at("status_codes").at("200").get<std::uint64_t>(), 2u);
    BOOST_CHECK_EQUAL(stats.at("status_codes").at("403").get<std::uint64_t>(), 1u);
    const auto metrics = management->usage_metrics();
    BOOST_CHECK(metrics.find("camoai_token_volume_baseline_tokens_total 225\n") != std::string::npos);
    BOOST_CHECK(metrics.find("camoai_token_volume_sent_tokens_total 125\n") != std::string::npos);
    BOOST_CHECK(metrics.find("camoai_token_impact_percent -44.44") != std::string::npos);
    BOOST_CHECK(metrics.find("camoai_http_responses_total{status=\"200\"} 2\n") != std::string::npos);
    BOOST_CHECK(metrics.find("camoai_http_responses_total{status=\"403\"} 1\n") != std::string::npos);
    camo::RequestEvent no_response;
    no_response.provider = &provider;
    management->record(no_response);
    BOOST_CHECK(!management->stats(0).at("status_codes").contains("0"));
    BOOST_CHECK(management->usage_metrics().find("camoai_http_responses_total{status=\"0\"}") == std::string::npos);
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

BOOST_AUTO_TEST_CASE(management_records_model_and_effort_facets_and_filters) {
    auto settings = audit_settings();
    settings.logs = true;
    camo::Management management(settings);
    auto provider = provider_with_rules();
    camo::RequestEvent first;
    first.provider = &provider;
    first.status = 200;
    first.model = "gpt-4o";
    first.effort = "high";
    management.record(first);
    camo::RequestEvent second;
    second.provider = &provider;
    second.status = 200;
    second.model = "claude-3";
    management.record(second);
    camo::RequestEvent bare;
    bare.provider = &provider;
    bare.status = 200;
    management.record(bare);

    auto audit = management.read(camo::EventQuery("/audit"));
    BOOST_REQUIRE_EQUAL(audit.events.size(), 3u);
    BOOST_CHECK_EQUAL(audit.events[0]->at("model"), "gpt-4o");
    BOOST_CHECK_EQUAL(audit.events[0]->at("effort"), "high");
    BOOST_CHECK_EQUAL(audit.events[1]->at("model"), "claude-3");
    BOOST_CHECK(!audit.events[1]->contains("effort"));
    BOOST_CHECK(!audit.events[2]->contains("model"));
    BOOST_CHECK(!audit.events[2]->contains("effort"));
    BOOST_CHECK(audit.facets.contains("model"));
    BOOST_CHECK(audit.facets.at("model") == camo::Json::array({"claude-3", "gpt-4o"}));
    BOOST_CHECK(audit.facets.at("effort") == camo::Json::array({"high"}));

    auto by_model = management.read(camo::EventQuery("/audit?model=claude-3"));
    BOOST_REQUIRE_EQUAL(by_model.events.size(), 1u);
    BOOST_CHECK_EQUAL(by_model.events[0]->at("model"), "claude-3");
    auto by_effort = management.read(camo::EventQuery("/audit?effort=high"));
    BOOST_REQUIRE_EQUAL(by_effort.events.size(), 1u);
    BOOST_CHECK_EQUAL(by_effort.events[0]->at("model"), "gpt-4o");
    auto combined = management.read(camo::EventQuery("/audit?model=gpt-4o&effort=high"));
    BOOST_CHECK_EQUAL(combined.events.size(), 1u);
    auto mismatch = management.read(camo::EventQuery("/audit?model=gpt-4o&effort=low"));
    BOOST_CHECK(mismatch.events.empty());
    auto logs = management.read(camo::EventQuery("/logs?model=gpt-4o"));
    BOOST_REQUIRE_EQUAL(logs.events.size(), 1u);
    BOOST_CHECK_EQUAL(logs.events[0]->at("effort"), "high");
    auto log_facets = management.read(camo::EventQuery("/logs"));
    BOOST_CHECK(log_facets.facets.at("model") == camo::Json::array({"claude-3", "gpt-4o"}));
}

BOOST_AUTO_TEST_CASE(facet_values_accept_lengths_up_to_256_bytes) {
    camo::Json facets = camo::Json::object();
    camo::add_facet(facets, "effort", std::string(160, 'a'));
    camo::add_facet(facets, "effort", std::string(257, 'd'));
    for (std::size_t length = 161; length <= 256; ++length)
        camo::add_facet(facets, "effort", std::string(length, 'b'));
    const auto& values = facets.at("effort");
    BOOST_REQUIRE_EQUAL(values.size(), 97u);
    BOOST_CHECK_EQUAL(values[0], std::string(160, 'a'));
    for (std::size_t i = 161; i <= 256; ++i)
        BOOST_CHECK_EQUAL(values[i - 160], std::string(i, 'b'));
    BOOST_CHECK(std::none_of(values.begin(), values.end(),
                             [](const camo::Json& value) { return value.get<std::string>().size() == 257; }));
}

BOOST_AUTO_TEST_CASE(management_dropped_entries_honor_model_and_effort_filters) {
    auto settings = audit_settings();
    settings.logs = true;
    settings.capacity = 1;
    camo::Management management(settings);
    auto provider = provider_with_rules();
    auto record = [&](std::string model, std::string effort) {
        camo::RequestEvent event;
        event.provider = &provider;
        event.status = 200;
        event.model = std::move(model);
        event.effort = std::move(effort);
        management.record(event);
    };
    record("dropped-model", "low");
    record("kept-model", "high");
    auto matching = management.read(camo::EventQuery("/logs?model=kept-model"));
    BOOST_CHECK(!matching.gap);
    BOOST_REQUIRE_EQUAL(matching.events.size(), 1u);
    BOOST_CHECK_EQUAL(matching.events[0]->at("effort"), "high");
    auto dropped = management.read(camo::EventQuery("/logs?model=dropped-model"));
    BOOST_CHECK(dropped.gap);
    BOOST_CHECK(dropped.events.empty());
    auto dropped_effort = management.read(camo::EventQuery("/logs?effort=low"));
    BOOST_CHECK(dropped_effort.gap);
    BOOST_CHECK(dropped_effort.events.empty());
    auto kept_effort = management.read(camo::EventQuery("/logs?effort=high"));
    BOOST_CHECK(!kept_effort.gap);
    BOOST_CHECK_EQUAL(kept_effort.events.size(), 1u);
}

BOOST_AUTO_TEST_CASE(management_trace_metadata_and_query) {
    auto settings = audit_settings();
    settings.logs = true;
    settings.timings = true;
    camo::Management management(settings);
    camo::Provider provider = provider_with_rules();
    provider.name = "openai";
    camo::RequestEvent event;
    event.provider = &provider;
    event.status = 200;
    event.project = "project-a";
    event.application = "app-a";
    event.model = "gpt-4o";
    event.effort = "high";
    event.gateway_credential = "fingerprint";
    event.prepare_ms = 2.5;
    event.processing_ms = 5.0;
    event.restore_ms = 1.25;
    event.masking = true;
    event.restore_enabled = true;
    event.restore_applied = true;
    event.upstream_attempts = 2;
    event.upstream_ms = 12.5;
    event.upstream_backoff_ms = 3.0;
    event.counts.masked = 2;
    event.counts.redacted = 1;
    event.counts.hits = 4;
    event.counts.misses = 1;
    event.counts.waits = 0;
    event.counts.types["email"] = 2;
    management.record(event);
    auto traces = management.read(camo::EventQuery("/traces"));
    BOOST_REQUIRE_EQUAL(traces.events.size(), 1u);
    const auto& trace = *traces.events.front();
    BOOST_CHECK_EQUAL(trace.at("request_id"), "1");
    BOOST_CHECK_EQUAL(trace.at("provider"), "openai");
    BOOST_CHECK_EQUAL(trace.at("protocol"), "chat");
    BOOST_CHECK_EQUAL(trace.at("transport"), "http");
    BOOST_CHECK_EQUAL(trace.at("mode"), "enforce");
    BOOST_CHECK_EQUAL(trace.at("decision"), "redacted");
    BOOST_CHECK_EQUAL(trace.at("project"), "project-a");
    BOOST_CHECK_EQUAL(trace.at("application"), "app-a");
    BOOST_CHECK_EQUAL(trace.at("model"), "gpt-4o");
    BOOST_CHECK_EQUAL(trace.at("effort"), "high");
    BOOST_CHECK_EQUAL(trace.at("gateway_credential"), "fingerprint");
    BOOST_CHECK_EQUAL(trace.at("rules").at("total").get<std::size_t>(), 1u);
    BOOST_CHECK_EQUAL(trace.at("cache").at("hits").get<std::size_t>(), 4u);
    BOOST_CHECK_EQUAL(trace.at("detections").at("email").get<std::size_t>(), 2u);
    BOOST_CHECK_EQUAL(trace.at("actions").at("masked").get<std::size_t>(), 2u);
    BOOST_CHECK_EQUAL(trace.at("actions").at("redacted").get<std::size_t>(), 1u);
    const auto& restore = trace.at("restore");
    BOOST_CHECK(restore.at("enabled") == true);
    BOOST_CHECK_EQUAL(restore.at("masked_tokens").get<std::size_t>(), 2u);
    BOOST_CHECK_EQUAL(restore.at("redacted_values").get<std::size_t>(), 1u);
    BOOST_CHECK(restore.at("irreversible_redactions") == true);
    BOOST_CHECK(restore.at("applied") == true);
    BOOST_CHECK(!restore.contains("verified"));
    BOOST_CHECK(!restore.contains("skipped"));
    BOOST_CHECK_CLOSE(trace.at("stages").at("prepare_ms").get<double>(), 2.5, 0.001);
    BOOST_CHECK_CLOSE(trace.at("stages").at("processing_ms").get<double>(), 5.0, 0.001);
    BOOST_CHECK_CLOSE(trace.at("stages").at("restore_ms").get<double>(), 1.25, 0.001);
    BOOST_CHECK_EQUAL(trace.at("upstream_attempts").get<unsigned>(), 2u);
    BOOST_CHECK_CLOSE(trace.at("upstream_backoff_ms").get<double>(), 3.0, 0.001);
    BOOST_CHECK(!trace.contains("passthrough"));
    BOOST_CHECK(!trace.contains("would_decision"));
    auto logs = management.read(camo::EventQuery("/logs?request_id=1"));
    auto audit = management.read(camo::EventQuery("/audit?request_id=1"));
    BOOST_REQUIRE_EQUAL(logs.events.size(), 1u);
    BOOST_REQUIRE_EQUAL(audit.events.size(), 1u);
    BOOST_CHECK_EQUAL(logs.events.front()->at("request_id"), "1");
    BOOST_CHECK_EQUAL(audit.events.front()->at("request_id"), "1");
    BOOST_CHECK_EQUAL(management.read(camo::EventQuery("/traces?request_id=1")).events.size(), 1u);
    BOOST_CHECK(management.read(camo::EventQuery("/traces?request_id=2")).events.empty());
    for (auto target : {"/traces?provider=openai", "/traces?decision=masked",
                        "/traces?request_id=1&request_id=1", "/traces?limit=0",
                        "/traces?limit=1001", "/traces?bad", "/traces?since=x"})
        BOOST_CHECK_THROW((camo::EventQuery(target)), std::invalid_argument);
    auto query = camo::EventQuery("/traces?request_id=1&limit=1&page=1&since=0");
    BOOST_CHECK(query.trace);
    BOOST_CHECK_EQUAL(query.limit, 1u);
}

BOOST_AUTO_TEST_CASE(management_traces_cleanup_and_dry_run_separation) {
    auto settings = audit_settings();
    settings.logs = true;
    settings.capacity = 2;
    camo::Management management(settings);
    auto provider = provider_with_rules();
    for (unsigned i = 0; i < 3; ++i) {
        camo::RequestEvent event;
        event.provider = &provider;
        event.status = 200;
        management.record(event);
    }
    auto traces = management.read(camo::EventQuery("/traces"));
    BOOST_REQUIRE_EQUAL(traces.events.size(), 2u);
    BOOST_CHECK_EQUAL(traces.events[0]->at("request_id"), "2");
    BOOST_CHECK_EQUAL(traces.events[1]->at("request_id"), "3");
    auto truncated = management.read(camo::EventQuery("/traces?limit=1"));
    BOOST_CHECK(truncated.gap);
    BOOST_REQUIRE_EQUAL(truncated.events.size(), 1u);
    BOOST_CHECK_EQUAL(truncated.events.front()->at("request_id"), "3");
    BOOST_CHECK_EQUAL(management.read(camo::EventQuery("/logs")).events.size(), 2u);
    BOOST_CHECK_EQUAL(management.read(camo::EventQuery("/audit")).events.size(), 2u);
    const auto completed = management.stats(0).at("completed").get<std::uint64_t>();
    camo::RequestEvent inspect;
    inspect.ingress = true;
    inspect.inspection = true;
    inspect.status = 200;
    inspect.masking = true;
    inspect.restore_enabled = true;
    inspect.restore_verified = true;
    inspect.counts.masked = 1;
    management.record(inspect);
    camo::RequestEvent doctor = inspect;
    doctor.doctor = true;
    management.record(doctor);
    auto inspect_trace = management.read(camo::EventQuery("/traces?request_id=inspect-1"));
    BOOST_REQUIRE_EQUAL(inspect_trace.events.size(), 1u);
    BOOST_CHECK(inspect_trace.events.front()->at("restore").at("verified") == true);
    BOOST_CHECK_EQUAL(management.read(camo::EventQuery("/traces?request_id=doctor-2")).events.size(), 1u);
    BOOST_CHECK(management.read(camo::EventQuery("/traces?request_id=doctor-1")).events.empty());
    BOOST_CHECK_EQUAL(management.stats(0).at("completed").get<std::uint64_t>(), completed);
    BOOST_CHECK_EQUAL(management.read(camo::EventQuery("/logs")).events.size(), 2u);
    BOOST_CHECK_EQUAL(management.read(camo::EventQuery("/audit")).events.size(), 2u);
    BOOST_CHECK(management.stats(0).at("masked").get<std::uint64_t>() == 0u);
}

BOOST_AUTO_TEST_CASE(management_trace_stream_cursor_includes_dry_runs) {
    auto settings = audit_settings();
    settings.logs = true;
    camo::Management management(settings);
    auto provider = provider_with_rules();
    camo::RequestEvent normal;
    normal.provider = &provider;
    normal.status = 200;
    management.record(normal);
    auto initial = management.read(camo::EventQuery("/traces"));
    BOOST_REQUIRE_EQUAL(initial.events.size(), 1u);
    BOOST_CHECK_EQUAL(initial.events.front()->at("request_id"), "1");

    camo::RequestEvent inspect;
    inspect.ingress = true;
    inspect.inspection = true;
    inspect.status = 200;
    management.record(inspect);
    auto after_inspect = management.read(camo::EventQuery("/traces"), initial.cursor);
    BOOST_REQUIRE_EQUAL(after_inspect.events.size(), 1u);
    BOOST_CHECK_EQUAL(after_inspect.events.front()->at("request_id"), "inspect-1");

    management.record(normal);
    auto after_normal = management.read(camo::EventQuery("/traces"), after_inspect.cursor);
    BOOST_REQUIRE_EQUAL(after_normal.events.size(), 1u);
    BOOST_CHECK_EQUAL(after_normal.events.front()->at("request_id"), "2");
    BOOST_CHECK_EQUAL(management.stats(0).at("completed").get<std::uint64_t>(), 2u);

    auto before_inspect = management.read(camo::EventQuery("/traces?before=3"));
    BOOST_REQUIRE_EQUAL(before_inspect.events.size(), 2u);
    BOOST_CHECK_EQUAL(before_inspect.events[0]->at("request_id"), "1");
    BOOST_CHECK_EQUAL(before_inspect.events[1]->at("request_id"), "inspect-1");
}

BOOST_AUTO_TEST_CASE(management_trace_shadow_and_passthrough_metadata) {
    auto settings = audit_settings();
    settings.timings = true;
    camo::Provider provider = provider_with_rules();
    provider.name = "cloud";
    camo::Provider local = provider_with_rules();
    local.name = "local";
    camo::Management management(settings);
    camo::RequestEvent shadow;
    shadow.provider = &provider;
    shadow.status = 200;
    shadow.shadow = true;
    shadow.would_route_provider = &local;
    shadow.counts.would_masked = 2;
    shadow.counts.would_routed = 1;
    shadow.counts.shadow_errors = 1;
    management.record(shadow);
    camo::RequestEvent passthrough;
    passthrough.ingress = true;
    passthrough.status = 200;
    passthrough.counts.masked = 2;
    management.record(passthrough);
    camo::RequestEvent passthrough_masked = passthrough;
    passthrough_masked.passthrough = true;
    passthrough_masked.masking = true;
    passthrough_masked.restore_enabled = false;
    passthrough_masked.counts.masked = 2;
    management.record(passthrough_masked);
    auto page = management.read(camo::EventQuery("/traces"));
    BOOST_REQUIRE_EQUAL(page.events.size(), 3u);
    const auto& shadow_trace = *page.events[0];
    BOOST_CHECK_EQUAL(shadow_trace.at("request_id"), "1");
    BOOST_CHECK_EQUAL(shadow_trace.at("provider"), "cloud");
    BOOST_CHECK_EQUAL(shadow_trace.at("mode"), "shadow");
    BOOST_CHECK_EQUAL(shadow_trace.at("decision"), "allowed");
    BOOST_CHECK_EQUAL(shadow_trace.at("would_decision"), "routed");
    BOOST_CHECK(shadow_trace.at("would_route") == true);
    BOOST_CHECK_EQUAL(shadow_trace.at("would_route_provider"), "local");
    BOOST_CHECK_EQUAL(shadow_trace.at("would_actions").at("masked").get<std::size_t>(), 2u);
    BOOST_CHECK_EQUAL(shadow_trace.at("shadow_errors").get<std::size_t>(), 1u);
    const auto& ingress_trace = *page.events[1];
    BOOST_CHECK_EQUAL(ingress_trace.at("request_id"), "2");
    BOOST_CHECK_EQUAL(ingress_trace.at("provider"), "ingress");
    BOOST_CHECK_EQUAL(ingress_trace.at("protocol"), "http");
    BOOST_CHECK_EQUAL(ingress_trace.at("mode"), "enforce");
    BOOST_CHECK_EQUAL(ingress_trace.at("decision"), "masked");
    BOOST_CHECK(!ingress_trace.contains("restore"));
    BOOST_CHECK(!ingress_trace.contains("passthrough"));
    const auto& skipped = *page.events[2];
    BOOST_CHECK_EQUAL(skipped.at("request_id"), "3");
    BOOST_CHECK_EQUAL(skipped.at("mode"), "passthrough");
    BOOST_CHECK(skipped.at("passthrough") == true);
    BOOST_CHECK(skipped.at("restore").at("enabled") == false);
    BOOST_CHECK(skipped.at("restore").at("skipped") == true);
    BOOST_CHECK(!skipped.at("restore").contains("applied"));
    BOOST_CHECK(skipped.contains("stages"));
    BOOST_CHECK(skipped.at("stages").contains("prepare_ms"));
}

