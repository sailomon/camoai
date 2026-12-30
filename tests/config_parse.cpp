// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "app/config.hpp"
#include "app/config_parse.hpp"
#include "core/json.hpp"
#include "core/pseudonyms.hpp"
#include "detection/adaptive_scheduler.hpp"
#include "detection/work_sharing.hpp"

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <atomic>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace {

using Json = camo::Json;

struct EnvGuard {
    struct Saved {
        std::string name;
        std::optional<std::string> value;
    };
    std::vector<Saved> saved;
    ~EnvGuard() {
        for (const auto& item : saved) {
            if (item.value) ::setenv(item.name.c_str(), item.value->c_str(), 1);
            else ::unsetenv(item.name.c_str());
        }
    }
    void save(const std::string& name) {
        if (std::find_if(saved.begin(), saved.end(), [&](const Saved& s) { return s.name == name; }) != saved.end())
            return;
        const char* value = std::getenv(name.c_str());
        saved.push_back({name, value ? std::optional<std::string>(value) : std::nullopt});
    }
    void set(const std::string& name, const std::string& value) {
        save(name);
        ::setenv(name.c_str(), value.c_str(), 1);
    }
    void unset(const std::string& name) {
        save(name);
        ::unsetenv(name.c_str());
    }
};

struct TempDir {
    std::filesystem::path path;
    TempDir() {
        static std::atomic<unsigned> counter{0};
        path = std::filesystem::temp_directory_path() /
               ("camoai_config_test_" + std::to_string(::getpid()) + "_" + std::to_string(++counter));
        std::filesystem::create_directories(path);
    }
    ~TempDir() {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
    }
    std::string file(const std::string& name, const Json& content) {
        const auto target = path / name;
        std::ofstream out(target);
        out << content.dump();
        return target.string();
    }
    std::string raw(const std::string& name, std::string_view content) {
        const auto target = path / name;
        std::ofstream out(target);
        out << content;
        return target.string();
    }
};

std::string config_issue(const Json& settings) {
    std::string combined;
    for (const auto& issue : camo::config_parse::collect_issues(settings)) {
        if (!combined.empty()) combined += '\n';
        combined += issue;
    }
    return combined;
}

void write_private_file(const std::string& path, std::string_view content) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out << content;
    out.close();
    ::chmod(path.c_str(), 0600);
}

std::string config_failure(const std::function<void()>& action) {
    try {
        action();
    } catch (const camo::ConfigErrors& error) {
        return error.what();
    }
    BOOST_FAIL("expected ConfigErrors");
    return {};
}

} // namespace

BOOST_AUTO_TEST_CASE(config_parse_validation_helpers) {
    EnvGuard env;
    env.save("CAMOAI_ADMIN_KEY");
    env.set("CAMOAI_COV_VALID", "value");
    env.unset("CAMOAI_COV_MISSING");
    BOOST_CHECK_EQUAL(camo::config_parse::env_value("CAMOAI_COV_VALID"), "value");
    BOOST_CHECK_EQUAL(camo::config_parse::env_value("CAMOAI_COV_MISSING", "fallback"), "fallback");

    TempDir temp;
    const auto good = temp.file("good.json", Json{{"a", 1}});
    BOOST_CHECK(camo::config_parse::load_settings_file(good.c_str()).contains("a"));
    const auto duplicate = temp.raw("duplicate.json", R"({"a":1,"a":2})");
    BOOST_CHECK_EXCEPTION(camo::config_parse::load_settings_file(duplicate.c_str()),
                          std::invalid_argument, [](const auto& e) {
                              return std::string(e.what()) == "Duplicate configuration key";
                          });
    const auto scalar = temp.raw("scalar.json", "[1,2,3]");
    BOOST_CHECK_THROW(camo::config_parse::load_settings_file(scalar.c_str()), std::runtime_error);
    BOOST_CHECK_THROW(camo::config_parse::load_settings_file((temp.path / "missing.json").c_str()),
                      std::runtime_error);

    BOOST_CHECK_THROW(camo::config_parse::parse_server(Json::array()), std::runtime_error);
    BOOST_CHECK_THROW(camo::config_parse::parse_server(Json{{"port", -1}}), std::runtime_error);
    BOOST_CHECK_THROW(camo::config_parse::parse_server(Json{{"port", 70000}}), std::runtime_error);
    BOOST_CHECK_THROW(camo::config_parse::parse_server(Json{{"bogus", 1}}), std::runtime_error);
    for (const auto& host : {Json("localhost"), Json("999.1.1.1"), Json(""), Json(5)}) {
        BOOST_CHECK_THROW(camo::config_parse::parse_server(Json{{"host", host}}), std::runtime_error);
    }
    for (const auto& bad : {Json{{"keep_alive_timeout_seconds", 0u}},
                            Json{{"keep_alive_max_requests", 10001u}},
                            Json{{"upstream_max_attempts", 0u}},
                            Json{{"upstream_max_attempts", 9u}},
                            Json{{"upstream_retry_backoff_ms", 10001u}},
                            Json{{"shutdown_grace_seconds", 601u}},
                            Json{{"overload_retry_after_seconds", 3601u}}}) {
        BOOST_CHECK_THROW(camo::config_parse::parse_server(bad), std::runtime_error);
    }
    auto defaults = camo::config_parse::parse_server(Json::object());
    BOOST_CHECK_EQUAL(defaults.listen_address, "127.0.0.1");
    BOOST_CHECK_EQUAL(defaults.keep_alive_timeout.count(), 15);
    BOOST_CHECK_EQUAL(defaults.keep_alive_max_requests, 0u);
    BOOST_CHECK_EQUAL(defaults.upstream_max_attempts, 4u);
    BOOST_CHECK_EQUAL(defaults.upstream_retry_backoff_ms, 200u);
    BOOST_CHECK_EQUAL(defaults.shutdown_grace_seconds, 0u);
    BOOST_CHECK_EQUAL(defaults.overload_retry_after_seconds, 0u);
    auto server = camo::config_parse::parse_server(Json{
        {"port", 0u}, {"workers", 2u}, {"max_connections", 4u}, {"stream_workers", 1u},
        {"max_concurrent_requests", 2u}, {"upstream_timeout_seconds", 10u},
        {"connect_timeout_seconds", 5u}, {"client_timeout_seconds", 30u},
        {"max_header_bytes", 4096u}, {"max_request_bytes", 8192u},
        {"max_response_bytes", 8192u}, {"max_sse_event_bytes", 8192u},
        {"host", "0.0.0.0"}, {"keep_alive_timeout_seconds", 60u},
        {"keep_alive_max_requests", 100u}, {"upstream_max_attempts", 8u},
        {"upstream_retry_backoff_ms", 1000u}, {"shutdown_grace_seconds", 30u},
        {"overload_retry_after_seconds", 60u}});
    BOOST_CHECK_EQUAL(server.port, 0);
    BOOST_CHECK_EQUAL(server.workers, 2u);
    BOOST_CHECK_EQUAL(server.listen_address, "0.0.0.0");
    BOOST_CHECK_EQUAL(server.keep_alive_timeout.count(), 60);
    BOOST_CHECK_EQUAL(server.keep_alive_max_requests, 100u);
    BOOST_CHECK_EQUAL(server.upstream_max_attempts, 8u);
    BOOST_CHECK_EQUAL(server.upstream_retry_backoff_ms, 1000u);
    BOOST_CHECK_EQUAL(server.shutdown_grace_seconds, 30u);
    BOOST_CHECK_EQUAL(server.overload_retry_after_seconds, 60u);

    BOOST_CHECK_THROW(camo::config_parse::parse_management(Json::array()), std::invalid_argument);
    BOOST_CHECK_THROW(camo::config_parse::parse_management(Json{{"buffer_size", 0}}), std::invalid_argument);
    BOOST_CHECK_THROW(camo::config_parse::parse_management(Json{{"dashboard", true}}), std::invalid_argument);
    BOOST_CHECK_THROW(camo::config_parse::parse_management(Json{{"log_file", "relative.log"}}),
                      std::invalid_argument);
    BOOST_CHECK_THROW(camo::config_parse::parse_management(Json{{"log_file", std::string("/tmp/a\0b", 8)}}),
                      std::invalid_argument);
    BOOST_CHECK_THROW(camo::config_parse::parse_management(
                          Json{{"log_file", (temp.path / "no_dir" / "events").string()}}), std::invalid_argument);
    const auto public_log = (temp.path / "public.log").string();
    write_private_file(public_log, "x");
    ::chmod(public_log.c_str(), 0644);
    BOOST_CHECK_THROW(camo::config_parse::parse_management(Json{{"log_file", public_log}}),
                      std::invalid_argument);
    const auto private_log = (temp.path / "private.log").string();
    write_private_file(private_log, "x");
    BOOST_CHECK_THROW(camo::config_parse::parse_management(Json{{"level", "debug"}}), std::invalid_argument);
    BOOST_CHECK_THROW(camo::config_parse::parse_management(
                          Json{{"enabled", true}, {"api_key_env", "bad-name"}}), std::invalid_argument);
    BOOST_CHECK_THROW(camo::config_parse::parse_management(
                          Json{{"enabled", true}, {"api_key_env", "CAMOAI_COV_MISSING"}}),
                      std::invalid_argument);
    env.set("CAMOAI_COV_BADKEY", "bad key!");
    BOOST_CHECK_THROW(camo::config_parse::parse_management(
                          Json{{"enabled", true}, {"api_key_env", "CAMOAI_COV_BADKEY"}}), std::invalid_argument);
    BOOST_CHECK_THROW(camo::config_parse::parse_management(Json{{"unknown", true}}), std::invalid_argument);
    env.set("CAMOAI_ADMIN_KEY", "admintoken123");
    auto management = camo::config_parse::parse_management(Json{
        {"enabled", true}, {"dashboard", true}, {"buffer_size", 100u}, {"retention_minutes", 10u},
        {"max_streams", 2u}, {"log_queue", 10u}, {"log_bytes", 2048u}, {"log_retention", 2u},
        {"log_console", true}, {"log_file", private_log}, {"logs", false}, {"audit", false},
        {"include_timings", false}, {"include_detection_counts", false}, {"level", "warn"}});
    BOOST_CHECK_EQUAL(management.bearer, "Bearer admintoken123");
    BOOST_CHECK(management.warnings_only);
    BOOST_CHECK(!management.logs);

    BOOST_CHECK_THROW(camo::config_parse::parse_privacy(Json::array()), std::invalid_argument);
    BOOST_CHECK_THROW(camo::config_parse::parse_privacy(Json{{"unknown_fields", "bad"}}),
                      std::invalid_argument);
    BOOST_CHECK_THROW(camo::config_parse::parse_privacy(Json{{"profile", "custom"}}), std::invalid_argument);
    BOOST_CHECK_THROW(camo::config_parse::parse_privacy(Json{{"media", "allow"}}), std::invalid_argument);
    BOOST_CHECK_THROW(camo::config_parse::parse_privacy(Json{{"unknown", true}}), std::invalid_argument);
    BOOST_CHECK_THROW(camo::config_parse::parse_privacy(Json{{"ocr", Json::array()}}), std::invalid_argument);
    BOOST_CHECK_THROW(camo::config_parse::parse_privacy(
                          Json{{"ocr", {{"command", "ocr"}}}}), std::invalid_argument);
    BOOST_CHECK_THROW(camo::config_parse::parse_privacy(
                          Json{{"ocr", {{"command", Json::array()}}}}), std::invalid_argument);
    BOOST_CHECK_THROW(camo::config_parse::parse_privacy(
                          Json{{"ocr", {{"command", Json::array({1})}}}}), std::invalid_argument);
    BOOST_CHECK_THROW(camo::config_parse::parse_privacy(
                          Json{{"ocr", {{"command", Json::array({"ocr"})}}}}), std::invalid_argument);
    BOOST_CHECK_THROW(camo::config_parse::parse_privacy(
                          Json{{"ocr", {{"command", Json::array({"ocr", "{input}"})}, {"timeout_ms", 50}}}}),
                      std::invalid_argument);
    BOOST_CHECK_THROW(camo::config_parse::parse_privacy(
                          Json{{"ocr", {{"command", Json::array({"ocr", "{input}"})}, {"max_output_bytes", 0}}}}),
                      std::invalid_argument);
    BOOST_CHECK_THROW(camo::config_parse::parse_privacy(
                          Json{{"ocr", {{"command", Json::array({"ocr", "{input}"})}, {"extra", 1}}}}),
                      std::invalid_argument);
    BOOST_CHECK_THROW(camo::config_parse::parse_privacy(
                          Json{{"ocr", {{"timeout_ms", 500}}}}), std::invalid_argument);
    BOOST_CHECK_THROW(camo::config_parse::parse_privacy(
                          Json{{"repeated_mentions", "yes"}}), std::invalid_argument);
    BOOST_CHECK_THROW(camo::config_parse::parse_privacy(
                          Json{{"relax_strict_detection", "yes"}}), std::invalid_argument);
    auto privacy = camo::config_parse::parse_privacy(Json{
        {"unknown_fields", "reject"}, {"profile", "maximum"}, {"media", "strip"},
        {"repeated_mentions", true}, {"relax_strict_detection", true},
        {"ocr", {{"command", {"ocr", "{input}"}}, {"timeout_ms", 500}, {"max_output_bytes", 1000}}}});
    BOOST_CHECK(privacy.unknown_fields == camo::PrivacySettings::UnknownFields::reject);
    BOOST_CHECK(privacy.media == camo::PrivacySettings::Media::strip);
    BOOST_CHECK(privacy.relax_strict_detection);
    BOOST_CHECK_EQUAL(privacy.ocr_timeout_ms, 500u);
    privacy = camo::config_parse::parse_privacy(Json{
        {"unknown_fields", "inspect"}, {"profile", "balanced"}, {"media", "reject"}});
    BOOST_CHECK(privacy.media == camo::PrivacySettings::Media::reject);
    privacy = camo::config_parse::parse_privacy(Json{
        {"unknown_fields", "inspect"}, {"profile", "strict"}, {"media", "inspect"}});
    BOOST_CHECK(privacy.media == camo::PrivacySettings::Media::inspect);
}

BOOST_AUTO_TEST_CASE(config_parse_providers_gateway_and_issues) {
    EnvGuard env;
    env.set("CAMOAI_COV_GW_KEY", "gatewaytoken");
    env.set("CAMOAI_COV_GW_PREV", "previoustoken");
    env.set("CAMOAI_COV_GW_DUP", "gatewaytoken");
    env.set("CAMOAI_COV_PROVIDER_KEY", "providertoken");

    BOOST_CHECK_THROW(camo::config_parse::parse_gateway(Json::array()), std::invalid_argument);
    BOOST_CHECK_THROW(camo::config_parse::parse_gateway(Json{{"extra", 1}}), std::invalid_argument);
    BOOST_CHECK(camo::config_parse::parse_gateway(Json{{"credentials", Json::object()}}).credentials.empty());
    BOOST_CHECK_THROW(camo::config_parse::parse_gateway(Json{{"credentials", Json::array()}}),
                      std::invalid_argument);
    BOOST_CHECK_THROW(camo::config_parse::parse_gateway(
                          Json{{"credentials", Json::object()}, {"extra", 1}}), std::invalid_argument);
    BOOST_CHECK_THROW(camo::config_parse::parse_gateway(
                          Json{{"credentials", {{"bad-name!", Json::object()}}}}), std::invalid_argument);
    BOOST_CHECK_THROW(camo::config_parse::parse_gateway(
                          Json{{"credentials", {{"a", 1}}}}), std::invalid_argument);
    BOOST_CHECK_THROW(camo::config_parse::parse_gateway(
                          Json{{"credentials", {{"a", Json::object()}}}}), std::invalid_argument);
    BOOST_CHECK_THROW(camo::config_parse::parse_gateway(
                          Json{{"credentials", {{"a", {{"api_key_env", "bad-name"}}}}}}), std::invalid_argument);
    BOOST_CHECK_THROW(camo::config_parse::parse_gateway(
                          Json{{"credentials", {{"a", {{"api_key_env", "CAMOAI_COV_MISSING_GW"}}}}}}),
                      std::invalid_argument);
    BOOST_CHECK_THROW(camo::config_parse::parse_gateway(
                          Json{{"credentials", {{"a", {{"previous_api_key_env", "CAMOAI_COV_GW_DUP"},
                                                     {"api_key_env", "CAMOAI_COV_GW_KEY"}}}}}}),
                      std::invalid_argument);
    BOOST_CHECK_THROW(camo::config_parse::parse_gateway(
                          Json{{"credentials", {{"a", {{"api_key_env", "CAMOAI_COV_GW_KEY"},
                                                     {"projects", "proj"}}}}}}), std::invalid_argument);
    BOOST_CHECK_THROW(camo::config_parse::parse_gateway(
                          Json{{"credentials", {{"a", {{"api_key_env", "CAMOAI_COV_GW_KEY"},
                                                     {"projects", Json::array()}}}}}}), std::invalid_argument);
    BOOST_CHECK_THROW(camo::config_parse::parse_gateway(
                          Json{{"credentials", {{"a", {{"api_key_env", "CAMOAI_COV_GW_KEY"},
                                                     {"projects", Json::array({1})}}}}}}), std::invalid_argument);
    BOOST_CHECK_THROW(camo::config_parse::parse_gateway(
                          Json{{"credentials", {{"a", {{"api_key_env", "CAMOAI_COV_GW_KEY"},
                                                     {"projects", {"bad name"}}}}}}}), std::invalid_argument);
    BOOST_CHECK_THROW(camo::config_parse::parse_gateway(
                          Json{{"credentials", {{"a", {{"api_key_env", "CAMOAI_COV_GW_KEY"},
                                                     {"projects", {"p", "p"}}}}}}}), std::invalid_argument);
    BOOST_CHECK_THROW(camo::config_parse::parse_gateway(
                          Json{{"credentials", {{"a", {{"api_key_env", "CAMOAI_COV_GW_KEY"},
                                                     {"requests_per_minute", 0}}}}}}), std::invalid_argument);
    BOOST_CHECK_THROW(camo::config_parse::parse_gateway(
                          Json{{"credentials", {{"a", {{"api_key_env", "CAMOAI_COV_GW_KEY"},
                                                     {"max_concurrent_requests", 0}}}}}}), std::invalid_argument);
    BOOST_CHECK_THROW(camo::config_parse::parse_gateway(
                          Json{{"credentials", {{"a", {{"api_key_env", "CAMOAI_COV_GW_KEY"},
                                                     {"bogus", 1}}}}}}), std::invalid_argument);
    BOOST_CHECK_THROW(camo::config_parse::parse_gateway(Json{{"credentials", {
                          {"a", {{"api_key_env", "CAMOAI_COV_GW_KEY"}}},
                          {"b", {{"api_key_env", "CAMOAI_COV_GW_DUP"}}}}}}), std::invalid_argument);
    auto gateway = camo::config_parse::parse_gateway(Json{{"credentials", {
        {"a", {{"api_key_env", "CAMOAI_COV_GW_KEY"}, {"previous_api_key_env", "CAMOAI_COV_GW_PREV"},
               {"projects", {"proj"}}, {"applications", {"app"}},
               {"requests_per_minute", 5u}, {"max_concurrent_requests", 2u}}}}}});
    BOOST_CHECK_EQUAL(gateway.credentials.at("a").api_key, "gatewaytoken");
    BOOST_CHECK_EQUAL(gateway.credentials.at("a").requests_per_minute, 5u);
    BOOST_CHECK_EQUAL(gateway.credentials.at("a").applications.size(), 1u);

    BOOST_CHECK_THROW(camo::config_parse::make_provider(std::string("https://a\0b", 11), ""),
                      std::runtime_error);
    BOOST_CHECK_THROW(camo::config_parse::make_provider("not a url", ""), std::runtime_error);
    BOOST_CHECK_THROW(camo::config_parse::make_provider("https://example.com/?x=1", ""),
                      std::runtime_error);
    BOOST_CHECK_THROW(camo::config_parse::make_provider("https://example.com/#frag", ""),
                      std::runtime_error);
    BOOST_CHECK_THROW(camo::config_parse::make_provider("http://example.com", ""),
                      std::runtime_error);
    BOOST_CHECK_THROW(camo::config_parse::make_provider("https://example.com", "bad key"),
                      std::runtime_error);
    auto loopback = camo::config_parse::make_provider("http://127.0.0.1:9000///", "key");
    BOOST_CHECK_EQUAL(loopback.upstream_url, "http://127.0.0.1:9000");
    auto https = camo::config_parse::make_provider("https://example.com/v1/", "");
    BOOST_CHECK_EQUAL(https.base_url, "https://example.com/v1");

    BOOST_CHECK_THROW(camo::config_parse::parse_provider(Json::array()), std::runtime_error);
    BOOST_CHECK_THROW(camo::config_parse::parse_provider(Json{{"base_url", 1}}), std::runtime_error);
    BOOST_CHECK_THROW(camo::config_parse::parse_provider(
                          Json{{"base_url", "https://example.com"}, {"extra", 1}}), std::runtime_error);
    BOOST_CHECK_THROW(camo::config_parse::parse_provider(
                          Json{{"base_url", "https://example.com"}, {"api_key_env", "bad-name"}}),
                      std::runtime_error);
    BOOST_CHECK_THROW(camo::config_parse::parse_provider(
                          Json{{"base_url", "https://example.com"}, {"api_key_env", "CAMOAI_COV_MISSING_P"}}),
                      std::runtime_error);
    BOOST_CHECK_THROW(camo::config_parse::parse_provider(
                          Json{{"base_url", "https://example.com"}, {"auth", "bogus"}}), std::runtime_error);
    auto provider = camo::config_parse::parse_provider(
        Json{{"base_url", "https://example.com"}, {"api_key_env", "CAMOAI_COV_PROVIDER_KEY"},
             {"auth", "x-api-key"}});
    BOOST_CHECK_EQUAL(provider.api_key, "providertoken");
    BOOST_CHECK_EQUAL(provider.auth, "x-api-key");
    provider = camo::config_parse::parse_provider(
        Json{{"base_url", "http://127.0.0.1:8000"}, {"auth", "bearer"}});
    BOOST_CHECK_EQUAL(provider.auth, "bearer");
    provider = camo::config_parse::parse_provider(Json{{"base_url", "https://example.com"}});
    BOOST_CHECK_EQUAL(provider.auth, "auto");

    BOOST_CHECK(!config_issue(Json::array()).empty());
    BOOST_CHECK(config_issue(Json{{"bogus", 1}}).find("Unknown configuration field") != std::string::npos);
    BOOST_CHECK(config_issue(Json{{"server", "bad"}}).find("server:") != std::string::npos);
    BOOST_CHECK(config_issue(Json{{"management", "bad"}}).find("management:") != std::string::npos);
    BOOST_CHECK(config_issue(Json{{"management", {{"dashboard", "yes"}}}})
                    .find("Invalid setting value type") != std::string::npos);
    BOOST_CHECK(config_issue(Json{{"privacy", "bad"}}).find("privacy:") != std::string::npos);
    BOOST_CHECK(config_issue(Json{{"gateway", "bad"}}).find("gateway:") != std::string::npos);
    BOOST_CHECK(config_issue(Json{{"credentials", 5}}).find("credentials:") != std::string::npos);
    BOOST_CHECK(config_issue(Json{{"json_context", 5}}).find("json_context:") != std::string::npos);
    BOOST_CHECK(config_issue(Json{{"providers", Json::object()}})
                    .find("Expected named providers") != std::string::npos);
    BOOST_CHECK(config_issue(Json{{"providers", {{"bad name", Json{{"base_url", "https://e.com"}}}}}})
                    .find("Invalid provider name") != std::string::npos);
    BOOST_CHECK(config_issue(Json{{"providers", {{"p", Json{{"base_url", "http://example.com"}}}}},
                                  {"default_provider", "p"}})
                    .find("providers.p:") != std::string::npos);
    BOOST_CHECK(config_issue(Json{{"providers", {{"p", Json{{"base_url", "https://e.com"}}}}},
                                  {"default_provider", 5}})
                    .find("default_provider must be a string") != std::string::npos);
    BOOST_CHECK(config_issue(Json{{"providers", {{"p", Json{{"base_url", "https://e.com"}}}}},
                                  {"default_provider", "missing"}})
                    .find("Set default_provider") != std::string::npos);
    BOOST_CHECK(config_issue(Json{{"default_provider", 5}})
                    .find("default_provider must be a string") != std::string::npos);
    BOOST_CHECK(config_issue(Json{{"default_provider", "p"}})
                    .find("default_provider requires providers") != std::string::npos);
    for (const char* alias : {"fallback_provider", "responses", "messages", "gemini"}) {
        BOOST_CHECK(config_issue(Json{{alias, 5}}).find(std::string(alias) + " must be a string") !=
                    std::string::npos);
        BOOST_CHECK(config_issue(Json{{alias, "p"}}).find(std::string(alias) + " requires providers") !=
                    std::string::npos);
        BOOST_CHECK(config_issue(Json{{"providers", {{"p", {{"base_url", "https://e.com"}}}}},
                                      {alias, "missing"}})
                        .find(std::string("Set ") + alias) != std::string::npos);
    }
    BOOST_CHECK(config_issue(Json{{"sensitive_provider", 5}})
                    .find("sensitive_provider must be a string") != std::string::npos);
    BOOST_CHECK(config_issue(Json{{"sensitive_provider", "p"}})
                    .find("sensitive_provider requires providers") != std::string::npos);
    BOOST_CHECK(config_issue(Json{{"providers", {{"p", {{"base_url", "https://e.com"}}}}},
                                  {"sensitive_provider", "missing"}})
                    .find("Set sensitive_provider") != std::string::npos);
    BOOST_CHECK(config_issue(Json{{"sensitive_mode", "bad"}})
                    .find("sensitive_mode must be mask or route") != std::string::npos);
    BOOST_CHECK(config_issue(Json{{"sensitive_mode", "route"}})
                    .find("sensitive_mode requires sensitive_provider") != std::string::npos);
    BOOST_CHECK(config_issue(Json{{"enforcement", "bad"}})
                    .find("enforcement:") != std::string::npos);
    BOOST_CHECK(config_issue(Json{{"codex_models", Json::object()}})
                    .find("Expected an array") != std::string::npos);
    BOOST_CHECK(config_issue(Json{{"codex_models", Json::array({Json{{"slug", 1}}, Json::object()})}})
                    .find("Each Codex model needs a slug") != std::string::npos);
    BOOST_CHECK(config_issue(Json{{"gateway", {{"credentials", {{"a", {{"api_key_env", "CAMOAI_COV_GW_KEY"},
                                                                           {"projects", {"proj"}},
                                                                           {"applications", {"app"}}}}}}}}})
                    .find("Unknown gateway project scope") != std::string::npos);
    BOOST_CHECK(config_issue(Json{{"allowlist", {{"custom", {{"missing", {"x"}}}}}}})
                    .find("Unknown allowlisted custom rule") != std::string::npos);
    const Json valid = {
        {"providers", {{"p", {{"base_url", "https://example.com"}}}}},
        {"default_provider", "p"},
        {"fallback_provider", "p"}, {"responses", "p"}, {"messages", "p"}, {"gemini", "p"},
        {"sensitive_provider", "p"}, {"sensitive_mode", "mask"},
        {"enforcement", "enforce"}, {"codex_models", Json::array({Json{{"slug", "m"}}})},
        {"patterns", {{"customer", "CUST-[0-9]+"}}},
        {"allowlist", {{"custom", {{"customer", {"CUST-000000"}}}}}},
        {"project_rules", {{"proj", {{"rule", {{"literal", "Alpha"}}}}}}},
        {"application_rules", {{"app", {{"rule", {{"literal", "Beta"}}}}}}},
        {"gateway", {{"credentials", {{"a", {{"api_key_env", "CAMOAI_COV_GW_KEY"},
                                             {"projects", {"proj"}}, {"applications", {"app"}}}}}}}}
    };
    BOOST_CHECK(config_issue(valid).empty());
    for (const char* strategy : {"serial", "lpt", "adaptive"}) {
        Json with_strategy = valid;
        with_strategy["parallelism"] = Json{{"parallel_strategy", strategy}};
        BOOST_CHECK(config_issue(with_strategy).empty());
    }
}

BOOST_AUTO_TEST_CASE(config_from_env_sections_overrides_and_errors) {
    EnvGuard env;
    for (const char* name : {"CAMOAI_CONFIG", "CAMOAI_PORT", "CAMOAI_HOST", "CAMOAI_UPSTREAM",
                             "CAMOAI_API_KEY", "OPENAI_API_KEY", "CAMOAI_ADMIN_KEY",
                             "CAMOAI_COV_GW", "CAMOAI_COV_PSEUDO", "CAMOAI_COV_P2", "XDG_STATE_HOME"}) {
        env.save(name);
    }
    TempDir temp;
    env.set("XDG_STATE_HOME", (temp.path / "state").string());
    const auto log_file = (temp.path / "events").string();
    write_private_file(log_file, "");
    env.set("CAMOAI_ADMIN_KEY", "admintoken");
    env.set("CAMOAI_COV_GW", "gatewaytoken");
    env.set("CAMOAI_COV_PSEUDO", std::string(64, 'a'));
    env.set("CAMOAI_COV_P2", "providertwo");

    Json full = {
        {"server", {{"port", 1234}, {"workers", 2}, {"max_connections", 8},
                    {"stream_workers", 1}, {"max_concurrent_requests", 2},
                    {"upstream_timeout_seconds", 10}, {"connect_timeout_seconds", 5},
                    {"client_timeout_seconds", 30}, {"max_header_bytes", 4096},
                    {"max_request_bytes", 8192}, {"max_response_bytes", 8192},
                    {"max_sse_event_bytes", 8192}, {"host", "0.0.0.0"},
                    {"keep_alive_timeout_seconds", 42}, {"keep_alive_max_requests", 7},
                    {"upstream_max_attempts", 6}, {"upstream_retry_backoff_ms", 25},
                    {"shutdown_grace_seconds", 12}, {"overload_retry_after_seconds", 9}}},
        {"management", {{"enabled", true}, {"dashboard", true}, {"buffer_size", 100},
                        {"retention_minutes", 10}, {"max_streams", 2}, {"log_queue", 10},
                        {"log_bytes", 2048}, {"log_retention", 2}, {"log_console", false},
                        {"log_file", log_file}, {"logs", false}, {"audit", false},
                        {"include_timings", false}, {"include_detection_counts", false},
                        {"level", "warn"}}},
        {"gateway", {{"credentials", {{"gw", {{"api_key_env", "CAMOAI_COV_GW"},
                                             {"projects", {"proj"}},
                                             {"applications", {"app"}},
                                             {"requests_per_minute", 5},
                                             {"max_concurrent_requests", 2}}}}}}},
        {"codex_models", Json::array({Json{{"slug", "m1"}}})},
        {"providers", {
            {"p1", {{"base_url", "https://example.com/v1"}}},
            {"p2", {{"base_url", "https://two.example.com"}, {"api_key_env", "CAMOAI_COV_P2"},
                    {"auth", "x-api-key"}}}}},
        {"default_provider", "p1"},
        {"sensitive_provider", "p2"},
        {"sensitive_mode", "route"},
        {"enforcement", "shadow"},
        {"responses", "p1"}, {"messages", "p2"}, {"gemini", "p2"},
        {"pseudonyms", {{"key_env", "CAMOAI_COV_PSEUDO"}}},
        {"restore", {{"text", false}, {"arguments", true}, {"tools", {{"t", true}}},
                     {"fields", {{"t", {{"f", false}}}}}}},
        {"privacy", {{"unknown_fields", "reject"}, {"profile", "strict"}, {"media", "strip"},
                     {"repeated_mentions", true},
                     {"ocr", {{"command", {"ocr", "{input}"}}, {"timeout_ms", 500},
                              {"max_output_bytes", 1000}}}}},
        {"credentials", {{"fields", {"api_key"}}}},
        {"json_context", {{"enabled", true}}},
        {"discovery", {{"enabled", true}}},
        {"parallelism", {{"parallel_strategy", "lpt"}}},
        {"cache", Json::object()},
        {"project_rules", {{"proj", {{"rule", {{"literal", "Alpha"}}}}}}},
        {"provider_rules", {{"p1", {{"rule", {{"literal", "Beta"}}}}},
                            {"p2", {{"rule", {{"literal", "Gamma"}}}}}}},
        {"application_rules", {{"app", {{"rule", {{"literal", "Delta"}}}}}}},
        {"mcp_servers", {{"m1", {{"base_url", "http://127.0.0.1:1234"}}}}},
        {"jobs", {{"enabled", true}, {"ttl_seconds", 10}, {"capacity", 5}}},
        {"notifications", {{"enabled", true}, {"target", "syslog"}, {"interval_seconds", 30}}},
        {"encoded", {{"enabled", true}, {"max_depth", 2}, {"max_decoded_bytes", 1000}}},
        {"patterns", {{"customer", "CUST-[0-9]+"}}},
        {"allowlist", {{"custom", {{"customer", {"CUST-000000"}}}}}}
    };
    env.set("CAMOAI_CONFIG", temp.file("full.json", full));
    auto config = camo::config_from_env();
    BOOST_CHECK_EQUAL(config.server.port, 1234);
    BOOST_CHECK_EQUAL(config.server.listen_address, "0.0.0.0");
    BOOST_CHECK_EQUAL(config.server.keep_alive_timeout.count(), 42);
    BOOST_CHECK_EQUAL(config.server.keep_alive_max_requests, 7u);
    BOOST_CHECK_EQUAL(config.server.upstream_max_attempts, 6u);
    BOOST_CHECK_EQUAL(config.server.upstream_retry_backoff_ms, 25u);
    BOOST_CHECK_EQUAL(config.server.shutdown_grace_seconds, 12u);
    BOOST_CHECK_EQUAL(config.server.overload_retry_after_seconds, 9u);
    BOOST_CHECK(config.routes.contains("/v1/chat/completions"));
    BOOST_CHECK(config.routes.contains("/v1/responses"));
    BOOST_CHECK(config.routes.contains("/v1/responses/compact"));
    BOOST_CHECK(config.routes.contains("/v1/messages"));
    BOOST_CHECK(config.routes.contains("/v1beta/models"));
    BOOST_CHECK(config.routes.contains("/mcp/m1"));
    BOOST_CHECK(config.sensitive_routes.contains("/v1/chat/completions"));
    BOOST_CHECK(config.routes.at("/v1/chat/completions").rules.size() == 1u);
    BOOST_CHECK(config.sensitive_routes.at("/v1/responses").rules.size() == 1u);
    BOOST_CHECK(config.jobs != nullptr);
    BOOST_CHECK(config.observation != nullptr);
    BOOST_CHECK(config.gateway_auth != nullptr);
    BOOST_CHECK(config.management.warnings_only);
    BOOST_CHECK(config.pseudonym_key.has_value());
    BOOST_CHECK(config.enforcement == camo::Enforcement::shadow);
    BOOST_CHECK(config.sensitive_mode == camo::SensitiveMode::route);
    BOOST_CHECK(config.detection.workers != nullptr);
    BOOST_CHECK(config.detection.workers->parallel_strategy() == camo::ParallelStrategy::lpt);
    full["parallelism"]["parallel_strategy"] = "adaptive";
    env.set("CAMOAI_CONFIG", temp.file("adaptive.json", full));
    auto adaptive_config = camo::config_from_env();
    BOOST_REQUIRE(adaptive_config.detection.workers != nullptr);
    BOOST_CHECK(adaptive_config.detection.workers->parallel_strategy() ==
                camo::ParallelStrategy::adaptive);
    BOOST_REQUIRE(!adaptive_config.detection.patterns.empty());
    BOOST_REQUIRE(adaptive_config.detection.patterns.front().adaptive_scheduler != nullptr);
    {
        auto scheduler = adaptive_config.detection.patterns.front().adaptive_scheduler;
        auto weights = scheduler->weights();
        BOOST_REQUIRE(weights);
        std::string custom_detector;
        std::string custom_shard;
        for (const auto& shard : scheduler->shard_layout()) {
            if (shard.key.starts_with("task:custom:customer:")) custom_shard = shard.key;
            for (const auto& id : shard.detectors)
                if (id.starts_with("custom:customer:")) custom_detector = id;
        }
        BOOST_REQUIRE(!custom_detector.empty());
        BOOST_REQUIRE(!custom_shard.empty());
        weights->inject_weight("builtin:email", 4321.0, 9);
        weights->inject_weight(custom_detector, 777.0, 5);
        weights->record_shard_ns(custom_shard, 900.0);
        weights->record_shard_ns(custom_shard, 900.0);
        weights->record_shard_ns(custom_shard, 900.0);
        BOOST_CHECK_GT(weights->shard_ema(custom_shard), 0.0);

        auto reloaded = camo::config_from_env(nullptr, false, true, weights);
        BOOST_REQUIRE(!reloaded.detection.patterns.empty());
        auto reloaded_scheduler = reloaded.detection.patterns.front().adaptive_scheduler;
        BOOST_REQUIRE(reloaded_scheduler);
        BOOST_CHECK(reloaded_scheduler->weights() != weights);
        BOOST_CHECK_EQUAL(reloaded_scheduler->weights()->sample_count("builtin:email"), 9u);
        BOOST_CHECK_CLOSE(reloaded_scheduler->weights()->effective_weight("builtin:email", 1.0),
                          4321.0, 0.001);
        BOOST_CHECK_CLOSE(reloaded_scheduler->effective_detector_cost("builtin:email"),
                          4321.0, 0.001);
        BOOST_CHECK_EQUAL(reloaded_scheduler->weights()->sample_count(custom_detector), 5u);
        BOOST_CHECK_CLOSE(reloaded_scheduler->weights()->shard_ema(custom_shard), 900.0, 0.001);

        // Reloading a changed custom rule replaces its detector identity and
        // drops stale EMA state for the old detector/shard.
        Json changed = full;
        changed["patterns"]["customer"] = "CUST2-[0-9]+";
        env.set("CAMOAI_CONFIG", temp.file("adaptive-changed.json", changed));
        auto changed_config = camo::config_from_env(nullptr, false, true, weights);
        BOOST_REQUIRE(!changed_config.detection.patterns.empty());
        auto changed_scheduler = changed_config.detection.patterns.front().adaptive_scheduler;
        BOOST_REQUIRE(changed_scheduler);
        std::string changed_detector;
        std::string changed_shard;
        for (const auto& shard : changed_scheduler->shard_layout()) {
            for (const auto& id : shard.detectors)
                if (id.starts_with("custom:customer:")) changed_detector = id;
            if (shard.key.starts_with("task:custom:customer:")) changed_shard = shard.key;
        }
        BOOST_REQUIRE(!changed_detector.empty());
        BOOST_CHECK_NE(changed_detector, custom_detector);
        BOOST_CHECK(changed_shard != custom_shard);
        BOOST_CHECK_EQUAL(changed_scheduler->weights()->sample_count(custom_detector), 0u);
        BOOST_CHECK_EQUAL(changed_scheduler->weights()->shard_ema(custom_shard), 0.0);
        BOOST_CHECK_EQUAL(changed_scheduler->weights()->sample_count(changed_detector), 0u);
        BOOST_CHECK_EQUAL(changed_scheduler->weights()->shard_ema(changed_shard), 0.0);
        BOOST_CHECK_EQUAL(changed_scheduler->weights()->sample_count("builtin:email"), 9u);
        // The source weights stay untouched so transactional reloads never
        // mutate the live configuration on failure.
        BOOST_CHECK_EQUAL(weights->sample_count(custom_detector), 5u);
        BOOST_CHECK_GT(weights->shard_ema(custom_shard), 0.0);

        // Changing the action changes the detector identity as well: stale EMA
        // for the old mask detector must not leak into the redact detector.
        Json action_changed = full;
        action_changed["patterns"]["customer"] =
            Json{{"regex", "CUST2-[0-9]+"}, {"action", "redact"}};
        action_changed["allowlist"] = Json::object();
        env.set("CAMOAI_CONFIG", temp.file("adaptive-action.json", action_changed));
        auto action_config = camo::config_from_env(nullptr, false, true,
                                                   changed_scheduler->weights());
        BOOST_REQUIRE(!action_config.detection.patterns.empty());
        auto action_scheduler = action_config.detection.patterns.front().adaptive_scheduler;
        BOOST_REQUIRE(action_scheduler);
        std::string action_detector;
        bool action_is_redact = false;
        for (const auto& shard : action_scheduler->shard_layout())
            for (const auto& id : shard.detectors)
                if (id.starts_with("custom:customer:")) {
                    action_detector = id;
                    action_is_redact = shard.action == camo::PatternAction::redact;
                }
        BOOST_REQUIRE(!action_detector.empty());
        BOOST_CHECK(action_is_redact);
        BOOST_CHECK_NE(action_detector, changed_detector);
        BOOST_CHECK_EQUAL(action_scheduler->weights()->sample_count(changed_detector), 0u);
        BOOST_CHECK_EQUAL(action_scheduler->weights()->sample_count(action_detector), 0u);
        BOOST_CHECK_EQUAL(action_scheduler->weights()->sample_count("builtin:email"), 9u);

        // Allowlist changes keep the detector identity, so measured weights
        // survive the reload while the new exception list takes effect.
        Json allow_changed = full;
        allow_changed["allowlist"]["custom"]["customer"] = Json::array({"CUST2-000000"});
        env.set("CAMOAI_CONFIG", temp.file("adaptive-allow.json", allow_changed));
        auto allow_config = camo::config_from_env(nullptr, false, true, weights);
        BOOST_REQUIRE(!allow_config.detection.patterns.empty());
        auto allow_scheduler = allow_config.detection.patterns.front().adaptive_scheduler;
        BOOST_REQUIRE(allow_scheduler);
        std::string allow_detector;
        for (const auto& shard : allow_scheduler->shard_layout())
            for (const auto& id : shard.detectors)
                if (id.starts_with("custom:customer:")) allow_detector = id;
        BOOST_CHECK_EQUAL(allow_detector, custom_detector);
        BOOST_CHECK_EQUAL(allow_scheduler->weights()->sample_count(custom_detector), 5u);
        BOOST_CHECK_CLOSE(allow_scheduler->weights()->shard_ema(custom_shard), 900.0, 0.001);

        // Reloads clone weights transactionally while live scans keep using the
        // previous immutable snapshot.
        auto reload_weights = changed_scheduler->weights();
        camo::Masking live(adaptive_config.detection);
        std::atomic<bool> stop_scans{false};
        std::atomic<bool> scan_ok{true};
        std::thread scanner([&] {
            while (!stop_scans.load(std::memory_order_relaxed)) {
                const auto masked = live.mask("name@example.org CUST-12");
                if (masked.find("name@example.org") != std::string::npos ||
                    masked.find("CUST-12") != std::string::npos)
                    scan_ok = false;
            }
        });
        for (int i = 0; i < 20; ++i) {
            env.set("CAMOAI_CONFIG", temp.file(i % 2 == 0 ? "adaptive.json" : "adaptive-changed.json",
                                               i % 2 == 0 ? full : changed));
            auto cfg = camo::config_from_env(nullptr, false, true, reload_weights);
            BOOST_REQUIRE(!cfg.detection.patterns.empty());
        }
        stop_scans = true;
        scanner.join();
        BOOST_CHECK(scan_ok.load());
        env.set("CAMOAI_CONFIG", temp.file("adaptive.json", full));

        Json removed = full;
        removed.erase("patterns");
        removed["allowlist"] = Json::object();
        env.set("CAMOAI_CONFIG", temp.file("adaptive-removed.json", removed));
        auto removed_config = camo::config_from_env(nullptr, false, true,
                                                    changed_scheduler->weights());
        BOOST_REQUIRE(!removed_config.detection.patterns.empty());
        auto removed_scheduler = removed_config.detection.patterns.front().adaptive_scheduler;
        BOOST_REQUIRE(removed_scheduler);
        BOOST_CHECK_EQUAL(removed_scheduler->weights()->sample_count(changed_detector), 0u);
        BOOST_CHECK_EQUAL(removed_scheduler->weights()->shard_ema(changed_shard), 0.0);
        BOOST_CHECK_EQUAL(removed_scheduler->weights()->sample_count("builtin:email"), 9u);
        env.set("CAMOAI_CONFIG", temp.file("adaptive.json", full));
    }
    BOOST_CHECK_EQUAL(config.applications.at("app").size(), 1u);
    BOOST_CHECK_EQUAL(config.projects.at("proj").size(), 1u);
    {
        camo::Masking masking(config.detection);
        BOOST_CHECK(masking.decode_depth == 2u);
    }

    auto preview = camo::config_preview(config);
    BOOST_CHECK_EQUAL(preview.at("server").at("host"), "0.0.0.0");
    BOOST_CHECK_EQUAL(preview.at("server").at("listen_address"), "0.0.0.0");
    BOOST_CHECK_EQUAL(preview.at("server").at("keep_alive_timeout_seconds"), 42);
    BOOST_CHECK_EQUAL(preview.at("server").at("keep_alive_max_requests"), 7);
    BOOST_CHECK_EQUAL(preview.at("server").at("upstream_max_attempts"), 6);
    BOOST_CHECK_EQUAL(preview.at("server").at("upstream_retry_backoff_ms"), 25);
    BOOST_CHECK_EQUAL(preview.at("server").at("shutdown_grace_seconds"), 12);
    BOOST_CHECK_EQUAL(preview.at("server").at("overload_retry_after_seconds"), 9);
    BOOST_CHECK_EQUAL(preview.at("enforcement"), "shadow");
    BOOST_CHECK_EQUAL(preview.at("sensitive_mode"), "route");
    BOOST_CHECK(preview.at("pseudonyms").at("key_configured").get<bool>());
    BOOST_CHECK_EQUAL(preview.at("applications").size(), 1u);
    BOOST_CHECK_EQUAL(preview.at("projects").size(), 1u);
    BOOST_CHECK_EQUAL(preview.at("detection").at("privacy").at("media"), "strip");
    BOOST_CHECK_EQUAL(preview.at("detection").at("privacy").at("unknown_fields"), "reject");
    BOOST_CHECK_EQUAL(preview.at("gateway").at("credentials").size(), 1u);
    bool saw_compact = false;
    bool saw_models = false;
    bool saw_mcp = false;
    bool saw_gemini = false;
    for (const auto& route : preview.at("routes")) {
        if (route.at("operation") == "compact") saw_compact = true;
        if (route.at("operation") == "models") saw_models = true;
        if (route.at("api") == "mcp") saw_mcp = true;
        if (route.at("api") == "gemini") saw_gemini = true;
    }
    BOOST_CHECK(saw_compact);
    BOOST_CHECK(saw_models);
    BOOST_CHECK(saw_mcp);
    BOOST_CHECK(saw_gemini);

    Json fallback = {
        {"providers", {{"p1", {{"base_url", "https://example.com"}}}}},
        {"default_provider", "p1"},
        {"fallback_provider", "p1"},
        {"sensitive_provider", "p1"},
        {"enforcement", "passthrough"}
    };
    env.set("CAMOAI_CONFIG", temp.file("fallback.json", fallback));
    auto fallback_config = camo::config_from_env();
    BOOST_CHECK(fallback_config.routes.contains("/v1/responses"));
    BOOST_CHECK(fallback_config.routes.contains("/v1/messages"));
    BOOST_CHECK(fallback_config.sensitive_routes.at("/v1/messages").rules.empty());
    auto fallback_preview = camo::config_preview(fallback_config);
    BOOST_CHECK_EQUAL(fallback_preview.at("enforcement"), "passthrough");
    BOOST_CHECK_EQUAL(fallback_preview.at("sensitive_mode"), "mask");
    BOOST_CHECK(fallback_preview.at("applications").is_array());
    BOOST_CHECK(fallback_preview.at("projects").is_array());

    env.unset("CAMOAI_CONFIG");
    env.set("CAMOAI_UPSTREAM", "http://127.0.0.1:9000/");
    env.set("CAMOAI_API_KEY", "envtoken");
    env.set("CAMOAI_PORT", "8080");
    env.set("CAMOAI_HOST", "127.0.0.2");
    auto minimal = camo::config_from_env(nullptr, true);
    BOOST_CHECK_EQUAL(minimal.server.port, 8080);
    BOOST_CHECK_EQUAL(minimal.server.listen_address, "127.0.0.2");
    BOOST_CHECK_EQUAL(minimal.routes.at("/v1/chat/completions").upstream_url,
                      "http://127.0.0.1:9000/chat/completions");
    auto minimal_preview = camo::config_preview(minimal);
    BOOST_CHECK_EQUAL(minimal_preview.at("enforcement"), "enforce");
    BOOST_CHECK_EQUAL(minimal_preview.at("detection").at("privacy").at("media"), "inspect");
    BOOST_CHECK_EQUAL(minimal_preview.at("detection").at("privacy").at("unknown_fields"), "inspect");

    auto changes = camo::restart_required_changes(config.server, config.management,
                                                  config.parallelism, config.pseudonym_key, config);
    BOOST_CHECK(changes.empty());
    auto changed_server = config.server;
    changed_server.port = 1;
    auto server_changes = camo::restart_required_changes(changed_server, config.management,
                                                         config.parallelism, config.pseudonym_key, config);
    BOOST_CHECK_EQUAL(server_changes.size(), 1u);
    BOOST_CHECK_EQUAL(server_changes.front(), "server");
    std::vector<std::function<void(camo::ServerSettings&)>> server_modifiers{
        [](camo::ServerSettings& s) { s.listen_address = "127.0.0.1"; },
        [](camo::ServerSettings& s) { s.keep_alive_timeout = std::chrono::seconds(1); },
        [](camo::ServerSettings& s) { s.keep_alive_max_requests = 1; },
        [](camo::ServerSettings& s) { s.upstream_max_attempts = 1; },
        [](camo::ServerSettings& s) { s.upstream_retry_backoff_ms = 1; },
        [](camo::ServerSettings& s) { s.shutdown_grace_seconds = 1; },
        [](camo::ServerSettings& s) { s.overload_retry_after_seconds = 1; }};
    for (auto& change : server_modifiers) {
        auto changed = config.server;
        change(changed);
        BOOST_CHECK_EQUAL(camo::restart_required_changes(changed, config.management,
                                                         config.parallelism, config.pseudonym_key,
                                                         config).front(), "server");
    }
    auto changed_management = config.management;
    changed_management.logs = !changed_management.logs;
    auto management_changes = camo::restart_required_changes(config.server, changed_management,
                                                             config.parallelism, config.pseudonym_key, config);
    BOOST_CHECK_EQUAL(management_changes.front(), "management");
    auto parallelism_changes = camo::restart_required_changes(config.server, config.management,
                                                              Json{{"changed", true}},
                                                              config.pseudonym_key, config);
    BOOST_CHECK_EQUAL(parallelism_changes.front(), "parallelism");
    auto strategy_changed = config.parallelism;
    strategy_changed["parallel_strategy"] = "adaptive";
    auto strategy_changes = camo::restart_required_changes(config.server, config.management,
                                                           strategy_changed,
                                                           config.pseudonym_key, config);
    BOOST_CHECK_EQUAL(strategy_changes.size(), 1u);
    BOOST_CHECK_EQUAL(strategy_changes.front(), "parallelism");
    auto pseudonym_changes = camo::restart_required_changes(config.server, config.management,
                                                            config.parallelism, std::nullopt, config);
    BOOST_CHECK_EQUAL(pseudonym_changes.front(), "pseudonyms");

    env.set("CAMOAI_PORT", "abc");
    BOOST_CHECK(config_failure([] { (void)camo::config_from_env(); })
                    .find("CAMOAI_PORT") != std::string::npos);
    env.set("CAMOAI_PORT", "70000");
    BOOST_CHECK(config_failure([] { (void)camo::config_from_env(); })
                    .find("CAMOAI_PORT") != std::string::npos);
    env.set("CAMOAI_PORT", "80x");
    BOOST_CHECK(config_failure([] { (void)camo::config_from_env(); })
                    .find("CAMOAI_PORT") != std::string::npos);
    env.unset("CAMOAI_PORT");
    env.set("CAMOAI_HOST", "999.1.1.1");
    BOOST_CHECK(config_failure([] { (void)camo::config_from_env(); })
                    .find("CAMOAI_HOST") != std::string::npos);
    env.unset("CAMOAI_HOST");

    auto defaults_config = camo::config_from_env();
    BOOST_CHECK(defaults_config.routes.contains("/v1/chat/completions"));
    env.set("CAMOAI_CONFIG", (temp.path / "missing.json").string());
    BOOST_CHECK_THROW(camo::config_from_env(), std::runtime_error);
    env.set("CAMOAI_CONFIG", temp.raw("dup.json", R"({"server":{}, "server":{}})"));
    BOOST_CHECK_THROW(camo::config_from_env(), std::invalid_argument);
    env.set("CAMOAI_CONFIG", temp.raw("scalar.json", "[]"));
    BOOST_CHECK_THROW(camo::config_from_env(), std::runtime_error);

    auto check_error = [&](const Json& settings, const std::string& expected) {
        env.set("CAMOAI_CONFIG", temp.file("error.json", settings));
        const auto message = config_failure([] { (void)camo::config_from_env(); });
        BOOST_CHECK_MESSAGE(message.find(expected) != std::string::npos,
                            "expected '" + expected + "' in '" + message + "'");
    };
    const Json provider = {{"providers", {{"p", {{"base_url", "https://example.com"}}}}},
                           {"default_provider", "p"}};
    auto with_provider = [&](Json extra) {
        Json value = provider;
        value.update(extra);
        return value;
    };
    check_error({{"secrets", 5}}, "Invalid secret source or discovery configuration");
    check_error(with_provider({{"provider_rules", {{"unknown", {{"r", {{"literal", "x"}}}}}}}}),
                "Unknown provider rule scope");
    check_error({{"restore", 5}}, "Expected restore object");
    check_error({{"restore", {{"tools", 5}}}}, "Invalid restore map");
    check_error({{"restore", {{"tools", {{"", true}}}}}}, "Empty tool name");
    check_error({{"restore", {{"fields", {{"t", 5}}}}}}, "Invalid field map");
    check_error({{"restore", {{"tools", {{"t", "bad"}}}}}}, "Invalid configuration value type");
    check_error({{"restore", {{"unknown", true}}}}, "Unknown restore setting");
    check_error({{"pseudonyms", 5}}, "Expected pseudonyms object");
    check_error({{"pseudonyms", {{"other", 1}}}}, "Unknown pseudonyms setting");
    check_error({{"pseudonyms", {{"key_env", "bad-name"}}}}, "Invalid pseudonyms.key_env");
    check_error({{"pseudonyms", {{"key_env", 5}}}}, "Invalid configuration value type");
    check_error({{"pseudonyms", {{"key_file", "relative.key"}}}},
                "Expected absolute pseudonyms.key_file path");
    check_error({{"pseudonyms", {{"key_env", "CAMOAI_COV_PSEUDO"}, {"key_file", "/tmp/x"}}}},
                "Set only one of pseudonyms.key_env or pseudonyms.key_file");
    check_error({{"pseudonyms", {{"enabled", false}, {"key_env", "CAMOAI_COV_PSEUDO"}}}},
                "pseudonyms.enabled=false cannot be combined");
    check_error({{"pseudonyms", {{"enabled", false}, {"key_file", "/tmp/x"}}}},
                "pseudonyms.enabled=false cannot be combined");
    env.set("CAMOAI_COV_PSEUDO", "short");
    check_error({{"pseudonyms", {{"key_env", "CAMOAI_COV_PSEUDO"}}}},
                "Expected a 64-digit hex pseudonym key");
    env.set("CAMOAI_COV_PSEUDO", std::string(64, 'z'));
    check_error({{"pseudonyms", {{"key_env", "CAMOAI_COV_PSEUDO"}}}}, "Invalid hex pseudonym key");
    check_error({{"mcp_servers", 5}}, "Expected MCP server map");
    check_error({{"mcp_servers", {{"bad name", {{"base_url", "https://example.com"}}}}}},
                "Invalid MCP name");
    check_error({{"providers", {{"mcp_m1", {{"base_url", "https://example.com"}}}}},
                 {"default_provider", "mcp_m1"},
                 {"mcp_servers", {{"m1", {{"base_url", "https://example.com"}}}}}},
                "MCP provider name collision");
    Json jobs_config = with_provider({{"jobs", {{"enabled", true}}}});
    check_error(jobs_config, "Jobs require Responses routing");
    check_error(with_provider({{"notifications", {{"extra", true}}}}),
                "Invalid notifications configuration");
    check_error(with_provider({{"notifications", {{"target", "file"}}}}),
                "Invalid notifications configuration");
    check_error(with_provider({{"notifications", {{"interval_seconds", 0}}}}),
                "Invalid notifications configuration");
    check_error({{"discovery", {{"enabled", true}}}}, "Discovery requires management authentication");
    check_error({{"parallelism", {{"parallel_strategy", "random"}}}}, "parallel_strategy");
    check_error({{"parallelism", {{"parallel_strategy", 1}}}}, "parallel_strategy");
    check_error({{"encoded", 5}}, "Invalid configuration value type");
    check_error({{"encoded", {{"max_depth", 0}}}}, "Invalid decoding limits");
    check_error({{"encoded", {{"enabled", false}, {"extra", true}}}}, "Unknown encoded option");
    check_error({{"project_rules", 5}}, "Expected a rule map");
    check_error({{"project_rules", {{"bad name", {{"r", {{"literal", "x"}}}}}}}},
                "Invalid rule scope");
    check_error({{"project_rules", {{"proj", Json::object()}}}},
                "Expected additional named rules");
    env.set("CAMOAI_COV_GW", "admintoken");
    check_error(with_provider({{"management", {{"enabled", true}}},
                               {"gateway", {{"credentials", {{"gw", {{"api_key_env", "CAMOAI_COV_GW"}}}}}}}}),
                "Gateway credential must differ from management key");
    env.set("CAMOAI_COV_GW", "othertoken");
    env.set("CAMOAI_COV_GW_PREV", "admintoken");
    check_error(with_provider({{"management", {{"enabled", true}}},
                               {"gateway", {{"credentials", {{"gw", {{"api_key_env", "CAMOAI_COV_GW"},
                                                                     {"previous_api_key_env", "CAMOAI_COV_GW_PREV"}}}}}}}}),
                "Gateway credential must differ from management key");
}

BOOST_AUTO_TEST_CASE(editable_settings_reflect_validated_env_overrides) {
    EnvGuard env;
    for (const char* name : {"CAMOAI_CONFIG", "CAMOAI_PORT", "CAMOAI_HOST", "CAMOAI_UPSTREAM",
                             "CAMOAI_API_KEY", "CAMOAI_ADMIN_KEY", "XDG_STATE_HOME"}) {
        env.save(name);
    }
    TempDir temp;
    env.set("XDG_STATE_HOME", (temp.path / "state").string());
    env.set("CAMOAI_UPSTREAM", "http://127.0.0.1:9000/");
    env.set("CAMOAI_API_KEY", "synthetic-upstream-key");
    env.set("CAMOAI_CONFIG", temp.file("settings.json", Json{
        {"disabled", {"aws"}},
        {"server", {{"host", "0.0.0.0"}, {"port", 8080}}}
    }));
    env.set("CAMOAI_PORT", "0");
    env.set("CAMOAI_HOST", "127.0.0.2");
    const auto running = camo::config_from_env();
    const auto settings = camo::editable_settings(running);
    BOOST_CHECK_EQUAL(settings.at("values").at("server.host"), "127.0.0.2");
    BOOST_CHECK_EQUAL(settings.at("values").at("server.port"), 0);
    BOOST_CHECK(settings.at("restart_required").empty());

    env.set("CAMOAI_PORT", "70000");
    BOOST_CHECK_THROW(camo::editable_settings(running), camo::ConfigErrors);
    env.set("CAMOAI_PORT", "0");
    env.set("CAMOAI_HOST", "999.1.1.1");
    BOOST_CHECK_THROW(camo::editable_settings(running), camo::ConfigErrors);
}

BOOST_AUTO_TEST_CASE(config_pseudonym_defaults_and_key_files) {
    EnvGuard env;
    for (const char* name : {"CAMOAI_CONFIG", "XDG_STATE_HOME", "HOME"}) env.save(name);
    TempDir temp;
    env.set("XDG_STATE_HOME", (temp.path / "xdg").string());
    env.set("HOME", (temp.path / "home").string());
    BOOST_CHECK_EQUAL(camo::default_pseudonym_key_path(), (temp.path / "xdg" / "camoai" / "pseudonym.key").string());
    env.unset("XDG_STATE_HOME");
    BOOST_CHECK_EQUAL(camo::default_pseudonym_key_path(),
                      (temp.path / "home" / ".local" / "state" / "camoai" / "pseudonym.key").string());
    env.set("HOME", "/nonexistent");
    BOOST_CHECK_EQUAL(camo::default_pseudonym_key_path(), "/var/lib/camoai/pseudonym.key");
    env.unset("HOME");
    BOOST_CHECK_EQUAL(camo::default_pseudonym_key_path(), "/var/lib/camoai/pseudonym.key");
    env.set("HOME", (temp.path / "home").string());
    const auto state = temp.path / "state";
    env.set("XDG_STATE_HOME", state.string());
    const auto provider = Json{{"providers", {{"p", {{"base_url", "https://example.com"}}}}},
                               {"default_provider", "p"}};

    env.set("CAMOAI_CONFIG", temp.file("default.json", provider));
    auto first = camo::config_from_env();
    BOOST_REQUIRE(first.pseudonym_key.has_value());
    const auto default_key = state / "camoai" / "pseudonym.key";
    BOOST_CHECK(std::filesystem::exists(default_key));
    struct stat metadata {};
    BOOST_REQUIRE_EQUAL(::stat(default_key.c_str(), &metadata), 0);
    BOOST_CHECK_EQUAL(metadata.st_mode & 0777, 0600);
    BOOST_REQUIRE_EQUAL(::stat(default_key.parent_path().c_str(), &metadata), 0);
    BOOST_CHECK_EQUAL(metadata.st_mode & 0777, 0700);
    std::string key_text;
    {
        std::ifstream in(default_key);
        in >> key_text;
    }
    BOOST_CHECK_EQUAL(key_text.size(), 64u);
    BOOST_CHECK(key_text.find_first_not_of("0123456789abcdef") == std::string::npos);
    auto second = camo::config_from_env();
    BOOST_CHECK(second.pseudonym_key == first.pseudonym_key);

    const auto no_persist_state = temp.path / "nopersist";
    env.set("XDG_STATE_HOME", no_persist_state.string());
    auto ephemeral = camo::config_from_env({}, false, false);
    BOOST_CHECK(ephemeral.pseudonym_key.has_value());
    BOOST_CHECK(!std::filesystem::exists(no_persist_state / "camoai" / "pseudonym.key"));
    BOOST_CHECK(!std::filesystem::exists(no_persist_state));

    const auto explicit_path = temp.path / "keys" / "nested.key";
    Json explicit_config = provider;
    explicit_config["pseudonyms"] = {{"key_file", explicit_path.string()}};
    env.set("CAMOAI_CONFIG", temp.file("explicit.json", explicit_config));
    auto explicit_first = camo::config_from_env();
    BOOST_REQUIRE_EQUAL(::stat(explicit_path.c_str(), &metadata), 0);
    BOOST_CHECK_EQUAL(metadata.st_mode & 0777, 0600);
    auto explicit_second = camo::config_from_env();
    BOOST_CHECK(explicit_first.pseudonym_key == explicit_second.pseudonym_key);

    const auto known_path = temp.path / "known.key";
    write_private_file(known_path.string(), "  " + std::string(64, 'a') + "\n");
    Json known_config = provider;
    known_config["pseudonyms"] = {{"key_file", known_path.string()}};
    env.set("CAMOAI_CONFIG", temp.file("known.json", known_config));
    auto known = camo::config_from_env();
    BOOST_CHECK(known.pseudonym_key == camo::parse_pseudonym_key(std::string(64, 'a')));

    const auto short_path = temp.path / "short.key";
    write_private_file(short_path.string(), "short\n");
    Json short_config = provider;
    short_config["pseudonyms"] = {{"key_file", short_path.string()}};
    env.set("CAMOAI_CONFIG", temp.file("short.json", short_config));
    auto short_error = config_failure([] { (void)camo::config_from_env(); });
    BOOST_CHECK(short_error.find(short_path.string()) != std::string::npos);
    BOOST_CHECK(short_error.find("Expected a 64-digit hex pseudonym key") != std::string::npos);

    const auto invalid_hex_path = temp.path / "invalid.key";
    write_private_file(invalid_hex_path.string(), std::string(64, 'z'));
    short_config["pseudonyms"]["key_file"] = invalid_hex_path.string();
    env.set("CAMOAI_CONFIG", temp.file("invalid_hex.json", short_config));
    auto hex_error = config_failure([] { (void)camo::config_from_env(); });
    BOOST_CHECK(hex_error.find(invalid_hex_path.string()) != std::string::npos);
    BOOST_CHECK(hex_error.find("Invalid hex pseudonym key") != std::string::npos);

    const auto link_path = temp.path / "link.key";
    std::filesystem::create_symlink(known_path, link_path);
    short_config["pseudonyms"]["key_file"] = link_path.string();
    env.set("CAMOAI_CONFIG", temp.file("symlink.json", short_config));
    auto symlink_error = config_failure([] { (void)camo::config_from_env(); });
    BOOST_CHECK(symlink_error.find(link_path.string()) != std::string::npos);

    const auto directory_path = temp.path / "keydir";
    std::filesystem::create_directory(directory_path);
    short_config["pseudonyms"]["key_file"] = directory_path.string();
    env.set("CAMOAI_CONFIG", temp.file("directory.json", short_config));
    auto directory_error = config_failure([] { (void)camo::config_from_env(); });
    BOOST_CHECK(directory_error.find("not a regular file") != std::string::npos);

    Json disabled_config = provider;
    disabled_config["pseudonyms"] = {{"enabled", false}};
    env.set("CAMOAI_CONFIG", temp.file("disabled.json", disabled_config));
    auto disabled = camo::config_from_env();
    BOOST_CHECK(!disabled.pseudonym_key.has_value());
    BOOST_CHECK(!camo::config_preview(disabled).at("pseudonyms").at("key_configured").get<bool>());
}
