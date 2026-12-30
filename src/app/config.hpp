// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include "api/protocol.hpp"
#include "core/constants.hpp"
#include "core/notifications.hpp"

#include <chrono>
#include <functional>
#include <map>
#include <stdexcept>
#include <string>
#include <vector>

namespace camo {

class AdaptiveWeights;

enum class Operation { generate, count_tokens, compact, models };
enum class SensitiveMode { mask, route };
enum class Enforcement { enforce, shadow, passthrough };

struct Provider {
    std::string upstream_url;
    std::string base_url;
    std::string api_key;
    Api api = Api::chat;
    Operation operation = Operation::generate;
    std::string auth = "auto";
    std::string pseudonym_scope;
    std::string name = "default";
    Patterns rules;
    Json rule_counts;
};

struct ServerSettings {
    bool operator==(const ServerSettings&) const = default;
    unsigned short port;
    unsigned workers;
    unsigned max_connections;
    unsigned stream_workers;
    unsigned max_concurrent_requests;
    long connect_timeout_seconds;
    long upstream_timeout_seconds;
    std::chrono::seconds client_timeout;
    unsigned max_header_bytes;
    unsigned max_request_bytes;
    unsigned max_response_bytes;
    unsigned max_sse_event_bytes;
    std::string listen_address = defaults::loopback_address;
    std::chrono::seconds keep_alive_timeout = std::chrono::seconds(defaults::keep_alive_timeout_seconds);
    unsigned keep_alive_max_requests = defaults::keep_alive_max_requests;
    unsigned upstream_max_attempts = defaults::upstream_max_attempts;
    unsigned upstream_retry_backoff_ms = defaults::upstream_retry_backoff_ms;
    unsigned shutdown_grace_seconds = defaults::shutdown_grace_seconds;
    unsigned overload_retry_after_seconds = defaults::overload_retry_after_seconds;
};

struct ManagementSettings {
    bool operator==(const ManagementSettings&) const = default;
    std::string bearer;
    unsigned capacity = defaults::event_capacity;
    unsigned retention_minutes = defaults::retention_minutes;
    unsigned max_streams = defaults::stream_workers;
    bool logs = true;
    bool audit = true;
    bool timings = true;
    bool counts = true;
    bool warnings_only = false;
    bool dashboard = false;
    bool log_console = false;
    std::string log_file;
    unsigned log_queue = 1024;
    unsigned log_bytes = 10485760;
    unsigned log_retention = 3;
    Notifications notifications;
};

struct GatewayCredential {
    bool operator==(const GatewayCredential&) const = default;
    std::string api_key;
    std::string previous_api_key;
    std::vector<std::string> projects;
    std::vector<std::string> applications;
    unsigned requests_per_minute = 0;
    unsigned max_concurrent_requests = 0;
};

struct GatewaySettings {
    bool operator==(const GatewaySettings&) const = default;
    std::map<std::string, GatewayCredential> credentials;
};

struct Config {
    ServerSettings server;
    unsigned requested_port = defaults::port;
    std::map<std::string, Provider> routes;
    std::map<std::string, Provider> sensitive_routes;
    SensitiveMode sensitive_mode = SensitiveMode::mask;
    Enforcement enforcement = Enforcement::enforce;
    DetectionPolicy detection;
    std::optional<PseudonymKey> pseudonym_key;
    ManagementSettings management;
    std::map<std::string, Patterns> applications;
    Json parallelism;
    std::shared_ptr<class Observation> observation;
    std::shared_ptr<class Jobs> jobs;
    std::map<std::string, Patterns> projects;
    Json codex_models = Json::array();
    GatewaySettings gateway;
    std::shared_ptr<class GatewayAuth> gateway_auth;
};

class ConfigErrors : public std::invalid_argument {
    std::vector<std::string> issues_;
public:
    explicit ConfigErrors(std::vector<std::string> issues);
    const std::vector<std::string>& issues() const { return issues_; }
};

std::vector<std::string> restart_required_changes(const ServerSettings& requested,
                                                  const ManagementSettings& management,
                                                  const Json& parallelism,
                                                  const std::optional<PseudonymKey>& pseudonym_key,
                                                  const Config& candidate);
using ConfigReloadCallback = std::function<void()>;
Json config_preview(const Config& config);
Json editable_settings(const Config& running);
Json save_settings_updates(const Json& updates, const Config* running = nullptr,
                           const ConfigReloadCallback& reload = {});

Config config_from_env(std::shared_ptr<WorkSharing> scheduler = {},
                       std::shared_ptr<AdaptiveWeights> adaptive_weights = {});
Config config_from_env(std::shared_ptr<WorkSharing> scheduler, bool classify, bool persist_key = true,
                       std::shared_ptr<AdaptiveWeights> adaptive_weights = {});

} // namespace camo
