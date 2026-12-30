// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "app/config.hpp"
#include "app/config_parse.hpp"
#include "detection/discovery.hpp"
#include "detection/adaptive_weights.hpp"
#include "detection/observation.hpp"
#include "api/jobs.hpp"
#include "detection/detection_cache.hpp"
#include "detection/work_sharing.hpp"
#include "api/gateway.hpp"
#include "core/constants.hpp"

#include <arpa/inet.h>
#include <curl/curl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <charconv>
#include <csignal>
#include <cstdlib>
#include <fcntl.h>
#include <fstream>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <stdexcept>

namespace camo {
namespace {

using config_parse::make_provider;
using config_parse::parse_management;
using config_parse::parse_gateway;
using config_parse::parse_privacy;
using config_parse::parse_provider;
using config_parse::parse_server;

std::string env(const char* name, const char* fallback = "") {
    return config_parse::env_value(name, fallback);
}

} // namespace

Config config_from_env(std::shared_ptr<WorkSharing> scheduler,
                       std::shared_ptr<AdaptiveWeights> adaptive_weights) {
    return config_from_env(std::move(scheduler), false, true, std::move(adaptive_weights));
}

static Config build_config(Json settings, const std::string& path,
                           std::shared_ptr<WorkSharing> scheduler, bool classify, bool persist_key,
                           std::shared_ptr<AdaptiveWeights> adaptive_weights) {
    if (auto issues = config_parse::collect_issues(settings); !issues.empty())
        throw ConfigErrors(std::move(issues));
    try {
    Config config{parse_server(settings.value("server", Json::object())), {}, {}};
    settings.erase("server");
    if (settings.contains("management")) {
        config.management = parse_management(settings.at("management"));
        settings.erase("management");
    }
    if (settings.contains("gateway")) {
        config.gateway = parse_gateway(settings.at("gateway"));
        settings.erase("gateway");
    }
    if (settings.contains("codex_models")) {
        config.codex_models = settings.at("codex_models");
        if (!config.codex_models.is_array()) throw std::runtime_error("Expected a codex_models array");
        for (const auto& model : config.codex_models) {
            if (!model.is_object() || !model.contains("slug") || !model.at("slug").is_string()) {
                throw std::runtime_error("Each Codex model needs a slug");
            }
        }
        settings.erase("codex_models");
    }
    if (const char* override_port = std::getenv("CAMOAI_PORT")) {
        const std::string_view port_text(override_port);
        const auto last = port_text.data() + port_text.size();
        unsigned port = 0;
        const auto [end, error] = std::from_chars(port_text.data(), last, port);
        if (error != std::errc{} || end != last || port > 65535)
            throw std::runtime_error("CAMOAI_PORT must be between 0 and 65535");
        config.server.port = static_cast<unsigned short>(port);
    }
    if (const char* override_host = std::getenv("CAMOAI_HOST")) {
        in_addr parsed{};
        if (::inet_pton(AF_INET, override_host, &parsed) != 1) {
            throw std::runtime_error("CAMOAI_HOST must be an IPv4 address");
        }
        config.server.listen_address = override_host;
    }
    if (settings.contains("enforcement")) {
        const auto& enforcement = settings.at("enforcement");
        if (!enforcement.is_string() ||
            (enforcement != "enforce" && enforcement != "shadow" && enforcement != "passthrough"))
            throw std::runtime_error("Expected enforcement enforce, shadow or passthrough");
        config.enforcement = enforcement == "shadow" ? Enforcement::shadow
            : enforcement == "passthrough" ? Enforcement::passthrough : Enforcement::enforce;
        settings.erase("enforcement");
    }
    if (settings.contains("sensitive_mode")) {
        const auto& mode = settings.at("sensitive_mode");
        if (!mode.is_string() || (mode != "mask" && mode != "route"))
            throw std::runtime_error("Expected sensitive_mode mask or route");
        if (!settings.contains("sensitive_provider"))
            throw std::runtime_error("sensitive_mode requires sensitive_provider");
        config.sensitive_mode = mode == "route" ? SensitiveMode::route : SensitiveMode::mask;
        settings.erase("sensitive_mode");
    }
    const std::string endpoint = "/v1/chat/completions";
    std::optional<Provider> sensitive_source;
    std::set<std::string> provider_keys;
    if (settings.contains("providers")) {
        const auto& providers = settings.at("providers");
        if (!providers.is_object() || providers.empty()) throw std::runtime_error("Expected named providers");
        const auto primary = settings.value("default_provider", "");
        if (!providers.contains(primary)) throw std::runtime_error("Set default_provider to a configured name");
        if (settings.contains("sensitive_provider")) {
            const auto& name = settings.at("sensitive_provider").get_ref<const std::string&>();
            if (!providers.contains(name)) throw std::runtime_error("Set sensitive_provider to a configured name");
            sensitive_source = parse_provider(providers.at(name));
            sensitive_source->name = name;
            sensitive_source->pseudonym_scope = name + "/" + sensitive_source->upstream_url;
            settings.erase("sensitive_provider");
        }
        if (settings.contains("fallback_provider")) {
            const auto fallback = settings.at("fallback_provider").get<std::string>();
            if (!providers.contains(fallback)) throw std::runtime_error("Unknown fallback_provider");
            for (auto api : {"responses", "messages"}) {
                if (!settings.contains(api)) settings[api] = fallback;
            }
            settings.erase("fallback_provider");
        }
        for (const auto& [name, entry] : providers.items()) {
            if (name.empty() || name.find_first_not_of(camo::characters::provider_name) != std::string::npos) {
                throw std::runtime_error("Invalid provider name");
            }
            auto provider = parse_provider(entry);
            provider.name = name;
            provider.pseudonym_scope = name + "/" + provider.upstream_url;
            if (settings.value("gemini", "") == name) {
                auto gemini = provider;
                gemini.api = Api::gemini;
                provider_keys.emplace("/v1beta/models");
                config.routes.emplace("/v1beta/models", std::move(gemini));
                settings.erase("gemini");
            }
            for (auto api : {"responses", "messages"}) {
                if (settings.value(api, "") != name) continue;
                auto native = provider;
                native.api = std::string_view(api) == "messages" ? Api::messages : Api::responses;
                auto add_route = [&](const std::string& path, Operation operation) {
                    auto route = native;
                    route.operation = operation;
                    route.upstream_url += path;
                    provider_keys.emplace("/v1" + path);
                    config.routes.emplace("/v1" + path, std::move(route));
                };
                if (native.api == Api::messages) {
                    add_route("/messages", Operation::generate);
                    add_route("/messages/count_tokens", Operation::count_tokens);
                    add_route("/models", Operation::models);
                } else {
                    add_route("/responses", Operation::generate);
                    add_route("/responses/compact", Operation::compact);
                    add_route("/responses/input_tokens", Operation::count_tokens);
                }
                settings.erase(api);
            }
            provider.upstream_url += "/chat/completions";
            if (name == primary) {
                provider_keys.emplace(endpoint);
                config.routes.emplace(endpoint, provider);
            }
            provider_keys.emplace("/" + name + endpoint);
            config.routes.emplace("/" + name + endpoint, std::move(provider));
        }
        settings.erase("providers");
        settings.erase("default_provider");
    } else {
        auto base = env("CAMOAI_UPSTREAM", defaults::openai_base_url);
        while (base.ends_with('/')) base.pop_back();
        const auto fallback = base == defaults::openai_base_url ? env("OPENAI_API_KEY") : std::string{};
        auto provider = make_provider(base, env("CAMOAI_API_KEY", fallback.c_str()));
        provider.pseudonym_scope = provider.upstream_url;
        provider.upstream_url += "/chat/completions";
        config.routes.emplace(endpoint, std::move(provider));
    }
    bool pseudonyms_enabled = true;
    std::optional<std::string> key_env;
    std::optional<std::string> key_file;
    if (settings.contains("pseudonyms")) {
        const auto& policy = settings.at("pseudonyms");
        if (!policy.is_object()) throw std::invalid_argument("Expected pseudonyms object");
        for (const auto& [name, value] : policy.items()) {
            if (name != "enabled" && name != "key_env" && name != "key_file") {
                throw std::invalid_argument("Unknown pseudonyms setting");
            }
        }
        pseudonyms_enabled = policy.value("enabled", true);
        if (policy.contains("key_env")) key_env = policy.at("key_env").get<std::string>();
        if (policy.contains("key_file")) key_file = policy.at("key_file").get<std::string>();
        settings.erase("pseudonyms");
    }
    if (!pseudonyms_enabled) {
        if (key_env || key_file) {
            throw std::invalid_argument("pseudonyms.enabled=false cannot be combined with key_env or key_file");
        }
    } else if (key_env && key_file) {
        throw std::invalid_argument("Set only one of pseudonyms.key_env or pseudonyms.key_file");
    } else if (key_env) {
        if (key_env->empty() || key_env->find_first_not_of(characters::environment_variable) != std::string::npos) {
            throw std::invalid_argument("Invalid pseudonyms.key_env");
        }
        config.pseudonym_key = parse_pseudonym_key(env(key_env->c_str()));
    } else {
        const auto path = key_file.value_or(default_pseudonym_key_path());
        if (path.empty() || path.front() != '/' || path.find('\0') != std::string::npos) {
            throw std::invalid_argument("Expected absolute pseudonyms.key_file path");
        }
        config.pseudonym_key = load_pseudonym_key_file(path, persist_key);
    }
    auto& policy = config.detection;
    auto restore = settings.value("restore", Json::object());
    if (!restore.is_object()) throw std::invalid_argument("Expected restore object");
    Masking::RestoreRules rules;
    rules.text = restore.value("text", true);
    rules.arguments = restore.value("arguments", true);
    for (auto key : {"tools", "fields"}) {
        if (!restore.contains(key)) continue;
        if (!restore.at(key).is_object()) throw std::invalid_argument("Invalid restore map");
        for (auto& [tool, value] : restore.at(key).items()) {
            if (tool.empty()) throw std::invalid_argument("Empty tool name");
            if (key == std::string_view("tools")) rules.tools[tool] = value.get<bool>();
            else {
                if (!value.is_object()) throw std::invalid_argument("Invalid field map");
                for (auto& [field, enabled] : value.items()) rules.fields[tool][field] = enabled.get<bool>();
            }
        }
        restore.erase(key);
    }
    restore.erase("text");
    restore.erase("arguments");
    if (!restore.empty()) throw std::invalid_argument("Unknown restore setting");
    settings.erase("restore");
    if (settings.contains("privacy")) {
        policy.privacy = parse_privacy(settings.at("privacy"));
        settings.erase("privacy");
    }
    policy.initialize = [rules](Masking& masking) { masking.restore_rules = rules; };
    policy.credentials = std::make_shared<CredentialSettings>(load_credentials(settings));
    settings.erase("credentials");
    policy.json_context = std::make_shared<JsonContextSettings>(load_json_context(settings));
    settings.erase("json_context");
    configure_discovery(settings, std::filesystem::path(path).parent_path(), policy);
    config.parallelism = settings.value("parallelism", Json::object());
    policy.workers = scheduler ? scheduler : std::make_shared<WorkSharing>(config.parallelism, config.server.workers);
    policy.cache = std::make_shared<DetectionCache>(settings.value("cache", Json::object()));
    settings.erase("parallelism");
    settings.erase("cache");
    if (settings.contains("ner")) {
        policy.detector = load_ner(settings.at("ner"), std::filesystem::path(path).parent_path(), policy.workers, policy.privacy.profile);
        settings.erase("ner");
    }
    auto scoped_rules = [&](const char* key) {
        std::map<std::string, Patterns> result;
        const auto entries = settings.value(key, Json::object());
        if (!entries.is_object()) throw std::invalid_argument("Expected a rule map");
        for (const auto& [name, rules] : entries.items()) {
            if (name.empty() || name.find_first_not_of(characters::provider_name) != std::string::npos)
                throw std::invalid_argument("Invalid rule scope");
            result.emplace(name, extra_patterns(rules));
        }
        settings.erase(key);
        return result;
    };
    if (settings.contains("mcp_servers")) {
        const auto& endpoints = settings.at("mcp_servers");
        if (!endpoints.is_object()) throw std::invalid_argument("Expected MCP server map");
        for (auto& [name,entry] : endpoints.items()) {
            if (name.empty() || name.find_first_not_of(characters::provider_name) != name.npos)
                throw std::invalid_argument("Invalid MCP name");
            auto provider = parse_provider(entry);
            provider.api = Api::mcp;
            provider.name = "mcp_" + name;
            for (auto& [path,route] : config.routes) if (route.name == provider.name)
                throw std::invalid_argument("MCP provider name collision");
            provider.pseudonym_scope = provider.name + "/" + provider.upstream_url;
            config.routes.emplace("/mcp/" + name,std::move(provider));
        }
        settings.erase("mcp_servers");
    }
    if (settings.contains("jobs")) {
        auto options = settings.at("jobs");
        auto jobs = std::make_shared<Jobs>(options);
        if (options.value("enabled",false)) {
            if (!config.routes.contains("/v1/responses")) throw std::invalid_argument("Jobs require Responses routing");
            config.jobs = std::move(jobs);
        }
        settings.erase("jobs");
    }
    if (settings.contains("notifications")) {
        auto options = settings.at("notifications");
        auto& notify = config.management.notifications;
        notify.enabled = options.value("enabled",false);
        auto dest = options.value("target","stderr");
        auto interval = options.value("interval_seconds", Json(60));
        for (auto k : {"enabled","target","interval_seconds"}) options.erase(k);
        if (!options.empty() || (dest != "stderr" && dest != "syslog") || !interval.is_number_integer() || interval < 1 || interval > 86400)
            throw std::invalid_argument("Invalid notifications configuration");
        notify.system_log = dest == "syslog";
        notify.interval_seconds = interval.get<unsigned>();
        settings.erase("notifications");
    }
    if (settings.contains("discovery")) {
        auto options = settings.at("discovery");
        auto observer = std::make_shared<Observation>(options);
        if (options.value("enabled",false)) {
            if (config.management.bearer.empty()) throw std::invalid_argument("Discovery requires management authentication");
            observer->configure_notifications(config.management.notifications);
            config.observation = std::move(observer);
        }
        settings.erase("discovery");
    }
    if (settings.contains("encoded")) {
        auto options = settings.at("encoded");
        auto depth = options.value("max_depth",Json(3));
        auto bytes = options.value("max_decoded_bytes",Json(1024*1024));
        if (!depth.is_number_integer() || depth < 1 || depth > 6 || !bytes.is_number_integer() || bytes < 1 || bytes > 16*1024*1024)
            throw std::invalid_argument("Invalid decoding limits");
        if (options.value("enabled",false)) {
            policy.initialize = [init=policy.initialize,depth,bytes](Masking& m){
                init(m);
                m.decode_depth = depth.get<unsigned>();
                m.decode_budget = bytes.get<size_t>();
            };
        }
        for (auto k : {"enabled","max_depth","max_decoded_bytes"}) options.erase(k);
        if (!options.empty()) throw std::invalid_argument("Unknown encoded option");
        settings.erase("encoded");
    }
    config.projects = scoped_rules("project_rules");
    const auto providers = scoped_rules("provider_rules");
    config.applications = scoped_rules("application_rules");
    for (const auto& [name, rules] : providers) {
        if (std::ranges::none_of(config.routes, [&](const auto& r) { return r.second.name == name; }))
            throw std::invalid_argument("Unknown provider rule scope");
    }
    std::string management_key = config.management.bearer;
    if (management_key.starts_with("Bearer ")) management_key.erase(0, 7);
    for (const auto& [name, credential] : config.gateway.credentials) {
        for (const auto& project : credential.projects) {
            if (!config.projects.contains(project))
                throw std::invalid_argument("Unknown gateway project scope: " + project);
        }
        for (const auto& application : credential.applications) {
            if (!config.applications.contains(application))
                throw std::invalid_argument("Unknown gateway application scope: " + application);
        }
        if (!management_key.empty() &&
            (credential.api_key == management_key ||
             (!credential.previous_api_key.empty() && credential.previous_api_key == management_key)))
            throw std::invalid_argument("Gateway credential must differ from management key");
    }
    if (!config.gateway.credentials.empty())
        config.gateway_auth = std::make_shared<GatewayAuth>(config.gateway);
    const auto& management = config.management;
    const auto regex_shards = policy.workers->parallel_regex_enabled()
        ? policy.workers->max_workers_per_request() : 1u;
    if (adaptive_weights) adaptive_weights = adaptive_weights->clone();
    policy.patterns = camo::load_patterns(settings, classify || (!management.bearer.empty() &&
                                          ((management.audit && management.counts) || management.dashboard)),
                                          policy.credentials.get(), regex_shards,
                                          policy.workers->parallel_strategy(),
                                          std::move(adaptive_weights));
    std::size_t builtin = 0, custom = 0;
    for (const auto& pattern : policy.patterns) {
        if (pattern.builtin_count) builtin += pattern.builtin_count;
        else ++custom;
    }
    const auto ner = policy.detector ? policy.detector->active_rules() : 0;
    for (auto& [path, route] : config.routes) {
        if (auto match = providers.find(route.name); match != providers.end()) route.rules = match->second;
        auto count = custom + route.rules.size();
        route.rule_counts = {{"builtin", builtin}, {"custom", count}, {"ner", ner}, {"total", builtin + count + ner}};
    }
    if (sensitive_source) {
        for (const auto& key : provider_keys) {
            auto match = config.routes.find(key);
            if (match == config.routes.end()) continue;
            auto sensitive = match->second;
            const auto suffix = match->second.upstream_url.substr(match->second.base_url.size());
            sensitive.upstream_url = sensitive_source->base_url + suffix;
            sensitive.api_key = sensitive_source->api_key;
            sensitive.auth = sensitive_source->auth;
            sensitive.name = sensitive_source->name;
            sensitive.pseudonym_scope = sensitive_source->pseudonym_scope;
            if (auto rules = providers.find(sensitive_source->name); rules != providers.end())
                sensitive.rules = rules->second;
            else
                sensitive.rules.clear();
            auto count = custom + sensitive.rules.size();
            sensitive.rule_counts = {{"builtin", builtin}, {"custom", count}, {"ner", ner}, {"total", builtin + count + ner}};
            config.sensitive_routes.emplace(key, std::move(sensitive));
        }
    }
    config.requested_port = config.server.port;
    return config;
    } catch (const ConfigErrors&) {
        throw;
    } catch (const Json::exception&) {
        throw ConfigErrors({"Invalid configuration value type"});
    } catch (const std::exception& error) {
        throw ConfigErrors({error.what()});
    }
}

Config config_from_env(std::shared_ptr<WorkSharing> scheduler, bool classify, bool persist_key,
                       std::shared_ptr<AdaptiveWeights> adaptive_weights) {
    Json settings = Json::object();
    const auto path = env("CAMOAI_CONFIG");
    if (!path.empty()) settings = config_parse::load_settings_file(path.c_str());
    return build_config(std::move(settings), path, std::move(scheduler), classify, persist_key,
                        std::move(adaptive_weights));
}

ConfigErrors::ConfigErrors(std::vector<std::string> issues) : invalid_argument([&] {
    std::string message;
    for (const auto& issue : issues) {
        if (!message.empty()) message += "; ";
        message += issue;
    }
    return message;
}()), issues_(std::move(issues)) {}

std::vector<std::string> restart_required_changes(const ServerSettings& requested,
                                                  const ManagementSettings& management,
                                                  const Json& parallelism,
                                                  const std::optional<PseudonymKey>& pseudonym_key,
                                                  const Config& candidate) {
    std::vector<std::string> changes;
    if (candidate.server != requested) changes.emplace_back("server");
    if (candidate.management != management) changes.emplace_back("management");
    if (candidate.parallelism != parallelism) changes.emplace_back("parallelism");
    if (candidate.pseudonym_key != pseudonym_key) changes.emplace_back("pseudonyms");
    return changes;
}

namespace {

struct EditableSetting {
    const char* key;
    Json fallback;
};

const std::vector<EditableSetting>& editable_setting_table() {
    static const std::vector<EditableSetting> table{
        {"enforcement", Json("enforce")},
        {"default_provider", Json("")},
        {"sensitive_provider", Json("")},
        {"sensitive_mode", Json("mask")},
        {"fallback_provider", Json("")},
        {"responses", Json("")},
        {"messages", Json("")},
        {"gemini", Json("")},
        {"codex_models", Json::array()},
        {"server.host", Json(defaults::loopback_address)},
        {"server.port", Json(defaults::port)},
        {"server.workers", Json(defaults::workers)},
        {"server.max_connections", Json(defaults::workers)},
        {"server.stream_workers", Json(std::min(defaults::workers, defaults::stream_workers))},
        {"server.max_concurrent_requests", Json(std::min(defaults::workers, defaults::max_concurrent_requests))},
        {"server.upstream_timeout_seconds", Json(defaults::upstream_timeout_seconds)},
        {"server.connect_timeout_seconds", Json(defaults::connect_timeout_seconds)},
        {"server.client_timeout_seconds", Json(defaults::client_timeout_seconds)},
        {"server.max_header_bytes", Json(defaults::header_bytes)},
        {"server.max_request_bytes", Json(defaults::request_bytes)},
        {"server.max_response_bytes", Json(defaults::response_bytes)},
        {"server.max_sse_event_bytes", Json(defaults::sse_event_bytes)},
        {"server.keep_alive_timeout_seconds", Json(defaults::keep_alive_timeout_seconds)},
        {"server.keep_alive_max_requests", Json(defaults::keep_alive_max_requests)},
        {"server.upstream_max_attempts", Json(defaults::upstream_max_attempts)},
        {"server.upstream_retry_backoff_ms", Json(defaults::upstream_retry_backoff_ms)},
        {"server.shutdown_grace_seconds", Json(defaults::shutdown_grace_seconds)},
        {"server.overload_retry_after_seconds", Json(defaults::overload_retry_after_seconds)},
        {"cache.enabled", Json(true)},
        {"cache.strategy", Json("lru")},
        {"cache.negative_caching", Json(true)},
        {"cache.single_flight", Json(true)},
        {"cache.detectors.regex", Json(true)},
        {"cache.detectors.ner", Json(true)},
        {"cache.max_memory_mb", Json(defaults::cache_memory_mb)},
        {"cache.max_entries", Json(defaults::cache_entries)},
        {"cache.shards", Json(std::min(defaults::cache_entries, defaults::cache_shards))},
        {"cache.ttl_seconds", Json(defaults::cache_ttl_seconds)},
        {"cache.min_fragment_bytes", Json(defaults::min_fragment_bytes)},
        {"parallelism.mode", Json("adaptive")},
        {"parallelism.max_workers_per_request",
         Json(std::min(defaults::workers, defaults::workers_per_request))},
        {"parallelism.work_stealing", Json(true)},
        {"parallelism.reserved_workers", Json(defaults::reserved_workers)},
        {"parallelism.min_parallel_bytes", Json(defaults::min_parallel_bytes)},
        {"parallelism.parallel_ner", Json(true)},
        {"parallelism.parallel_regex", Json(true)},
        {"parallelism.parallel_strategy", Json("serial")},
        {"management.enabled", Json(false)},
        {"management.dashboard", Json(false)},
        {"management.logs", Json(true)},
        {"management.audit", Json(true)},
        {"management.include_timings", Json(true)},
        {"management.include_detection_counts", Json(true)},
        {"management.level", Json("info")},
        {"management.buffer_size", Json(defaults::event_capacity)},
        {"management.retention_minutes", Json(defaults::retention_minutes)},
        {"management.max_streams", Json(defaults::stream_workers)},
        {"management.log_console", Json(false)},
        {"management.log_file", Json("")},
        {"management.log_queue", Json(1024)},
        {"management.log_bytes", Json(10485760)},
        {"management.log_retention", Json(3)},
        {"pseudonyms.enabled", Json(true)},
        {"restore.text", Json(true)},
        {"restore.arguments", Json(true)},
        {"restore.tools", Json::object()},
        {"restore.fields", Json::object()},
        {"privacy.unknown_fields", Json("inspect")},
        {"privacy.profile", Json("balanced")},
        {"privacy.media", Json("inspect")},
        {"privacy.repeated_mentions", Json(true)},
        {"privacy.relax_strict_detection", Json(false)},
        {"privacy.ocr.command", Json::array()},
        {"privacy.ocr.timeout_ms", Json(5000)},
        {"privacy.ocr.max_output_bytes", Json(1048576)},
        {"entropy.enabled", Json(false)},
        {"entropy.min_bits", Json(4.0)},
        {"entropy.min_length", Json(24)},
        {"credentials.fields", Json::array()},
        {"credentials.additional_fields", Json::array()},
        {"credentials.action", Json("redact")},
        {"credentials.min_length", Json(3)},
        {"json_context.enabled", Json(true)},
        {"json_context.fields", Json::object()},
        {"json_context.additional_fields", Json::object()},
        {"jobs.enabled", Json(false)},
        {"jobs.ttl_seconds", Json(900)},
        {"jobs.capacity", Json(32)},
        {"notifications.enabled", Json(false)},
        {"notifications.target", Json("stderr")},
        {"notifications.interval_seconds", Json(60)},
        {"discovery.enabled", Json(false)},
        {"discovery.workers", Json(2)},
        {"discovery.mode", Json("observe")},
        {"discovery.store_raw_values", Json(false)},
        {"discovery.max_findings", Json(10000)},
        {"discovery.max_queue_size", Json(64)},
        {"discovery.retention_seconds", Json(86400)},
        {"discovery.sampling_rate", Json(1.0)},
        {"discovery.min_bits", Json(4.0)},
        {"discovery.min_length", Json(24)},
        {"discovery.detectors", Json::array({"personal_names","national_ids","bank_accounts","internal_ips","unknown_credentials","email","entropy"})},
        {"discovery.candidate_patterns", Json::object()},
        {"encoded.enabled", Json(false)},
        {"encoded.max_depth", Json(3)},
        {"encoded.max_decoded_bytes", Json(1048576)},
        {"ner.model", Json("")},
        {"ner.fallback_model", Json("")},
        {"ner.backend", Json("auto")},
        {"ner.vocab", Json("")},
        {"ner.config", Json("")},
        {"ner.tokenizer", Json("")},
        {"ner.architecture", Json("")},
        {"ner.labels", Json::object()},
        {"ner.inputs", Json::object()},
        {"ner.output", Json("")},
        {"ner.outputs", Json::object()},
        {"ner.threshold", Json(0.85)},
        {"ner.max_tokens", Json(512)},
        {"ner.intra_op_threads", Json(4)},
        {"ner.default_action", Json("")},
        {"ner.actions", Json::object()},
        {"ner.continuation_margin", Json(0.0)},
        {"ner.thresholds", Json::object()},
        {"ner.recheck.enabled", Json(true)},
        {"ner.recheck.max_fragments", Json(4)},
        {"ner.recheck.context_chars", Json(128)},
        {"ner.recheck.timeout_ms", Json(50)},
        {"ner.recheck.margin", Json(0.1)},
        {"ner.exceptions", Json::object()},
        {"ner.verified_samples", Json::array()},
        {"ner.models", Json::object()},
        {"project_rules", Json::object()},
        {"provider_rules", Json::object()},
        {"application_rules", Json::object()},
        {"disabled", Json::array()},
        {"patterns", Json::object()},
        {"builtin_actions", Json::object()},
        {"allowlist.builtin", Json::object()},
        {"allowlist.custom", Json::object()}
    };
    return table;
}

std::vector<std::string> setting_path(std::string_view path) {
    std::vector<std::string> parts;
    while (!path.empty()) {
        const auto dot = path.find('.');
        parts.emplace_back(path.substr(0, dot));
        if (dot == std::string_view::npos) break;
        path.remove_prefix(dot + 1);
    }
    return parts;
}

const Json* lookup_setting(const Json& settings, std::string_view path) {
    const Json* current = &settings;
    for (const auto& part : setting_path(path)) {
        if (!current->is_object() || !current->contains(part)) return nullptr;
        current = &current->at(part);
    }
    return current;
}

void assign_setting(Json& settings, std::string_view path, const Json& value) {
    const auto parts = setting_path(path);
    Json* current = &settings;
    for (std::size_t i = 0; i + 1 < parts.size(); ++i) {
        if (!current->is_object()) throw std::invalid_argument("Invalid settings section for " + std::string(path));
        if (!current->contains(parts[i])) {
            if (value.is_null()) return;
            (*current)[parts[i]] = Json::object();
        }
        current = &current->at(parts[i]);
        if (!current->is_object())
            throw std::invalid_argument(std::string(parts[i]) + " must be an object");
    }
    if (!current->is_object()) throw std::invalid_argument("Invalid settings section for " + std::string(path));
    if (value.is_null()) current->erase(parts.back());
    else (*current)[parts.back()] = value;
}

struct ConfigFileSnapshot {
    bool exists = false;
    dev_t device = 0;
    ino_t inode = 0;
    off_t size = 0;
    std::chrono::nanoseconds modified{};
    std::string content;
};

ConfigFileSnapshot read_config_snapshot(const std::string& path) {
    ConfigFileSnapshot snapshot;
    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        if (errno == ENOENT) return snapshot;
        throw std::runtime_error("Cannot open CAMOAI_CONFIG");
    }
    struct stat info{};
    if (::fstat(fd, &info) != 0) {
        ::close(fd);
        throw std::runtime_error("Cannot read CAMOAI_CONFIG");
    }
    snapshot.exists = true;
    snapshot.device = info.st_dev;
    snapshot.inode = info.st_ino;
    snapshot.size = info.st_size;
#ifdef __APPLE__
    const auto& modified = info.st_mtimespec;
#else
    const auto& modified = info.st_mtim;
#endif
    snapshot.modified = std::chrono::seconds(modified.tv_sec) +
                        std::chrono::nanoseconds(modified.tv_nsec);
    char buffer[4096];
    for (;;) {
        const auto received = ::read(fd, buffer, sizeof(buffer));
        if (received > 0) {
            snapshot.content.append(buffer, static_cast<std::size_t>(received));
            continue;
        }
        if (received == 0) break;
        if (errno == EINTR) continue;
        ::close(fd);
        throw std::runtime_error("Cannot read CAMOAI_CONFIG");
    }
    if (::close(fd) != 0) throw std::runtime_error("Cannot read CAMOAI_CONFIG");
    return snapshot;
}

bool same_config_version(const ConfigFileSnapshot& left, const ConfigFileSnapshot& right) {
    return left.exists == right.exists && left.device == right.device &&
           left.inode == right.inode && left.size == right.size &&
           left.modified == right.modified && left.content == right.content;
}

struct TemporaryFile {
    std::string path;
    bool active = true;
    ~TemporaryFile() {
        if (active) ::unlink(path.c_str());
    }
};

TemporaryFile write_temporary_settings(const std::string& path, const std::string& content,
                                       const struct stat& original, bool had_original) {
    static std::atomic_uint sequence{0};
    int fd = -1;
    std::string temporary;
    for (unsigned attempt = 0; attempt < 100; ++attempt) {
        temporary = path + ".tmp." + std::to_string(::getpid()) + "." +
                    std::to_string(sequence.fetch_add(1));
        fd = ::open(temporary.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
        if (fd >= 0) break;
        if (errno != EEXIST) throw std::runtime_error("Cannot write CAMOAI_CONFIG");
    }
    if (fd < 0) throw std::runtime_error("Cannot write CAMOAI_CONFIG");
    TemporaryFile guard{std::move(temporary)};
    if (had_original && ::fchmod(fd, original.st_mode & 0777) != 0) {
        ::close(fd);
        throw std::runtime_error("Cannot write CAMOAI_CONFIG");
    }
    std::size_t offset = 0;
    bool failed = false;
    while (offset < content.size()) {
        const auto written = ::write(fd, content.data() + offset, content.size() - offset);
        if (written > 0) {
            offset += static_cast<std::size_t>(written);
            continue;
        }
        if (written < 0 && errno == EINTR) continue;
        failed = true;
        break;
    }
    if (::close(fd) != 0) failed = true;
    if (failed) throw std::runtime_error("Cannot write CAMOAI_CONFIG");
    return guard;
}

} // namespace

Json editable_settings(const Config& running) {
    const auto path = env("CAMOAI_CONFIG");
    if (path.empty()) throw std::invalid_argument("CAMOAI_CONFIG is not set");
    const auto settings = config_parse::load_settings_file(path.c_str());
    auto candidate = build_config(settings, path, nullptr, false, false, nullptr);
    auto value = [&](const char* section, const char* key, Json fallback) {
        if (!section) return settings.contains(key) ? settings.at(key) : std::move(fallback);
        if (!settings.contains(section) || !settings.at(section).is_object() ||
            !settings.at(section).contains(key))
            return std::move(fallback);
        return settings.at(section).at(key);
    };
    Json values = Json::object();
    for (const auto& item : editable_setting_table()) {
        if (const Json* found = lookup_setting(settings, item.key)) values[item.key] = *found;
        else values[item.key] = item.fallback;
    }
    const auto configured_workers = value("server", "workers", defaults::workers);
    const unsigned workers = configured_workers.is_number_unsigned()
        ? configured_workers.get<unsigned>() : defaults::workers;
    const auto configured_timeout =
        value("server", "upstream_timeout_seconds", defaults::upstream_timeout_seconds);
    const unsigned timeout = configured_timeout.is_number_unsigned()
        ? configured_timeout.get<unsigned>() : defaults::upstream_timeout_seconds;
    values["server.max_connections"] = value("server", "max_connections", workers);
    values["server.stream_workers"] =
        value("server", "stream_workers", std::min(workers, defaults::stream_workers));
    values["server.max_concurrent_requests"] =
        value("server", "max_concurrent_requests", std::min(workers, defaults::max_concurrent_requests));
    values["server.connect_timeout_seconds"] =
        value("server", "connect_timeout_seconds", std::min(defaults::connect_timeout_seconds, timeout));
    // Display effective host/port including environment overrides, validated
    // by the same configuration path as server startup.
    values["server.host"] = candidate.server.listen_address;
    values["server.port"] = candidate.server.port;
    const auto configured_entries = value("cache", "max_entries", defaults::cache_entries);
    const unsigned entries = configured_entries.is_number_unsigned()
        ? configured_entries.get<unsigned>() : defaults::cache_entries;
    values["cache.shards"] = value("cache", "shards", std::min(entries, defaults::cache_shards));
    values["parallelism.max_workers_per_request"] =
        value("parallelism", "max_workers_per_request", std::min(workers, defaults::workers_per_request));
    values["parallelism.reserved_workers"] = value(
        "parallelism", "reserved_workers",
        std::min(workers ? workers - 1 : 0u, defaults::reserved_workers));
    Json restart_required = Json::array();
    auto requested = running.server;
    requested.port = running.requested_port;
    for (const auto& change : restart_required_changes(
             requested, running.management, running.parallelism,
             running.pseudonym_key, candidate))
        restart_required.push_back(change);
    return {{"values", std::move(values)}, {"restart_required", std::move(restart_required)}};
}

Json save_settings_updates(const Json& updates, const Config* running,
                           const ConfigReloadCallback& reload) {
    if (!updates.is_object()) throw std::invalid_argument("Expected settings updates object");
    const auto path = env("CAMOAI_CONFIG");
    if (path.empty()) throw std::invalid_argument("CAMOAI_CONFIG is not set");
    static std::mutex save_mutex;
    const std::lock_guard save_lock(save_mutex);
    const auto before = read_config_snapshot(path);
    if (!before.exists) throw std::runtime_error("Cannot open CAMOAI_CONFIG");
    const auto settings_before = config_parse::parse_settings_content(before.content);
    auto settings = settings_before;
    static const std::set<std::string> editable = [] {
        std::set<std::string> keys;
        for (const auto& item : editable_setting_table()) keys.emplace(item.key);
        return keys;
    }();
    for (const auto& [key, value] : updates.items()) {
        if (!editable.contains(key)) throw std::invalid_argument("Setting is not editable: " + key);
        assign_setting(settings, key, value);
    }
    auto candidate = build_config(settings, path, nullptr, false, false, nullptr);
    auto baseline = build_config(settings_before, path, nullptr, false, false, nullptr);
    auto changes = restart_required_changes(baseline.server, baseline.management, baseline.parallelism,
                                            baseline.pseudonym_key, candidate);
    struct stat original{};
    const bool had_original = ::stat(path.c_str(), &original) == 0;
    auto temporary = write_temporary_settings(path, settings.dump(2) + '\n', original, had_original);
    const auto current = read_config_snapshot(path);
    if (!same_config_version(before, current))
        throw std::runtime_error("CAMOAI_CONFIG changed on disk; retry saving settings");
    if (::rename(temporary.path.c_str(), path.c_str()) != 0)
        throw std::runtime_error("Cannot replace CAMOAI_CONFIG");
    temporary.active = false;
    Json required = Json::array();
    if (running) {
        auto requested = running->server;
        requested.port = running->requested_port;
        for (const auto& change : restart_required_changes(
                 requested, running->management, running->parallelism,
                 running->pseudonym_key, candidate))
            required.push_back(change);
    } else {
        for (const auto& change : changes) required.push_back(change);
    }
    Json result = Json::object();
    result["saved"] = true;
    if (required.empty()) {
        if (reload) {
            try {
                reload();
            } catch (const std::exception& error) {
                throw std::runtime_error(std::string("Settings saved, but reload failed: ") + error.what());
            }
            result["reloaded"] = true;
        } else if (!running) {
            ::raise(SIGHUP);
        }
    }
    result["restart_required"] = std::move(required);
    return result;
}

Json config_preview(const Config& config) {
    auto api_name = [](Api api) -> const char* {
        switch (api) {
            case Api::chat: return "chat";
            case Api::messages: return "messages";
            case Api::responses: return "responses";
            case Api::gemini: return "gemini";
            case Api::mcp: return "mcp";
        }
        return "chat";
    };
    auto operation_name = [](Operation operation) -> const char* {
        switch (operation) {
            case Operation::generate: return "generate";
            case Operation::count_tokens: return "count_tokens";
            case Operation::compact: return "compact";
            case Operation::models: return "models";
        }
        return "generate";
    };
    auto route_list = [&](const std::map<std::string, Provider>& routes) {
        Json list = Json::array();
        for (const auto& [path, provider] : routes) {
            list.push_back({
                {"path", path}, {"provider", provider.name}, {"api", api_name(provider.api)},
                {"operation", operation_name(provider.operation)}, {"upstream_url", provider.upstream_url},
                {"base_url", provider.base_url}, {"auth", provider.auth},
                {"api_key_configured", !provider.api_key.empty()}, {"rule_counts", provider.rule_counts}
            });
        }
        return list;
    };
    Json routes = route_list(config.routes);
    Json sensitive_routes = route_list(config.sensitive_routes);
    Json scopes = Json::object();
    for (const auto& [name, rules] : config.applications) scopes[name]["application_rules"] = rules.size();
    for (const auto& [name, rules] : config.projects) scopes[name]["project_rules"] = rules.size();
    Json gateway = Json::object();
    for (const auto& [name, credential] : config.gateway.credentials) {
        gateway[name] = {
            {"projects", credential.projects}, {"applications", credential.applications},
            {"requests_per_minute", credential.requests_per_minute},
            {"max_concurrent_requests", credential.max_concurrent_requests},
            {"api_key_configured", !credential.api_key.empty()},
            {"previous_api_key_configured", !credential.previous_api_key.empty()}
        };
    }
    const auto& privacy = config.detection.privacy;
    return {
        {"server", {
            {"listen_address", config.server.listen_address}, {"host", config.server.listen_address},
            {"port", config.server.port},
            {"workers", config.server.workers}, {"max_connections", config.server.max_connections},
            {"stream_workers", config.server.stream_workers},
            {"max_concurrent_requests", config.server.max_concurrent_requests},
            {"connect_timeout_seconds", config.server.connect_timeout_seconds},
            {"upstream_timeout_seconds", config.server.upstream_timeout_seconds},
            {"client_timeout_seconds", config.server.client_timeout.count()},
            {"max_header_bytes", config.server.max_header_bytes},
            {"max_request_bytes", config.server.max_request_bytes},
            {"max_response_bytes", config.server.max_response_bytes},
            {"max_sse_event_bytes", config.server.max_sse_event_bytes},
            {"keep_alive_timeout_seconds", config.server.keep_alive_timeout.count()},
            {"keep_alive_max_requests", config.server.keep_alive_max_requests},
            {"upstream_max_attempts", config.server.upstream_max_attempts},
            {"upstream_retry_backoff_ms", config.server.upstream_retry_backoff_ms},
            {"shutdown_grace_seconds", config.server.shutdown_grace_seconds},
            {"overload_retry_after_seconds", config.server.overload_retry_after_seconds}
        }},
        {"management", {
            {"enabled", !config.management.bearer.empty()}, {"bearer_configured", !config.management.bearer.empty()},
            {"capacity", config.management.capacity}, {"retention_minutes", config.management.retention_minutes},
            {"max_streams", config.management.max_streams}, {"logs", config.management.logs},
            {"audit", config.management.audit}, {"timings", config.management.timings},
            {"counts", config.management.counts}, {"warnings_only", config.management.warnings_only},
            {"dashboard", config.management.dashboard}, {"log_console", config.management.log_console},
            {"log_file", config.management.log_file}, {"log_queue", config.management.log_queue},
            {"log_bytes", config.management.log_bytes}, {"log_retention", config.management.log_retention},
            {"notifications", {
                {"enabled", config.management.notifications.enabled},
                {"system_log", config.management.notifications.system_log},
                {"interval_seconds", config.management.notifications.interval_seconds}
            }}
        }},
        {"enforcement", config.enforcement == Enforcement::shadow ? "shadow"
            : config.enforcement == Enforcement::passthrough ? "passthrough" : "enforce"},
        {"sensitive_mode", config.sensitive_mode == SensitiveMode::route ? "route" : "mask"},
        {"routes", std::move(routes)}, {"sensitive_routes", std::move(sensitive_routes)},
        {"applications", config.applications.empty() ? Json::array() : [&] {
            Json names = Json::array();
            for (const auto& [name, rules] : config.applications) names.push_back(name);
            return names;
        }()},
        {"projects", config.projects.empty() ? Json::array() : [&] {
            Json names = Json::array();
            for (const auto& [name, rules] : config.projects) names.push_back(name);
            return names;
        }()},
        {"scope_rule_counts", std::move(scopes)},
        {"parallelism", config.parallelism}, {"codex_models", config.codex_models},
        {"pseudonyms", {{"key_configured", config.pseudonym_key.has_value()}}},
        {"gateway", {{"credentials", std::move(gateway)}}},
        {"detection", {
            {"patterns", config.detection.patterns.size()},
            {"ner_enabled", static_cast<bool>(config.detection.detector)},
            {"privacy", {
                {"unknown_fields", privacy.unknown_fields == PrivacySettings::UnknownFields::reject ? "reject" : "inspect"},
                {"media", privacy.media == PrivacySettings::Media::reject ? "reject" :
                           privacy.media == PrivacySettings::Media::strip ? "strip" : "inspect"},
                {"ocr_enabled", !privacy.ocr_command.empty()},
                {"ocr_timeout_ms", privacy.ocr_timeout_ms},
                {"ocr_max_output_bytes", privacy.ocr_max_output_bytes},
                {"profile", privacy.profile}, {"repeated_mentions", privacy.repeated_mentions},
                {"relax_strict_detection", privacy.relax_strict_detection}
            }}
        }}
    };
}

} // namespace camo
