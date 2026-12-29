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
#include <charconv>
#include <csignal>
#include <cstdlib>
#include <fstream>
#include <memory>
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
    policy.patterns = camo::load_patterns(settings, classify || (!management.bearer.empty() && management.audit && management.counts),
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

Json editable_settings() {
    const auto path = env("CAMOAI_CONFIG");
    if (path.empty()) throw std::invalid_argument("CAMOAI_CONFIG is not set");
    const auto settings = config_parse::load_settings_file(path.c_str());
    auto value = [&](const char* section, const char* key, Json fallback) {
        if (!section) return settings.contains(key) ? settings.at(key) : std::move(fallback);
        if (!settings.contains(section) || !settings.at(section).is_object() ||
            !settings.at(section).contains(key))
            return std::move(fallback);
        return settings.at(section).at(key);
    };
    Json values = Json::object();
    values["enforcement"] = value(nullptr, "enforcement", "enforce");
    values["server.port"] = value("server", "port", defaults::port);
    values["server.workers"] = value("server", "workers", defaults::workers);
    values["server.upstream_timeout_seconds"] =
        value("server", "upstream_timeout_seconds", defaults::upstream_timeout_seconds);
    values["cache.enabled"] = value("cache", "enabled", true);
    values["cache.max_memory_mb"] = value("cache", "max_memory_mb", defaults::cache_memory_mb);
    values["cache.ttl_seconds"] = value("cache", "ttl_seconds", defaults::cache_ttl_seconds);
    values["parallelism.mode"] = value("parallelism", "mode", "adaptive");
    values["management.logs"] = value("management", "logs", true);
    values["management.audit"] = value("management", "audit", true);
    values["management.level"] = value("management", "level", "info");
    values["management.log_file"] = value("management", "log_file", "");
    return {{"values", std::move(values)}};
}

Json save_settings_updates(const Json& updates) {
    if (!updates.is_object()) throw std::invalid_argument("Expected settings updates object");
    const auto path = env("CAMOAI_CONFIG");
    if (path.empty()) throw std::invalid_argument("CAMOAI_CONFIG is not set");
    const auto settings_before = config_parse::load_settings_file(path.c_str());
    auto settings = settings_before;
    auto assign = [&](const char* section, const char* key, const Json& value) {
        if (!section) {
            if (value.is_null()) settings.erase(key);
            else settings[key] = value;
            return;
        }
        if (value.is_null()) {
            if (settings.contains(section) && settings.at(section).is_object())
                settings.at(section).erase(key);
            return;
        }
        if (!settings.contains(section)) settings[section] = Json::object();
        if (!settings.at(section).is_object())
            throw std::invalid_argument(std::string(section) + " must be an object");
        settings[section][key] = value;
    };
    static const std::set<std::string> editable{
        "enforcement", "server.port", "server.workers", "server.upstream_timeout_seconds",
        "cache.enabled", "cache.max_memory_mb", "cache.ttl_seconds",
        "parallelism.mode", "management.logs", "management.audit",
        "management.level", "management.log_file"
    };
    for (const auto& [key, value] : updates.items()) {
        if (!editable.contains(key)) throw std::invalid_argument("Setting is not editable: " + key);
        if (key == "enforcement") assign(nullptr, "enforcement", value);
        else if (key == "server.port") assign("server", "port", value);
        else if (key == "server.workers") assign("server", "workers", value);
        else if (key == "server.upstream_timeout_seconds") assign("server", "upstream_timeout_seconds", value);
        else if (key == "cache.enabled") assign("cache", "enabled", value);
        else if (key == "cache.max_memory_mb") assign("cache", "max_memory_mb", value);
        else if (key == "cache.ttl_seconds") assign("cache", "ttl_seconds", value);
        else if (key == "parallelism.mode") assign("parallelism", "mode", value);
        else if (key == "management.logs") assign("management", "logs", value);
        else if (key == "management.audit") assign("management", "audit", value);
        else if (key == "management.level") assign("management", "level", value);
        else if (key == "management.log_file") assign("management", "log_file", value);
    }
    auto candidate = build_config(settings, path, nullptr, false, false, nullptr);
    auto baseline = build_config(settings_before, path, nullptr, false, false, nullptr);
    auto changes = restart_required_changes(baseline.server, baseline.management, baseline.parallelism,
                                            baseline.pseudonym_key, candidate);
    static std::atomic_uint sequence{0};
    const auto temporary = path + ".tmp." + std::to_string(::getpid()) + "." +
                           std::to_string(sequence.fetch_add(1));
    struct stat original{};
    const bool had_original = ::stat(path.c_str(), &original) == 0;
    {
        std::ofstream file(temporary, std::ios::binary | std::ios::trunc);
        if (!file) throw std::runtime_error("Cannot write CAMOAI_CONFIG");
        file << settings.dump(2) << '\n';
        file.flush();
        if (!file) {
            ::unlink(temporary.c_str());
            throw std::runtime_error("Cannot write CAMOAI_CONFIG");
        }
    }
    const auto mode = had_original ? (original.st_mode & 0777) : 0600;
    if (::chmod(temporary.c_str(), mode) != 0 || ::rename(temporary.c_str(), path.c_str()) != 0) {
        ::unlink(temporary.c_str());
        throw std::runtime_error("Cannot replace CAMOAI_CONFIG");
    }
    if (changes.empty()) ::raise(SIGHUP);
    Json result = Json::object();
    result["saved"] = true;
    result["restart_required"] = changes;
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
            {"listen_address", config.server.listen_address}, {"port", config.server.port},
            {"workers", config.server.workers}, {"max_connections", config.server.max_connections},
            {"stream_workers", config.server.stream_workers},
            {"max_concurrent_requests", config.server.max_concurrent_requests},
            {"connect_timeout_seconds", config.server.connect_timeout_seconds},
            {"upstream_timeout_seconds", config.server.upstream_timeout_seconds},
            {"client_timeout_seconds", config.server.client_timeout.count()},
            {"max_header_bytes", config.server.max_header_bytes},
            {"max_request_bytes", config.server.max_request_bytes},
            {"max_response_bytes", config.server.max_response_bytes},
            {"max_sse_event_bytes", config.server.max_sse_event_bytes}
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
