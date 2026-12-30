// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "app/config_parse.hpp"
#include "core/constants.hpp"

#include <arpa/inet.h>
#include <curl/curl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstdlib>
#include <fstream>
#include <memory>
#include <optional>
#include <set>
#include <stdexcept>

namespace camo::config_parse {

std::string env_value(const char* name, const char* fallback) {
    if (const auto* value = std::getenv(name)) return value;
    return fallback;
}

Json parse_settings_content(std::string_view content) {
    std::vector<std::set<std::string>> keys;
    auto unique_keys = [&](int, Json::parse_event_t event, Json& value) {
        using Event = Json::parse_event_t;
        if (event == Event::object_start) keys.emplace_back();
        if (event == Event::object_end) keys.pop_back();
        if (event == Event::key && !keys.back().insert(value.get<std::string>()).second)
            throw std::invalid_argument("Duplicate configuration key");
        return true;
    };
    auto settings = Json::parse(std::string(content), unique_keys, false);
    if (!settings.is_object()) throw std::runtime_error("Invalid CAMOAI_CONFIG JSON object");
    return settings;
}

Json load_settings_file(const char* path) {
    std::ifstream file(path);
    if (!file) throw std::runtime_error("Cannot open CAMOAI_CONFIG");
    const std::string content((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
    if (file.bad()) throw std::runtime_error("Cannot open CAMOAI_CONFIG");
    return parse_settings_content(content);
}

ServerSettings parse_server(Json options) {
    if (!options.is_object()) throw std::runtime_error("server must be an object");
    auto read = [&](const char* key, unsigned fallback, unsigned maximum, unsigned minimum = 1) {
        if (!options.contains(key)) return fallback;
        const auto& value = options.at(key);
        if (!value.is_number_unsigned() || value < minimum || value > maximum) {
            throw std::runtime_error(std::string("server.") + key + " must be an integer from " +
                                     std::to_string(minimum) + " to " + std::to_string(maximum));
        }
        const auto number = value.get<unsigned>();
        options.erase(key);
        return number;
    };
    std::string host = defaults::loopback_address;
    if (options.contains("host")) {
        const auto& value = options.at("host");
        in_addr parsed{};
        if (!value.is_string() ||
            ::inet_pton(AF_INET, value.get_ref<const std::string&>().c_str(), &parsed) != 1) {
            throw std::runtime_error("server.host must be an IPv4 address");
        }
        host = value.get<std::string>();
        options.erase("host");
    }
    const auto workers = read("workers", defaults::workers, limits::max_workers);
    const auto max_connections = read("max_connections", workers, limits::max_connections);
    const auto stream_workers = read("stream_workers", std::min(workers, defaults::stream_workers), limits::max_stream_workers);
    const auto total_timeout = read("upstream_timeout_seconds", defaults::upstream_timeout_seconds, limits::max_timeout_seconds);
    ServerSettings server{
        static_cast<unsigned short>(read("port", defaults::port, limits::max_port, 0)),
        workers,
        max_connections,
        stream_workers,
        read("max_concurrent_requests", std::min(workers, defaults::max_concurrent_requests), workers),
        read("connect_timeout_seconds", std::min(defaults::connect_timeout_seconds, total_timeout), total_timeout),
        total_timeout,
        std::chrono::seconds(read("client_timeout_seconds", defaults::client_timeout_seconds, limits::max_timeout_seconds)),
        read("max_header_bytes", defaults::header_bytes, limits::max_header_bytes),
        read("max_request_bytes", defaults::request_bytes, limits::max_payload_bytes),
        read("max_response_bytes", defaults::response_bytes, limits::max_payload_bytes),
        read("max_sse_event_bytes", defaults::sse_event_bytes, limits::max_payload_bytes),
        host,
        std::chrono::seconds(read("keep_alive_timeout_seconds", defaults::keep_alive_timeout_seconds,
                                  limits::max_keep_alive_timeout_seconds)),
        read("keep_alive_max_requests", defaults::keep_alive_max_requests,
             limits::max_keep_alive_max_requests, 0),
        read("upstream_max_attempts", defaults::upstream_max_attempts, limits::max_upstream_attempts),
        read("upstream_retry_backoff_ms", defaults::upstream_retry_backoff_ms,
             limits::max_upstream_retry_backoff_ms, 0),
        read("shutdown_grace_seconds", defaults::shutdown_grace_seconds,
             limits::max_shutdown_grace_seconds, 0),
        read("overload_retry_after_seconds", defaults::overload_retry_after_seconds,
             limits::max_overload_retry_after_seconds, 0)
    };
    if (!options.empty()) throw std::runtime_error("Unknown server setting: " + options.begin().key());
    return server;
}

ManagementSettings parse_management(Json options) {
    if (!options.is_object()) throw std::invalid_argument("Expected management object");
    ManagementSettings m;
    auto number = [&](const char* key, unsigned& field, unsigned maximum) {
        if (!options.contains(key)) return;
        const auto& value = options.at(key);
        if (!value.is_number_unsigned() || value == 0 || value > maximum)
            throw std::invalid_argument(std::string("Invalid management setting: ") + key);
        field = value.get<unsigned>();
        options.erase(key);
    };
    number("buffer_size", m.capacity, limits::event_capacity);
    number("retention_minutes", m.retention_minutes, limits::retention_minutes);
    number("max_streams", m.max_streams, limits::stream_workers);
    m.dashboard = options.value("dashboard", false);
    options.erase("dashboard");
    if (m.dashboard && !options.value("enabled", false)) throw std::invalid_argument("Dashboard requires management authentication");
    number("log_queue", m.log_queue, limits::event_capacity);
    number("log_bytes", m.log_bytes, 1024u * 1024 * 1024);
    number("log_retention", m.log_retention, 100);
    m.log_console = options.value("log_console", false);
    m.log_file = options.value("log_file", "");
    if (options.contains("log_file") && (!m.log_file.starts_with('/') || m.log_file.contains('\0')))
        throw std::invalid_argument("Expected absolute log_file path");
    if (!m.log_file.empty()) {
        constexpr unsigned minimum_record_bytes = 1024;
        const std::filesystem::path path(m.log_file);
        if (m.log_bytes < minimum_record_bytes || !path.has_filename() ||
            ::access(path.parent_path().c_str(), W_OK | X_OK) != 0)
            throw std::invalid_argument("Require a writable log directory and log_bytes >= 1024");
        // Validate without creating or truncating files during offline checks.
        for (unsigned i = 0; i <= m.log_retention; ++i) {
            auto name = i ? m.log_file + "." + std::to_string(i) : m.log_file;
            struct stat st{};
            if (::lstat(name.c_str(), &st) != 0) {
                if (errno == ENOENT) continue;
                throw std::invalid_argument("Cannot inspect log file");
            }
            if (!S_ISREG(st.st_mode) || st.st_nlink != 1 || (st.st_mode & 0077) || ::access(name.c_str(), W_OK))
                throw std::invalid_argument("Expected a writable private log file");
        }
    }
    options.erase("log_console");
    options.erase("log_file");
    m.logs = options.value("logs", true);
    m.audit = options.value("audit", true);
    m.timings = options.value("include_timings", true);
    m.counts = options.value("include_detection_counts", true);
    const auto level = options.value("level", "info");
    if (level != "info" && level != "warn") throw std::invalid_argument("Invalid management level");
    m.warnings_only = level == "warn";
    if (options.value("enabled", false)) {
        const auto variable = options.value("api_key_env", "CAMOAI_ADMIN_KEY");
        if (variable.empty() || variable.find_first_not_of(characters::environment_variable) != std::string::npos)
            throw std::invalid_argument("Invalid management.api_key_env");
        auto key = env_value(variable.c_str());
        if (key.empty()) throw std::invalid_argument("Missing management key in " + variable);
        if (key.find_first_not_of(characters::bearer_token) != std::string::npos)
            throw std::invalid_argument("Invalid management key");
        m.bearer = "Bearer " + key;
    }
    for (auto k : {"enabled","api_key_env","logs","audit","include_timings","include_detection_counts","level"})
        options.erase(k);
    if (!options.empty()) throw std::invalid_argument("Unknown management setting");
    return m;
}

GatewaySettings parse_gateway(Json options) {
    if (!options.is_object()) throw std::invalid_argument("Expected gateway object");
    GatewaySettings settings;
    if (!options.contains("credentials")) {
        if (!options.empty()) throw std::invalid_argument("Unknown gateway setting");
        return settings;
    }
    auto credentials = options.at("credentials");
    options.erase("credentials");
    if (!options.empty()) throw std::invalid_argument("Unknown gateway setting");
    if (!credentials.is_object()) throw std::invalid_argument("Expected gateway credentials object");
    auto token_from_env = [](const Json& value, const char* field) {
        if (!value.is_string()) throw std::invalid_argument(std::string("Expected gateway credential ") + field);
        const auto& variable = value.get_ref<const std::string&>();
        if (variable.empty() || variable.find_first_not_of(camo::characters::environment_variable) != std::string::npos)
            throw std::invalid_argument(std::string("Invalid gateway credential ") + field);
        auto key = env_value(variable.c_str());
        if (key.empty()) throw std::invalid_argument("Missing gateway key in " + variable);
        if (key.find_first_not_of(camo::characters::bearer_token) != std::string::npos)
            throw std::invalid_argument("Invalid gateway credential token");
        return key;
    };
    for (const auto& [name, original] : credentials.items()) {
        if (name.empty() || name.find_first_not_of(camo::characters::provider_name) != std::string::npos)
            throw std::invalid_argument("Invalid gateway credential name");
        if (!original.is_object()) throw std::invalid_argument("Expected gateway credential object");
        auto entry = original;
        if (!entry.contains("api_key_env")) throw std::invalid_argument("Expected gateway credential api_key_env");
        GatewayCredential credential;
        credential.api_key = token_from_env(entry.at("api_key_env"), "api_key_env");
        entry.erase("api_key_env");
        if (entry.contains("previous_api_key_env")) {
            credential.previous_api_key = token_from_env(entry.at("previous_api_key_env"), "previous_api_key_env");
            entry.erase("previous_api_key_env");
        }
        auto read_names = [&](const char* key, std::vector<std::string>& out) {
            if (!entry.contains(key)) return;
            const auto& names = entry.at(key);
            if (!names.is_array() || names.empty())
                throw std::invalid_argument(std::string("Expected gateway credential ") + key + " array");
            std::set<std::string> seen;
            for (const auto& value : names) {
                if (!value.is_string()) throw std::invalid_argument(std::string("Invalid gateway credential ") + key);
                auto text = value.get<std::string>();
                if (text.empty() || text.find_first_not_of(camo::characters::provider_name) != std::string::npos)
                    throw std::invalid_argument(std::string("Invalid gateway credential ") + key);
                if (!seen.insert(text).second)
                    throw std::invalid_argument(std::string("Duplicate gateway credential ") + key);
                out.push_back(std::move(text));
            }
            entry.erase(key);
        };
        read_names("projects", credential.projects);
        read_names("applications", credential.applications);
        auto read_limit = [&](const char* key, unsigned& field, unsigned maximum) {
            if (!entry.contains(key)) return;
            const auto& value = entry.at(key);
            if (!value.is_number_unsigned() || value == 0 || value > maximum)
                throw std::invalid_argument(std::string("Invalid gateway credential ") + key);
            field = value.get<unsigned>();
            entry.erase(key);
        };
        read_limit("requests_per_minute", credential.requests_per_minute, 100000);
        read_limit("max_concurrent_requests", credential.max_concurrent_requests, limits::max_connections);
        if (!entry.empty()) throw std::invalid_argument("Unknown gateway credential setting");
        settings.credentials.emplace(name, std::move(credential));
    }
    std::set<std::string> keys;
    for (const auto& [name, credential] : settings.credentials) {
        for (const auto* key : {&credential.api_key, &credential.previous_api_key}) {
            if (key->empty()) continue;
            if (!keys.insert(*key).second) throw std::invalid_argument("Duplicate gateway credential key");
        }
    }
    return settings;
}

PrivacySettings parse_privacy(Json options) {
    if (!options.is_object()) throw std::invalid_argument("Expected privacy object");
    PrivacySettings privacy;
    if (options.contains("unknown_fields")) {
        const auto value = options.at("unknown_fields");
        if (!value.is_string() || (value != "inspect" && value != "reject"))
            throw std::invalid_argument("Expected privacy.unknown_fields inspect or reject");
        privacy.unknown_fields = value == "reject" ? PrivacySettings::UnknownFields::reject
                                                    : PrivacySettings::UnknownFields::inspect;
        options.erase("unknown_fields");
    }
    if (options.contains("profile")) {
        const auto& value = options.at("profile");
        if (!value.is_string() || (value != "balanced" && value != "strict" && value != "maximum"))
            throw std::invalid_argument("Expected privacy.profile balanced, strict or maximum");
        privacy.profile = value.get<std::string>();
        options.erase("profile");
    }
    if (options.contains("media")) {
        const auto& value = options.at("media");
        if (!value.is_string() || (value != "inspect" && value != "reject" && value != "strip"))
            throw std::invalid_argument("Expected privacy.media inspect, reject or strip");
        if (value == "strip") privacy.media = PrivacySettings::Media::strip;
        else if (value == "reject") privacy.media = PrivacySettings::Media::reject;
        else privacy.media = PrivacySettings::Media::inspect;
        options.erase("media");
    }
    if (options.contains("ocr")) {
        const auto& ocr = options.at("ocr");
        if (!ocr.is_object()) throw std::invalid_argument("Expected privacy.ocr object");
        for (const auto& [key, value] : ocr.items()) {
            if (key == "command") {
                if (!value.is_array() || value.empty())
                    throw std::invalid_argument("Expected privacy.ocr.command nonempty string array");
                bool input_placeholder = false;
                for (const auto& item : value) {
                    if (!item.is_string() || item.get_ref<const std::string&>().empty())
                        throw std::invalid_argument("Expected privacy.ocr.command nonempty string array");
                    if (item.get_ref<const std::string&>().find("{input}") != std::string::npos)
                        input_placeholder = true;
                }
                if (!input_placeholder)
                    throw std::invalid_argument("privacy.ocr.command requires {input} placeholder");
                privacy.ocr_command = value.get<std::vector<std::string>>();
            } else if (key == "timeout_ms") {
                if (!value.is_number_integer() || value < 100 || value > 60000)
                    throw std::invalid_argument("Expected privacy.ocr.timeout_ms 100 to 60000");
                privacy.ocr_timeout_ms = value.get<unsigned>();
            } else if (key == "max_output_bytes") {
                if (!value.is_number_integer() || value < 1 || value > 16 * 1024 * 1024)
                    throw std::invalid_argument("Expected privacy.ocr.max_output_bytes 1 to 16777216");
                privacy.ocr_max_output_bytes = value.get<unsigned>();
            } else {
                throw std::invalid_argument("Unknown privacy.ocr setting");
            }
        }
        if (!ocr.contains("command"))
            throw std::invalid_argument("privacy.ocr requires command");
        options.erase("ocr");
    }
    if (options.contains("repeated_mentions")) {
        const auto& value = options.at("repeated_mentions");
        if (!value.is_boolean())
            throw std::invalid_argument("Expected privacy.repeated_mentions boolean");
        privacy.repeated_mentions = value.get<bool>();
        options.erase("repeated_mentions");
    }
    if (options.contains("relax_strict_detection")) {
        const auto& value = options.at("relax_strict_detection");
        if (!value.is_boolean())
            throw std::invalid_argument("Expected privacy.relax_strict_detection boolean");
        privacy.relax_strict_detection = value.get<bool>();
        options.erase("relax_strict_detection");
    }
    if (!options.empty()) throw std::invalid_argument("Unknown privacy setting");
    return privacy;
}

std::string url_part(CURLU* url, CURLUPart part) {
    char* value = nullptr;
    if (curl_url_get(url, part, &value, 0) != CURLUE_OK) return {};
    const std::unique_ptr<char, decltype(&curl_free)> owned(value, curl_free);
    return owned.get();
}

Provider make_provider(std::string base, std::string key) {
    if (base.find(char(0)) != std::string::npos) throw std::runtime_error("Invalid provider URL");
    while (base.ends_with('/')) base.pop_back();

    const std::unique_ptr<CURLU, decltype(&curl_url_cleanup)> url(curl_url(), curl_url_cleanup);
    if (!url || curl_url_set(url.get(), CURLUPART_URL, base.c_str(), CURLU_DISALLOW_USER) != CURLUE_OK ||
        base.find_first_of("?#") != std::string::npos) {
        throw std::runtime_error("Invalid provider base URL");
    }
    const auto scheme = url_part(url.get(), CURLUPART_SCHEME);
    const auto host = url_part(url.get(), CURLUPART_HOST);
    if (scheme != "https" && !(scheme == "http" && host == defaults::loopback_address)) {
        throw std::runtime_error("Provider URL requires HTTPS or HTTP on 127.0.0.1");
    }
    if (key.find_first_not_of(camo::characters::bearer_token) != std::string::npos) {
        throw std::runtime_error("Invalid provider bearer token");
    }
    auto upstream = url_part(url.get(), CURLUPART_URL);
    if (upstream.empty()) throw std::runtime_error("Invalid provider base URL");
    if (upstream.ends_with('/')) upstream.pop_back();
    Provider provider;
    provider.upstream_url = upstream;
    provider.base_url = upstream;
    provider.api_key = std::move(key);
    return provider;
}

Provider parse_provider(const Json& entry) {
    if (!entry.is_object() || !entry.contains("base_url") || !entry.at("base_url").is_string() ||
        entry.size() != 1 + entry.count("api_key_env") + entry.count("auth")) {
        throw std::runtime_error("Expected provider base_url and optional api_key_env");
    }
    std::string key;
    if (entry.contains("api_key_env")) {
        const auto& variable = entry.at("api_key_env").get_ref<const std::string&>();
        if (variable.empty() || variable.find_first_not_of(camo::characters::environment_variable) != std::string::npos) {
            throw std::runtime_error("Invalid api_key_env");
        }
        key = env_value(variable.c_str());
        if (key.empty()) throw std::runtime_error("Missing provider key in " + variable);
    }
    auto provider = make_provider(entry.at("base_url").get<std::string>(), std::move(key));
    provider.auth = entry.value("auth", "auto");
    if (provider.auth != "auto" && provider.auth != "bearer" && provider.auth != "x-api-key") {
        throw std::runtime_error("Invalid provider auth");
    }
    return provider;
}

std::vector<std::string> collect_issues(const Json& settings) {
    std::vector<std::string> issues;
    if (!settings.is_object()) {
        issues.emplace_back("Configuration must be a JSON object");
        return issues;
    }
    static const std::set<std::string_view> known{
        "server", "management", "codex_models", "providers", "default_provider",
        "sensitive_provider", "sensitive_mode", "enforcement", "fallback_provider", "responses", "messages", "gemini", "pseudonyms",
        "restore", "privacy", "secrets", "entropy", "parallelism",
        "cache", "ner", "project_rules", "provider_rules", "application_rules",
        "mcp_servers", "jobs", "notifications", "discovery", "encoded",
        "credentials", "json_context", "enabled", "disabled", "patterns", "builtin_actions", "allowlist",
        "gateway"
    };
    for (const auto& [key, value] : settings.items()) {
        if (!known.contains(key)) issues.emplace_back("Unknown configuration field: " + key);
    }
    auto attempt = [&](const char* name, auto&& operation) {
        try {
            operation();
        } catch (const Json::exception&) {
            issues.emplace_back(std::string(name) + ": Invalid setting value type");
        } catch (const std::exception& error) {
            issues.emplace_back(std::string(name) + ": " + error.what());
        }
    };
    if (settings.contains("server"))
        attempt("server", [&] { (void)parse_server(settings.at("server")); });
    if (settings.contains("management"))
        attempt("management", [&] { (void)parse_management(settings.at("management")); });
    if (settings.contains("privacy"))
        attempt("privacy", [&] { (void)parse_privacy(settings.at("privacy")); });
    std::optional<GatewaySettings> gateway;
    if (settings.contains("gateway"))
        attempt("gateway", [&] { gateway = parse_gateway(settings.at("gateway")); });
    if (settings.contains("credentials"))
        attempt("credentials", [&] { (void)load_credentials(settings); });
    if (settings.contains("json_context"))
        attempt("json_context", [&] { (void)load_json_context(settings); });
    const Json* providers = nullptr;
    if (settings.contains("providers")) {
        const auto& configured = settings.at("providers");
        if (!configured.is_object() || configured.empty()) {
            issues.emplace_back("providers: Expected named providers");
        } else {
            providers = &configured;
            for (const auto& [name, entry] : configured.items()) {
                if (name.empty() || name.find_first_not_of(camo::characters::provider_name) != std::string::npos)
                    issues.emplace_back("providers: Invalid provider name");
                else
                    attempt(("providers." + name).c_str(), [&] { (void)parse_provider(entry); });
            }
            const auto primary = settings.contains("default_provider") ? settings.at("default_provider") : Json("");
            if (!primary.is_string())
                issues.emplace_back("providers: default_provider must be a string");
            else if (!configured.contains(primary.get<std::string>()))
                issues.emplace_back("providers: Set default_provider to a configured name");
        }
    }
    if (!providers && settings.contains("default_provider")) {
        if (!settings.at("default_provider").is_string())
            issues.emplace_back("providers: default_provider must be a string");
        else
            issues.emplace_back("providers: default_provider requires providers");
    }
    for (const char* alias : {"fallback_provider", "responses", "messages", "gemini"}) {
        if (!settings.contains(alias)) continue;
        const auto& value = settings.at(alias);
        if (!value.is_string())
            issues.emplace_back(std::string("providers: ") + alias + " must be a string");
        else if (!providers)
            issues.emplace_back(std::string("providers: ") + alias + " requires providers");
        else if (!providers->contains(value.get<std::string>()))
            issues.emplace_back(std::string("providers: Set ") + alias + " to a configured name");
    }
    if (settings.contains("sensitive_provider")) {
        const auto& sensitive = settings.at("sensitive_provider");
        if (!sensitive.is_string())
            issues.emplace_back("providers: sensitive_provider must be a string");
        else if (!providers)
            issues.emplace_back("providers: sensitive_provider requires providers");
        else if (!providers->contains(sensitive.get<std::string>()))
            issues.emplace_back("providers: Set sensitive_provider to a configured name");
    }
    if (settings.contains("sensitive_mode")) {
        const auto& mode = settings.at("sensitive_mode");
        if (!mode.is_string() || (mode != "mask" && mode != "route"))
            issues.emplace_back("providers: sensitive_mode must be mask or route");
        if (!settings.contains("sensitive_provider"))
            issues.emplace_back("providers: sensitive_mode requires sensitive_provider");
    }
    if (settings.contains("enforcement")) {
        const auto& enforcement = settings.at("enforcement");
        if (!enforcement.is_string() ||
            (enforcement != "enforce" && enforcement != "shadow" && enforcement != "passthrough"))
            issues.emplace_back("enforcement: must be enforce, shadow or passthrough");
    }
    if (settings.contains("parallelism")) {
        const auto& parallelism = settings.at("parallelism");
        if (!parallelism.is_object()) {
            issues.emplace_back("parallelism: Invalid parallelism settings");
        } else if (parallelism.contains("parallel_strategy")) {
            const auto& strategy = parallelism.at("parallel_strategy");
            if (!strategy.is_string() ||
                (strategy != "serial" && strategy != "lpt" && strategy != "adaptive"))
                issues.emplace_back("parallelism: parallel_strategy must be serial, lpt or adaptive");
        }
    }
    if (settings.contains("codex_models")) {
        const auto& models = settings.at("codex_models");
        if (!models.is_array()) issues.emplace_back("codex_models: Expected an array");
        else for (const auto& model : models) {
            if (!model.is_object() || !model.contains("slug") || !model.at("slug").is_string())
                issues.emplace_back("codex_models: Each Codex model needs a slug");
        }
    }
    auto scope_names = [&](const char* key) {
        std::set<std::string> names;
        if (!settings.contains(key) || !settings.at(key).is_object()) return names;
        for (const auto& [name, rules] : settings.at(key).items()) names.insert(name);
        return names;
    };
    if (gateway) {
        const auto projects = scope_names("project_rules");
        const auto applications = scope_names("application_rules");
        for (const auto& [name, credential] : gateway->credentials) {
            for (const auto& project : credential.projects)
                if (!projects.contains(project))
                    issues.emplace_back("Unknown gateway project scope: " + project);
            for (const auto& application : credential.applications)
                if (!applications.contains(application))
                    issues.emplace_back("Unknown gateway application scope: " + application);
        }
    }
    if (settings.contains("allowlist")) {
        const auto& allowlist = settings.at("allowlist");
        if (allowlist.is_object() && allowlist.contains("custom") && allowlist.at("custom").is_object()) {
            const Json* patterns = settings.contains("patterns") && settings.at("patterns").is_object()
                ? &settings.at("patterns") : nullptr;
            for (const auto& [name, values] : allowlist.at("custom").items()) {
                if (!patterns || !patterns->contains(name))
                    issues.emplace_back("Unknown allowlisted custom rule");
            }
        }
    }
    return issues;
}

} // namespace camo::config_parse
