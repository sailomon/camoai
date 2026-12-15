#include "config.hpp"
#include <sys/stat.h>
#include <unistd.h>
#include <cerrno>
#include <set>
#include "discovery.hpp"
#include "observation.hpp"
#include "jobs.hpp"
#include "detection_cache.hpp"
#include "work_sharing.hpp"
#include "constants.hpp"

#include <curl/curl.h>

#include <algorithm>
#include <charconv>
#include <cstdlib>
#include <fstream>
#include <memory>
#include <stdexcept>

namespace camo {
namespace {

std::string env(const char* name, const char* fallback = "") {
    if (const auto* value = std::getenv(name)) return value;
    return fallback;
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
    const auto workers = read("workers", defaults::workers, limits::max_workers);
    const auto total_timeout = read("upstream_timeout_seconds", defaults::upstream_timeout_seconds, limits::max_timeout_seconds);
    ServerSettings server{
        static_cast<unsigned short>(read("port", defaults::port, limits::max_port, 0)),
        workers,
        read("max_concurrent_requests", std::min(workers, defaults::max_concurrent_requests), workers),
        read("connect_timeout_seconds", std::min(defaults::connect_timeout_seconds, total_timeout), total_timeout),
        total_timeout,
        std::chrono::seconds(read("client_timeout_seconds", defaults::client_timeout_seconds, limits::max_timeout_seconds)),
        read("max_header_bytes", defaults::header_bytes, limits::max_header_bytes),
        read("max_request_bytes", defaults::request_bytes, limits::max_payload_bytes),
        read("max_response_bytes", defaults::response_bytes, limits::max_payload_bytes),
        read("max_sse_event_bytes", defaults::sse_event_bytes, limits::max_payload_bytes)
    };
    if (!options.empty()) throw std::runtime_error("Unknown server setting: " + options.begin().key());
    return server;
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
    return {upstream, std::move(key)};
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
        key = env(variable.c_str());
        if (key.empty()) throw std::runtime_error("Missing provider key in " + variable);
    }
    auto provider = make_provider(entry.at("base_url").get<std::string>(), std::move(key));
    provider.auth = entry.value("auth", "auto");
    if (provider.auth != "auto" && provider.auth != "bearer" && provider.auth != "x-api-key") {
        throw std::runtime_error("Invalid provider auth");
    }
    return provider;
}

} // namespace

Config config_from_env(std::shared_ptr<WorkSharing> scheduler) {
    return config_from_env(std::move(scheduler), false);
}

Config config_from_env(std::shared_ptr<WorkSharing> scheduler, bool classify) {
    Json settings = Json::object();
    const auto path = env("CAMOAI_CONFIG");
    if (!path.empty()) {
        std::ifstream file(path);
        if (!file) throw std::runtime_error("Cannot open CAMOAI_CONFIG");
        std::vector<std::set<std::string>> keys;
        auto unique_keys = [&](int, Json::parse_event_t event, Json& value) {
            using Event = Json::parse_event_t;
            if (event == Event::object_start) keys.emplace_back();
            if (event == Event::object_end) keys.pop_back();
            if (event == Event::key && !keys.back().insert(value.get<std::string>()).second)
                throw std::invalid_argument("Duplicate configuration key");
            return true;
        };
        settings = Json::parse(file, unique_keys, false);
        if (!settings.is_object()) throw std::runtime_error("Invalid CAMOAI_CONFIG JSON object");
    }
    Config config{parse_server(settings.value("server", Json::object())), {}, {}};
    settings.erase("server");
    if (settings.contains("management")) {
        auto options = settings.at("management");
        if (!options.is_object()) throw std::invalid_argument("Expected management object");
        auto& m = config.management;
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
            const auto key = env(variable.c_str());
            if (key.empty() ||
                key.find_first_not_of(characters::bearer_token) != std::string::npos)
                throw std::invalid_argument("Missing or invalid management key");
            m.bearer = "Bearer " + key;
        }
        for (auto k : {"enabled","api_key_env","logs","audit","include_timings","include_detection_counts","level"})
            options.erase(k);
        if (!options.empty()) throw std::invalid_argument("Unknown management setting");
        settings.erase("management");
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
        const auto [end, error] = std::from_chars(port_text.data(), last, config.server.port);
        if (error != std::errc{} || end != last) {
            throw std::runtime_error("CAMOAI_PORT must be between 0 and 65535");
        }
    }
    const std::string endpoint = "/v1/chat/completions";
    if (settings.contains("providers")) {
        const auto& providers = settings.at("providers");
        if (!providers.is_object() || providers.empty()) throw std::runtime_error("Expected named providers");
        const auto primary = settings.value("default_provider", "");
        if (!providers.contains(primary)) throw std::runtime_error("Set default_provider to a configured name");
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
            if (name == primary) config.routes.emplace(endpoint, provider);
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
    if (settings.contains("pseudonyms")) {
        const auto& policy = settings.at("pseudonyms");
        if (!policy.is_object() || policy.size() != 1 || !policy.contains("key_env")) {
            throw std::invalid_argument("Expected pseudonyms.key_env");
        }
        const auto variable = policy.at("key_env").get<std::string>();
        if (variable.empty() || variable.find_first_not_of(characters::environment_variable) != std::string::npos) {
            throw std::invalid_argument("Invalid pseudonyms.key_env");
        }
        config.pseudonym_key = parse_pseudonym_key(env(variable.c_str()));
        settings.erase("pseudonyms");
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
        auto options = settings.at("privacy");
        if (!options.is_object()) throw std::invalid_argument("Expected privacy object");
        for (auto key : {"unknown_fields"}) {
            if (options.contains(key)) {
                const auto value = options.at(key);
                if (!value.is_string() || (value != "inspect" && value != "reject"))
                    throw std::invalid_argument("Expected privacy.unknown_fields inspect or reject");
                policy.privacy.unknown_fields = value == "reject" ? PrivacySettings::UnknownFields::reject
                                                                   : PrivacySettings::UnknownFields::inspect;
                options.erase(key);
            }
        }
        if (!options.empty()) throw std::invalid_argument("Unknown privacy setting");
        settings.erase("privacy");
    }
    policy.initialize = [rules](Masking& masking) { masking.restore_rules = rules; };
    configure_discovery(settings, std::filesystem::path(path).parent_path(), policy);
    policy.tool_guard = load_tool_guard(settings.value("tool_guard", Json::object()));
    settings.erase("tool_guard");
    config.parallelism = settings.value("parallelism", Json::object());
    policy.workers = scheduler ? scheduler : std::make_shared<WorkSharing>(config.parallelism, config.server.workers);
    policy.cache = std::make_shared<DetectionCache>(settings.value("cache", Json::object()));
    settings.erase("parallelism");
    settings.erase("cache");
    if (settings.contains("ner")) {
        policy.detector = load_ner(settings.at("ner"), std::filesystem::path(path).parent_path(), policy.workers);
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
    const auto& management = config.management;
    policy.patterns = camo::load_patterns(settings, classify || (!management.bearer.empty() && management.audit && management.counts));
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
    return config;
}

} // namespace camo
