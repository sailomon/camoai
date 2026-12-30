// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "internal.hpp"
#include "masking/identifiers/catalog.hpp"

#include "core/constants.hpp"
#include "detection/adaptive_scheduler.hpp"
#include "masking/masking.hpp"
#include "detection/source_symbols.hpp"

#include <re2/re2.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <numeric>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

namespace camo::detail {

namespace {

std::string definition_digest(PatternAction action, std::string_view expression) {
    std::uint64_t hash = 1469598103934665603ULL;
    auto mix = [&](unsigned char value) {
        hash ^= value;
        hash *= 1099511628211ULL;
    };
    mix(static_cast<unsigned char>(static_cast<int>(action)));
    for (const char c : expression) mix(static_cast<unsigned char>(c));
    static constexpr char digits[] = "0123456789abcdef";
    std::string out(16, '0');
    for (int i = 15; i >= 0; --i) {
        out[static_cast<std::size_t>(i)] = digits[hash & 0xf];
        hash >>= 4;
    }
    return out;
}

std::size_t expression_cost(std::string_view expression) {
    std::size_t cost = 10000 + expression.size() * 200;
    for (const char c : expression) {
        if (c == '|') cost += 1500;
        else if (c == '*' || c == '+') cost += 750;
        else if (c == '[' || c == '(') cost += 300;
        else if (c == '\\') cost += 100;
    }
    return cost;
}

std::size_t builtin_cost(std::string_view name, std::string_view expression) {
    struct Weight { std::string_view name; std::size_t cost_ns; };
    // Scanner costs measured per detector on a representative 11 KiB prompt
    // (incremental mask time over the baseline pipeline, microseconds * 1000).
    static constexpr Weight measured[] = {
        {"private_key", 71583}, {"email", 61917}, {"openai", 71708},
        {"aws", 70583}, {"github", 132291}, {"gitlab", 49958},
        {"azure", 77208}, {"google", 137458}, {"api_key", 141542},
        {"cookie_header", 149124}, {"stripe", 73499}, {"connection_string", 139208},
        {"github_pat", 50792}, {"slack", 50791}, {"jwt", 70749},
        {"uuid", 79291}, {"cookie_pair", 82458}, {"phone", 96583},
        {"ipv4", 46833}, {"ipv6", 94083}, {"mac_address", 99333},
        {"payment_card", 63749}, {"iban", 70250}, {"bic_swift", 146625},
        {"vin", 85583}, {"imei", 87083}, {"iccid", 85750},
        {"pesel", 44208},
        {"nip", 47291}, {"regon", 43833}, {"ssn", 43333},
        {"bearer", 80166}, {"calendar_date", 109124},
        {"filesystem_path", 363666}, {"crypto_wallet", 146499},
        {"de_steuer_id", 38583}, {"de_ust_idnr", 33791},
        {"fr_nir", 65833}, {"fr_siren", 34166}, {"fr_siret", 99666},
        {"es_dni", 38708}, {"it_codice_fiscale", 36999}, {"it_partita_iva", 34166},
        {"nl_bsn", 34166}, {"pt_nif", 34249}, {"sv_personnummer", 35041},
        {"sv_organisationsnummer", 36333}, {"uk_nino", 37208},
        {"uk_nhs", 64291}, {"uk_utr", 38166},
    };
    for (const auto& weight : measured) {
        if (weight.name == name) return weight.cost_ns;
    }
    return 70000 + expression_cost(expression) / 2;
}

} // namespace

Patterns build_patterns(const Json& config, bool classify,
                        const CredentialSettings* configured, std::size_t regex_shards,
                        ParallelStrategy strategy,
                        std::shared_ptr<AdaptiveWeights> adaptive_weights) {
    std::map<std::string, std::string> builtins = {
        {"private_key", R"((?s:-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----[A-Za-z0-9+/=\r\n]+?-----END (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----))"},
        {"email", R"([A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b)"},
        {"openai", R"(\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{16,})"},
        {"aws", R"(\b(?:AKIA|ASIA)[A-Z0-9]{16})"},
        {"github", R"(\bgh[pousr]_[A-Za-z0-9]{20,})"},
        {"gitlab", R"(\bgl(?:pat|rt|dt|ptt|cbt|ft|soat|agent)-[A-Za-z0-9_-]{16,})"},
        {"azure", R"((?i:\b(?:accountkey|sharedaccesskey)\s*=\s*[A-Za-z0-9+/]{20,}={0,2}|\b[A-Za-z0-9]{75}AZDO[A-Za-z0-9]{5}\b|\b[?&]sig=[A-Za-z0-9%_+/.=-]{20,}))"},
        {"google", R"(\b(?:AIza[0-9A-Za-z_-]{20,}|ya29\.[0-9A-Za-z_.-]{16,}|GOCSPX-[0-9A-Za-z_-]{16,}))"},
        {"api_key", R"RE((?i:\b(?:sl\.[A-Za-z0-9_-]{16,}|lnkd-[A-Za-z0-9_-]{16,}|fb-[A-Za-z0-9_-]{16,}|sk-ant-[A-Za-z0-9_-]{16,}|(?:pk|rk)_(?:live|test)_[A-Za-z0-9_-]{16,}|npm_[A-Za-z0-9]{20,}|pypi-[A-Za-z0-9_-]{20,}|hf_[A-Za-z0-9]{20,})))RE"},
        {"cookie_header", R"RE((?i:\b(?:set-)?cookie\s*[:=]\s*[^\r\n]*=[^\r\n]+))RE"},
        {"stripe", R"(\b(?:[sr]k_(?:test|live)_|whsec_)[0-9a-zA-Z]{16,})"},
        {"connection_string", R"((?i:\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|mssql)://[^\s/"'<>]*:[^\s"'<>]+@[^\s"'<>]+|\b(?:password|pwd)\s*=\s*(?:"[^"]+"|'[^']+'|[^;\s"']+)))"},
        {"github_pat", R"(\bgithub_pat_[A-Za-z0-9_]{20,})"},
        {"slack", R"(\bxox[baprs]-[A-Za-z0-9-]{10,})"},
        {"atlassian", R"(\b(?:ATATT3|ATCTT3)[A-Za-z0-9_\-=]{180,})"},
        {"azure_ad_secret", {}},
        {"teams_webhook", R"((?i:https://[a-z0-9]+\.webhook\.office\.com/webhookb2/[a-z0-9]{8}-(?:[a-z0-9]{4}-){3}[a-z0-9]{12}@[a-z0-9]{8}-(?:[a-z0-9]{4}-){3}[a-z0-9]{12}/incomingwebhook/[a-z0-9]{32}/[a-z0-9]{8}-(?:[a-z0-9]{4}-){3}[a-z0-9]{12}))"},
        {"sendgrid", R"(\bSG\.[A-Za-z0-9=_\-.]{66})"},
        {"shopify", R"(\bshp(?:at|ca|pa|ss)_[A-Fa-f0-9]{32}\b)"},
        {"digitalocean", R"((?i:\b(?:dop|doo|dor)_v1_[a-f0-9]{64}\b))"},
        {"mapbox", R"(\b(?:pk|sk)\.[A-Za-z0-9]{60}\.[A-Za-z0-9]{22}\b)"},
        {"notion", R"(\bntn_[0-9]{11}[A-Za-z0-9]{35}\b)"},
        {"linear", R"(\blin_api_[A-Za-z0-9]{40}\b)"},
        {"hashicorp", R"(\b(?:hvs\.[A-Za-z0-9_-]{90,120}|hvb\.[A-Za-z0-9_-]{138,300}|hvr\.[A-Za-z0-9_-]{90,300}|[A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9_\-=]{60,70}))"},
        {"postman", R"(\bPMAK-[a-fA-F0-9]{24}-[a-fA-F0-9]{34}\b)"},
        {"square", R"(\b(?:sq0atp-|sq0csp-|EAAA)[A-Za-z0-9_-]{22,60})"},
        {"databricks", R"(\bdapi[a-f0-9]{32}(?:-\d)?\b)"},
        {"grafana", R"(\bglsa_[A-Za-z0-9]{32}_[A-Fa-f0-9]{8}\b)"},
        {"docker", {}},
        {"doppler", R"(\bdp\.(?:pt|st|ct)\.[A-Za-z0-9]{43}\b)"},
        {"onepassword", R"(\bops_eyJ[A-Za-z0-9+/]{250,}={0,3})"},
        {"mailchimp", R"(\b[a-fA-F0-9]{32}-us\d{1,2}\b)"},
        {"groq", R"(\bgsk_[A-Za-z0-9]{52}\b)"},
        {"perplexity", R"(\bpplx-[A-Za-z0-9]{48}\b)"},
        {"jwt", R"(\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)"},
        {"uuid", {}},
        {"cookie_pair", {}},
        {"phone", {}},
        {"ipv4", {}},
        {"ipv6", {}},
        {"mac_address", {}},
        {"payment_card", {}},
        {"iban", {}},
        {"bic_swift", {}},
        {"vin", {}},
        {"imei", {}},
        {"iccid", {}},
        {"pesel", {}},
        {"nip", {}},
        {"regon", {}},
        {"ssn", {}},
        {"bearer", {}},
        {"calendar_date", {}},
        {"credential", {}},
        {"filesystem_path", {}},
        {"crypto_wallet", {}},
        {"de_steuer_id", {}},
        {"de_ust_idnr", {}},
        {"fr_nir", {}},
        {"fr_siren", {}},
        {"fr_siret", {}},
        {"es_dni", {}},
        {"it_codice_fiscale", {}},
        {"it_partita_iva", {}},
        {"nl_bsn", {}},
        {"pt_nif", {}},
        {"sv_personnummer", {}},
        {"sv_organisationsnummer", {}},
        {"uk_nino", {}},
        {"uk_nhs", {}},
        {"uk_utr", {}},
    };
    auto named = [](std::string name) {
        return [name = std::move(name)](std::string_view text, std::size_t start, std::size_t end) {
            return id::validate_identifier(name, text, start, end);
        };
    };
    const auto phone_expression = [] {
        const std::string extension = R"((?:[ \t]*(?:ext\.?|x)[ \t]*\d{1,6})?)";
        return "(?i:(?:" +
            std::string(R"(\+\d[\d ().-]{5,}\d)") +
            R"(|\b00\d[\d ().-]{5,}\d)" +
            R"(|\(\d{3}\)[ .-]?\d{3}[-. ]\d{4})" +
            R"(|\b\d{3}[-. ]\d{3}[-. ]\d{4}\b)" +
            R"(|\b\d{3}[-. ]\d{4}\b)" +
            R"(|\b\d{2}[-. ]\d{3}[-. ]\d{2}[-. ]\d{2}\b)" +
            R"(|\b\d{3}[-. ]\d{2}[-. ]\d{2}[-. ]\d{2}\b)" +
            R"(|\b\d{2}[-. ]\d{2}[-. ]\d{2}[-. ]\d{2}\b)" +
            ")" + extension + ")";
    }();
    const auto cookie_pair_expression = [] {
        const std::string name =
            R"((?:(?:JSESSIONID|PHPSESSID|ASP\.NET_SessionId|ASPSESSIONID[A-Z0-9]*|sessionid|sessid|authtoken|accesstoken|refreshtoken|idtoken|sessiontoken|csrftoken|xsrftoken)|(?:[_.-]*(?:[A-Za-z0-9]+[_.-])*(?:session|auth|token|sid)(?:[_.-][A-Za-z0-9]+)*)))";
        const std::string attribute =
            R"((?:Path|Domain|Expires|Max-Age|HttpOnly|Secure|SameSite))";
        return "(?i:(\\b" + name + "=([^;\\s]+)[ \\t]*;[ \\t]*" +
               attribute + "\\b(?:=[^;\\r\\n]*)?))";
    }();
    std::map<std::string, Deterministic> deterministic = {
        {"docker", {R"(\bdckr_pat_[A-Za-z0-9_-]{27})",
                    validate_docker_token, PatternAction::redact}},
        {"azure_ad_secret", {R"([A-Za-z0-9_~.]{3}\dQ~[A-Za-z0-9_~.-]{31,34})",
                             validate_azure_ad_secret, PatternAction::redact}},
        {"uuid", {
            R"((?i:\b[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\b))",
            validate_uuid
        }},
        {"cookie_pair", {cookie_pair_expression, {}, PatternAction::mask, 2, {2}}},
        {"phone", {phone_expression, validate_phone}},
        {"ipv4", {R"(\b(?:\d{1,3}\.){3}\d{1,3}\b)", validate_ipv4}},
        {"ipv6", {R"((?i:[0-9a-f:]*:[0-9a-f:]*[0-9a-f](?:\.[0-9]{1,3}){0,3}))", validate_ipv6}},
        {"mac_address", {R"((?i:\b(?:[0-9a-f]{2}(?::[0-9a-f]{2}){5}|[0-9a-f]{2}(?:-[0-9a-f]{2}){5}|[0-9a-f]{2}(?: [0-9a-f]{2}){5}|[0-9a-f]{4}(?:\.[0-9a-f]{4}){2})\b))", validate_mac_address}},
        {"payment_card", {R"(\b(?:\d[ -]?){12,18}\d\b)", validate_credit_card}},
        {"iban", {R"(\b[A-Za-z]{2}\d{2}(?:[A-Za-z0-9]{11,30}|(?: [A-Za-z0-9]{4}){2,7}(?: [A-Za-z0-9]{1,4})?)\b)", validate_iban}},
        {"bic_swift", {R"((?i:\b[A-Z]{4}[A-Z]{2}[A-Z0-9]{2}(?:[A-Z0-9]{3})?\b))", validate_bic_swift}},
        {"vin", {R"(\b[A-HJ-NPR-Z0-9]{17}\b)", validate_vin}},
        {"imei", {R"(\b\d{15}\b)", validate_imei}},
        {"iccid", {R"(\b89\d{16,20}\b)", validate_iccid}},
        {"pesel", {R"(\b\d{11}\b)", validate_pesel}},
        {"nip", {R"(\b(?:\d{3}-\d{3}-\d{2}-\d{2}|\d{3}-\d{2}-\d{2}-\d{3}|\d{10})\b)", validate_nip}},
        {"regon", {R"(\b(?:\d{14}|\d{9})\b)", validate_regon}},
        {"ssn", {R"(\b\d{3}-\d{2}-\d{4}\b)", named("us_ssn")}},
        {"bearer", {
            R"RE((?i:(\bBearer\s+([A-Za-z0-9._~+/=-]{12,}))))RE",
            validate_bearer_token, PatternAction::redact, 2, {2}
        }},
        {"calendar_date", {calendar_date_expression(), validate_calendar_date}},
        {"filesystem_path", {{}, {}, PatternAction::mask}},
        {"crypto_wallet", {R"((?:\b(?:bc1|BC1)[02-9ac-hj-np-zAC-HJ-NP-Z]{11,71}\b|\b[13][1-9A-HJ-NP-Za-km-z]{24,33}\b|\b0x[0-9a-fA-F]{40}\b|\bT[1-9A-HJ-NP-Za-km-z]{33}\b))", validate_crypto_wallet}},
        {"de_steuer_id", {{}, named("de_steuer_id"), PatternAction::mask}},
        {"de_ust_idnr", {{}, named("de_ust_idnr"), PatternAction::mask}},
        {"fr_nir", {{}, named("fr_nir"), PatternAction::mask}},
        {"fr_siren", {{}, named("fr_siren"), PatternAction::mask}},
        {"fr_siret", {{}, named("fr_siret"), PatternAction::mask}},
        {"es_dni", {{}, named("es_dni"), PatternAction::mask}},
        {"it_codice_fiscale", {{}, named("it_codice_fiscale"), PatternAction::mask}},
        {"it_partita_iva", {{}, named("it_partita_iva"), PatternAction::mask}},
        {"nl_bsn", {{}, named("nl_bsn"), PatternAction::mask}},
        {"pt_nif", {{}, named("pt_nif"), PatternAction::mask}},
        {"sv_personnummer", {{}, named("sv_personnummer"), PatternAction::mask}},
        {"sv_organisationsnummer", {{}, named("sv_organisationsnummer"), PatternAction::mask}},
        {"uk_nino", {{}, named("uk_nino"), PatternAction::mask}},
        {"uk_nhs", {{}, named("uk_nhs"), PatternAction::mask}},
        {"uk_utr", {{}, named("uk_utr"), PatternAction::mask}},
    };
    if (!config.is_object()) throw std::runtime_error("Expected a JSON object in CAMOAI_CONFIG");
    for (const auto& key : config.items()) {
        if (key.key() != "enabled" && key.key() != "disabled" && key.key() != "patterns" &&
            key.key() != "builtin_actions" && key.key() != "allowlist") {
            throw std::runtime_error("Unknown CAMOAI_CONFIG field: " + key.key());
        }
    }
    const auto enabled = config.value("enabled", Json::array());
    const auto disabled = config.value("disabled", Json::array());
    const auto custom = config.value("patterns", Json::object());
    if (!enabled.is_array() || !disabled.is_array() || !custom.is_object()) {
        throw std::runtime_error("Expected enabled and disabled arrays and a patterns object");
    }
    static const std::set<std::string> default_disabled = {"nl_bsn", "regon", "calendar_date", "bic_swift"};
    std::set<std::string> enabled_names;
    for (const auto& name : enabled) {
        if (!name.is_string()) throw std::runtime_error("Unknown or repeated enabled detector");
        const auto detector = name.get<std::string>();
        if (!default_disabled.contains(detector) || !enabled_names.insert(detector).second) {
            throw std::runtime_error("Unknown or repeated enabled detector");
        }
    }
    for (const auto& detector : default_disabled) {
        if (!enabled_names.contains(detector)) builtins.erase(detector);
    }
    std::set<std::string> disabled_names;
    for (const auto& name : disabled) {
        if (!name.is_string()) throw std::runtime_error("Unknown or repeated disabled detector");
        const auto detector = name.get<std::string>();
        if (!disabled_names.insert(detector).second ||
            (!builtins.erase(detector) &&
             !(default_disabled.contains(detector) && !enabled_names.contains(detector)))) {
            throw std::runtime_error("Unknown or repeated disabled detector");
        }
    }
    const auto credentials = configured ? *configured : default_credentials();
    const auto actions = config.value("builtin_actions", Json::object());
    if (!actions.is_object()) throw std::invalid_argument("Expected a builtin_actions object");
    for (const auto& [name, value] : actions.items()) {
        if (!builtins.contains(name)) throw std::invalid_argument("Unknown or disabled built-in rule");
        pattern_action(value);
    }

    const auto allow = config.value("allowlist", Json::object());
    if (!allow.is_object() || allow.size() != allow.count("builtin") + allow.count("custom"))
        throw std::invalid_argument("Expected builtin or custom allowlist");
    const auto builtin_allow = allow.value("builtin", Json::object());
    const auto custom_allow = allow.value("custom", Json::object());
    if (!builtin_allow.is_object() || !custom_allow.is_object())
        throw std::invalid_argument("Expected allowlist objects");
    auto exceptions = [](const Json& values, PatternAction action) {
        if (!values.is_array() || values.empty() || action != PatternAction::mask)
            throw std::invalid_argument("Allowlist requires a mask rule and exact values");
        auto result = std::make_shared<Pattern::Exceptions>();
        for (const auto& entry : values) {
            if (!entry.is_string() || entry.get_ref<const std::string&>().empty())
                throw std::invalid_argument("Invalid allowlist entry");
            result->insert(entry.get<std::string>());
        }
        return result;
    };

    // Different actions must scan independently so a longer mask cannot hide a block.
    // Combined expressions can be split into independent shards so idle workers
    // process separate detectors in parallel instead of scanning one huge regex.
    struct Candidate { std::string name; std::string expression; GuardPtr guard; std::size_t cost = 0; };
    struct ActionGroup { PatternAction action; std::vector<Candidate> candidates; std::size_t shards = 1; };
    std::vector<ActionGroup> action_groups;
    std::size_t detectors_total = 0;
    for (auto action : {PatternAction::mask, PatternAction::redact, PatternAction::block, PatternAction::flag}) {
        ActionGroup group{action, {}};
        for (const auto& [name, pattern] : builtins) {
            if (name == "credential" || deterministic.contains(name)) continue;
            const auto selected = actions.contains(name) ? pattern_action(actions.at(name)) : builtin_default_action(name);
            if (selected != action || builtin_allow.contains(name)) continue;
            group.candidates.push_back({name, pattern, builtin_prefilter(name), builtin_cost(name, pattern)});
        }
        if (!group.candidates.empty()) {
            detectors_total += group.candidates.size();
            action_groups.push_back(std::move(group));
        }
    }
    const bool adaptive = strategy == ParallelStrategy::adaptive;
    // LPT can merge an action group into a single alternation shard: one scan over
    // the text is cheaper than several shards scanning independently, and the OR
    // guard still skips the whole group cheaply when no member prefilter matches.
    // Keep splitting when the other tasks alone cannot fill the worker budget.
    std::size_t other_tasks = custom.size();
    for (const auto& [name, rule] : deterministic)
        if (builtins.contains(name)) ++other_tasks;
    const bool merge_lpt_groups = strategy == ParallelStrategy::lpt &&
        other_tasks + action_groups.size() >= std::max<std::size_t>(1, regex_shards);
    std::vector<AdaptiveDetector> adaptive_detectors;
    std::vector<AdaptiveShardLayout> adaptive_layouts;
    const auto target_shards = std::max<std::size_t>(1, std::min(regex_shards, detectors_total));
    std::size_t extra_shards = target_shards > action_groups.size()
        ? target_shards - action_groups.size() : 0;
    auto group_cost = [](const ActionGroup& group) {
        std::size_t total = 0;
        for (const auto& candidate : group.candidates) total += candidate.cost;
        return total;
    };
    if (strategy != ParallelStrategy::serial) {
        while (extra_shards > 0) {
            ActionGroup* best = nullptr;
            std::size_t best_load = 0;
            std::size_t best_cost = 0;
            for (auto& group : action_groups) {
                if (group.shards >= group.candidates.size()) continue;
                const auto total = group_cost(group);
                const auto load = (total + group.shards - 1) / group.shards;
                if (load > best_load ||
                    (load == best_load && best &&
                     (total > best_cost ||
                      (total == best_cost && group.candidates.size() > best->candidates.size())))) {
                    best = &group;
                    best_load = load;
                    best_cost = total;
                }
            }
            if (!best) break;
            ++best->shards;
            --extra_shards;
        }
    } else {
        while (extra_shards > 0) {
            ActionGroup* best = nullptr;
            std::size_t best_load = 0;
            for (auto& group : action_groups) {
                if (group.shards >= group.candidates.size()) continue;
                const auto load = (group.candidates.size() + group.shards - 1) / group.shards;
                if (load > best_load || (load == best_load && best && group.candidates.size() >
                                                                 best->candidates.size())) {
                    best = &group;
                    best_load = load;
                }
            }
            if (!best) break;
            ++best->shards;
            --extra_shards;
        }
    }
    Patterns patterns;
    auto groups = std::make_shared<std::vector<std::string>>();
    auto add_shard = [&](const ActionGroup& group, const std::vector<const Candidate*>& members) {
        const auto offset = static_cast<unsigned>(groups->size());
        std::string combined;
        std::string only_name;
        bool guardable = true;
        std::vector<GuardPtr> guards;
        std::size_t cost = 0;
        for (std::size_t i = 0; i < members.size(); ++i) {
            const auto& candidate = *members[i];
            cost += candidate.cost;
            only_name = i == 0 ? candidate.name : std::string{};
            if (candidate.guard) guards.push_back(candidate.guard);
            else guardable = false;
            if (!combined.empty()) combined += '|';
            if (classify) {
                groups->push_back(candidate.name);
                combined += "(" + candidate.expression + ")";
            } else combined += candidate.expression;
        }
        const auto count = members.size();
        Pattern pattern{compile("builtins", combined), groups, count, group.action, offset};
        if (guardable && !guards.empty()) pattern.guard = combine_guards(std::move(guards));
        if (count == 1 && !only_name.empty()) pattern.fast_scanner = fast_scanner_for(only_name);
        pattern.estimated_cost = cost;
        patterns.push_back(std::move(pattern));
    };
    for (const auto& group : action_groups) {
        if (adaptive) {
            // Adaptive mode executes one compiled detector at a time inside each
            // shard so steady_clock timings can be attributed per detector.
            std::vector<Pattern> components;
            std::vector<std::string> component_ids;
            components.reserve(group.candidates.size());
            component_ids.reserve(group.candidates.size());
            for (const auto& candidate : group.candidates) {
                const auto offset = static_cast<unsigned>(groups->size());
                if (classify) groups->push_back(candidate.name);
                const auto expression = classify
                    ? "(" + candidate.expression + ")"
                    : candidate.expression;
                Pattern component{compile(candidate.name, expression), groups, 1,
                                  group.action, offset};
                if (candidate.guard) component.guard = candidate.guard;
                component.fast_scanner = fast_scanner_for(candidate.name);
                component.estimated_cost = candidate.cost;
                component.detector_id = "builtin:" + candidate.name;
                component_ids.push_back(component.detector_id);
                components.push_back(std::move(component));
            }
            std::vector<std::vector<std::size_t>> shards(group.shards);
            std::vector<std::size_t> loads(group.shards, 0);
            std::vector<std::size_t> order(group.candidates.size());
            std::iota(order.begin(), order.end(), std::size_t{0});
            std::stable_sort(order.begin(), order.end(), [&](std::size_t a, std::size_t b) {
                if (group.candidates[a].cost != group.candidates[b].cost)
                    return group.candidates[a].cost > group.candidates[b].cost;
                return group.candidates[a].name < group.candidates[b].name;
            });
            for (const auto index : order) {
                const auto chosen = static_cast<std::size_t>(
                    std::min_element(loads.begin(), loads.end()) - loads.begin());
                shards[chosen].push_back(index);
                loads[chosen] += group.candidates[index].cost;
            }
            for (std::size_t shard = 0; shard < shards.size(); ++shard) {
                auto& members = shards[shard];
                std::sort(members.begin(), members.end(), [&](std::size_t a, std::size_t b) {
                    return group.candidates[a].name < group.candidates[b].name;
                });
                AdaptiveShardLayout layout;
                layout.action = group.action;
                layout.key = "action:" + std::to_string(static_cast<int>(group.action)) +
                             ":" + std::to_string(shard);
                for (const auto index : members) {
                    layout.detectors.push_back(component_ids[index]);
                    adaptive_detectors.push_back(
                        AdaptiveDetector{component_ids[index], std::move(components[index])});
                }
                adaptive_layouts.push_back(std::move(layout));
            }
            continue;
        }
        if (strategy == ParallelStrategy::lpt && merge_lpt_groups) {
            std::vector<const Candidate*> members;
            members.reserve(group.candidates.size());
            for (const auto& candidate : group.candidates) members.push_back(&candidate);
            add_shard(group, members);
        } else if (strategy == ParallelStrategy::lpt) {
            std::vector<std::vector<const Candidate*>> shards(group.shards);
            std::vector<std::size_t> loads(group.shards, 0);
            std::vector<std::size_t> order(group.candidates.size());
            std::iota(order.begin(), order.end(), std::size_t{0});
            std::stable_sort(order.begin(), order.end(), [&](std::size_t a, std::size_t b) {
                if (group.candidates[a].cost != group.candidates[b].cost)
                    return group.candidates[a].cost > group.candidates[b].cost;
                return group.candidates[a].name < group.candidates[b].name;
            });
            for (const auto index : order) {
                const auto chosen = static_cast<std::size_t>(
                    std::min_element(loads.begin(), loads.end()) - loads.begin());
                shards[chosen].push_back(&group.candidates[index]);
                loads[chosen] += group.candidates[index].cost;
            }
            for (auto& members : shards) {
                std::sort(members.begin(), members.end(), [](const Candidate* a, const Candidate* b) {
                    return a->name < b->name;
                });
                add_shard(group, members);
            }
        } else {
            std::size_t next = 0;
            for (std::size_t shard = 0; shard < group.shards; ++shard) {
                const auto count = group.candidates.size() / group.shards +
                    (shard < group.candidates.size() % group.shards ? 1 : 0);
                std::vector<const Candidate*> members;
                members.reserve(count);
                for (std::size_t i = 0; i < count; ++i) members.push_back(&group.candidates[next++]);
                add_shard(group, members);
            }
        }
    }
    if (builtins.contains("credential") && credentials.enabled && !credentials.fields.empty()) {
        const auto action = actions.contains("credential")
            ? pattern_action(actions.at("credential")) : credentials.action;
        const auto offset = static_cast<unsigned>(groups->size());
        if (classify) groups->push_back("credential");
        Pattern pattern{nullptr, groups, 1, action, offset};
        pattern.credential_scanner = std::make_shared<CredentialScanner>(
            credentials.fields, credentials.min_length);
        pattern.capture_count = 4;
        pattern.target_groups = {2, 3, 4};
        pattern.credential_pattern = true;
        pattern.estimated_cost = builtin_cost("credential", {});
        pattern.detector_id = "credential";
        if (builtin_allow.contains("credential"))
            pattern.exceptions = exceptions(builtin_allow.at("credential"), action);
        patterns.push_back(std::move(pattern));
    }
    for (const auto& [name, rule] : deterministic) {
        if (!builtins.contains(name)) continue;
        const auto action = actions.contains(name) ? pattern_action(actions.at(name)) : rule.default_action;
        const auto offset = static_cast<unsigned>(groups->size());
        auto expression = rule.expression;
        if (classify) groups->push_back(name);
        if (!rule.target_groups.empty()) {
            // Expressions with a target capture already carry a classification
            // capture group 1 around the full match.
        } else if (classify) {
            expression = "(" + expression + ")";
        }
        auto fast_scanner = fast_scanner_for(name);
        std::shared_ptr<const re2::RE2> compiled;
        if (!fast_scanner) compiled = compile(name, expression);
        Pattern pattern{compiled, groups, 1, action, offset};
        pattern.validate = rule.validate;
        pattern.capture_count = rule.capture_count;
        pattern.target_groups = rule.target_groups;
        pattern.guard = builtin_prefilter(name);
        pattern.fast_scanner = std::move(fast_scanner);
        if (name == "phone") {
            pattern.splitter = std::make_shared<Pattern::Splitter>(
                [](std::string_view text, std::size_t start, std::size_t end,
                   std::vector<Detection>& out) {
                    for (const auto& [piece_start, piece_end] :
                         split_phone_candidates(text, start, end))
                        out.emplace_back(piece_start, piece_end);
                });
        }
        pattern.estimated_cost = builtin_cost(name, expression);
        pattern.detector_id = "deterministic:" + name;
        if (builtin_allow.contains(name))
            pattern.exceptions = exceptions(builtin_allow.at(name), action);
        patterns.push_back(std::move(pattern));
    }
    // Isolate rules with exceptions so an allowed match cannot hide another detector.
    for (const auto& [name, values] : builtin_allow.items()) {
        if (!builtins.contains(name)) throw std::invalid_argument("Unknown allowlisted built-in");
        if (name == "credential" || deterministic.contains(name)) continue;
        const auto offset = static_cast<unsigned>(groups->size());
        auto expression = builtins.at(name);
        if (classify) {
            groups->push_back(name);
            expression = "(" + expression + ")";
        }
        const auto action = actions.contains(name) ? pattern_action(actions.at(name)) : builtin_default_action(name);
        Pattern pattern{compile(name, expression), groups, 1, action, offset, exceptions(values, action)};
        pattern.guard = builtin_prefilter(name);
        pattern.estimated_cost = builtin_cost(name, expression);
        pattern.detector_id = "allowlist:" + name;
        patterns.push_back(std::move(pattern));
    }
    for (const auto& [name, values] : custom_allow.items()) {
        if (!custom.contains(name)) throw std::invalid_argument("Unknown allowlisted custom rule");
    }
    for (const auto& [name, rule] : custom.items()) {
        if (name.empty()) throw std::invalid_argument("Expected a rule name");
        if (rule.is_string()) {
            const auto& expression = rule.get_ref<const std::string&>();
            Pattern pattern{compile(name, expression), {}};
            pattern.estimated_cost = expression_cost(expression);
            pattern.detector_id = "custom:" + name + ":" +
                                  definition_digest(pattern.action, expression);
            if (custom_allow.contains(name))
                pattern.exceptions = exceptions(custom_allow.at(name), PatternAction::mask);
            patterns.push_back(std::move(pattern));
            continue;
        }
        if (rule.contains("source")) {
            if (rule.size() != 1) throw std::invalid_argument("Source rules only support reversible masking");
            const auto expression = source_expression(rule.at("source"));
            Pattern pattern{compile(name, expression), {}};
            pattern.estimated_cost = expression_cost(expression);
            pattern.detector_id = "custom:" + name + ":" +
                                  definition_digest(pattern.action, expression);
            if (custom_allow.contains(name)) pattern.exceptions = exceptions(custom_allow.at(name), PatternAction::mask);
            patterns.push_back(std::move(pattern));
            continue;
        }
        const bool literal = rule.contains("literal");
        if (!rule.is_object() || literal == rule.contains("regex") ||
            rule.size() != (rule.contains("action") ? 2u : 1u))
            throw std::invalid_argument("Expected regex or literal with an optional action");
        const auto& text = rule.at(literal ? "literal" : "regex");
        if (!text.is_string()) throw std::invalid_argument("Expected a rule string");
        const auto& value = text.get_ref<const std::string&>();
        const auto action = pattern_action(rule.value("action", Json("mask")));
        const auto expression = literal ? RE2::QuoteMeta(value) : value;
        Pattern pattern{compile(name, expression), {}, 0, action};
        pattern.estimated_cost = expression_cost(expression);
        pattern.detector_id = "custom:" + name + ":" +
                              definition_digest(pattern.action, expression);
        if (custom_allow.contains(name)) pattern.exceptions = exceptions(custom_allow.at(name), action);
        patterns.push_back(std::move(pattern));
    }
    if (adaptive) {
        for (auto& pattern : patterns) {
            auto id = pattern.detector_id;
            AdaptiveShardLayout layout;
            layout.key = "task:" + id;
            layout.action = pattern.action;
            layout.detectors.push_back(id);
            adaptive_detectors.push_back(AdaptiveDetector{std::move(id), std::move(pattern)});
            adaptive_layouts.push_back(std::move(layout));
        }
        if (adaptive_detectors.empty()) throw std::runtime_error("Enable at least one detector");
        if (adaptive_weights) {
            std::unordered_set<std::string> kept_detectors;
            std::unordered_set<std::string> kept_shards;
            kept_detectors.reserve(adaptive_detectors.size());
            for (const auto& detector : adaptive_detectors)
                kept_detectors.insert(detector.id);
            for (const auto& layout : adaptive_layouts)
                kept_shards.insert(layout.key);
            adaptive_weights->prune_unknown(kept_detectors, kept_shards);
        }
        std::map<std::string_view, std::size_t> static_costs;
        for (const auto& detector : adaptive_detectors)
            static_costs[detector.id] = detector.pattern.estimated_cost;
        auto layout_cost = [&](const AdaptiveShardLayout& layout) {
            std::size_t total = 0;
            for (const auto& id : layout.detectors) total += static_costs[id];
            return total;
        };
        std::stable_sort(adaptive_layouts.begin(), adaptive_layouts.end(),
                         [&](const AdaptiveShardLayout& a, const AdaptiveShardLayout& b) {
                             return layout_cost(a) > layout_cost(b);
                         });
        Patterns flat;
        flat.reserve(adaptive_detectors.size());
        for (const auto& detector : adaptive_detectors) flat.push_back(detector.pattern);
        bool has_guard = false;
        for (const auto& pattern : flat)
            if (pattern.guard) { has_guard = true; break; }
        if (has_guard) {
            auto index = std::make_shared<GuardIndex>(flat);
            for (std::size_t i = 0; i < adaptive_detectors.size(); ++i) {
                adaptive_detectors[i].pattern.guard_index = index;
                adaptive_detectors[i].pattern.guard_slot = i;
            }
        }
        auto scheduler = std::make_shared<AdaptiveScheduler>(
            std::move(adaptive_detectors), std::move(adaptive_layouts),
            std::move(adaptive_weights), AdaptiveOptions{}, groups);
        return scheduler->export_patterns();
    }
    if (patterns.empty()) throw std::runtime_error("Enable at least one detector");
    if (strategy == ParallelStrategy::lpt) {
        std::stable_sort(patterns.begin(), patterns.end(), [](const Pattern& a, const Pattern& b) {
            return a.estimated_cost > b.estimated_cost;
        });
    }
    bool has_guard = false;
    for (const auto& pattern : patterns)
        if (pattern.guard) { has_guard = true; break; }
    if (has_guard) {
        auto index = std::make_shared<GuardIndex>(patterns);
        for (std::size_t i = 0; i < patterns.size(); ++i) {
            patterns[i].guard_index = index;
            patterns[i].guard_slot = i;
        }
    }
    return patterns;
}

} // namespace camo::detail
