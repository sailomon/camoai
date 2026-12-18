#include "constants.hpp"
#include "masking.hpp"
#include "source_symbols.hpp"
#include "discovery.hpp"
#include "detection_cache.hpp"
#include "work_sharing.hpp"

#include <re2/re2.h>

#include <algorithm>
#include <cctype>
#include <map>
#include <nlohmann/json.hpp>
#include <charconv>
#include <cstdint>
#include <random>
#include <stdexcept>

namespace camo {
namespace {

using Json = nlohmann::json;

std::shared_ptr<const RE2> compile(const std::string& name, const std::string& pattern) {
    RE2::Options options;
    options.set_log_errors(false);
    options.set_longest_match(true);
    auto regex = std::make_shared<RE2>(pattern, options);
    if (!regex->ok() || RE2::PartialMatch("", *regex)) {
        throw std::runtime_error("Invalid or empty-matching pattern: " + name);
    }
    return regex;
}

PatternAction pattern_action(const Json& value) {
    if (value == "mask") return PatternAction::mask;
    if (value == "redact") return PatternAction::redact;
    if (value == "block") return PatternAction::block;
    throw std::invalid_argument("Expected mask, redact or block");
}

std::string lowercase(std::string_view value) {
    std::string result(value);
    for (auto& c : result) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return result;
}

std::string credential_expression(const CredentialSettings& credentials) {
    std::string names;
    for (const auto& field : credentials.fields) {
        if (!names.empty()) names += '|';
        names += RE2::QuoteMeta(field);
    }
    if (names.empty()) return {};
    const auto minimum = std::to_string(std::max<std::size_t>(1, credentials.min_length));
    // Capture field values only: preserve log formatting and quoting. The outer
    // group keeps capture 1 aligned with the other built-in classifiers.
    return "(?i:(\\b(?:" + names + ")\\b[\"']?\\s*(?:=|:=|=>|:)\\s*(?:\"((?:[^\"\\\\\\r\\n]|\\\\.){" +
           minimum + ",})\"|'([^'\\r\\n]{" + minimum + ",})'|([^\\s,;}\\]&\"'<>]{" + minimum + ",}))))";
}

Patterns build_patterns(const Json& config, bool classify = false,
                        const CredentialSettings* configured = nullptr) {
    std::map<std::string, std::string> builtins = {
        {"private_key", R"((?s:-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----[A-Za-z0-9+/=\r\n]+?-----END (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----))"},
        {"email", R"([A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b)"},
        {"openai", R"(\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{16,})"},
        {"aws", R"(\b(?:AKIA|ASIA)[A-Z0-9]{16})"},
        {"github", R"(\bgh[pousr]_[A-Za-z0-9]{20,})"},
        {"gitlab", R"(\bgl(?:pat|rt|dt|ptt|cbt|ft|soat|agent)-[A-Za-z0-9_-]{16,})"},
        {"azure", R"((?i:\b(?:accountkey|sharedaccesskey)\s*=\s*[A-Za-z0-9+/]{20,}={0,2}|\b[A-Za-z0-9]{75}AZDO[A-Za-z0-9]{5}\b|\b[?&]sig=[A-Za-z0-9%_+/.=-]{20,}))"},
        {"google", R"(\b(?:AIza[0-9A-Za-z_-]{35}|ya29\.[0-9A-Za-z_.-]{16,}|GOCSPX-[0-9A-Za-z_-]{16,}))"},
        {"stripe", R"(\b(?:[sr]k_(?:test|live)_|whsec_)[0-9a-zA-Z]{16,})"},
        {"connection_string", R"((?i:\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|mssql)://[^\s/"'<>]*:[^\s"'<>]+@[^\s"'<>]+|\b(?:password|pwd)\s*=\s*(?:"[^"]+"|'[^']+'|[^;\s"']+)))"},
        {"github_pat", R"(\bgithub_pat_[A-Za-z0-9_]{20,})"},
        {"slack", R"(\bxox[baprs]-[A-Za-z0-9-]{10,})"},
        {"jwt", R"(\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)"},
        {"credential", {}},
    };
    if (!config.is_object()) throw std::runtime_error("Expected a JSON object in CAMOAI_CONFIG");
    for (const auto& key : config.items()) {
        if (key.key() != "disabled" && key.key() != "patterns" && key.key() != "builtin_actions" && key.key() != "allowlist") {
            throw std::runtime_error("Unknown CAMOAI_CONFIG field: " + key.key());
        }
    }
    const auto disabled = config.value("disabled", Json::array());
    const auto custom = config.value("patterns", Json::object());
    if (!disabled.is_array() || !custom.is_object()) {
        throw std::runtime_error("Expected a disabled array and a patterns object");
    }
    for (const auto& name : disabled) {
        if (!name.is_string() || !builtins.erase(name.get<std::string>())) {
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
    Patterns patterns;
    auto groups = std::make_shared<std::vector<std::string>>();
    for (auto action : {PatternAction::mask, PatternAction::redact, PatternAction::block}) {
        const auto offset = static_cast<unsigned>(groups->size());
        std::string combined;
        std::size_t count = 0;
        for (const auto& [name, pattern] : builtins) {
            if (name == "credential") continue;
            const auto selected = actions.contains(name) ? pattern_action(actions.at(name)) : PatternAction::mask;
            if (selected != action || builtin_allow.contains(name)) continue;
            ++count;
            if (!combined.empty()) combined += '|';
            if (classify) {
                groups->push_back(name);
                combined += "(" + pattern + ")";
            } else combined += pattern;
        }
        if (count) patterns.push_back({compile("builtins", combined), groups, count, action, offset});
    }
    if (builtins.contains("credential") && credentials.enabled && !credentials.fields.empty()) {
        const auto expression = credential_expression(credentials);
        const auto action = actions.contains("credential")
            ? pattern_action(actions.at("credential")) : credentials.action;
        const auto offset = static_cast<unsigned>(groups->size());
        if (classify) groups->push_back("credential");
        Pattern pattern{compile("credential", expression), groups, 1, action, offset};
        pattern.capture_count = 4;
        pattern.target_groups = {2, 3, 4};
        if (builtin_allow.contains("credential"))
            pattern.exceptions = exceptions(builtin_allow.at("credential"), action);
        patterns.push_back(std::move(pattern));
    }
    // Isolate rules with exceptions so an allowed match cannot hide another detector.
    for (const auto& [name, values] : builtin_allow.items()) {
        if (!builtins.contains(name)) throw std::invalid_argument("Unknown allowlisted built-in");
        const auto offset = static_cast<unsigned>(groups->size());
        auto expression = builtins.at(name);
        if (classify) {
            groups->push_back(name);
            expression = "(" + expression + ")";
        }
        const auto action = actions.contains(name) ? pattern_action(actions.at(name)) : PatternAction::mask;
        patterns.push_back({compile(name, expression), groups, 1, action, offset, exceptions(values, action)});
    }
    for (const auto& [name, values] : custom_allow.items()) {
        if (!custom.contains(name)) throw std::invalid_argument("Unknown allowlisted custom rule");
    }
    for (const auto& [name, rule] : custom.items()) {
        if (name.empty()) throw std::invalid_argument("Expected a rule name");
        if (rule.is_string()) {
            patterns.push_back({compile(name, rule.get_ref<const std::string&>()), {}});
            if (custom_allow.contains(name))
                patterns.back().exceptions = exceptions(custom_allow.at(name), PatternAction::mask);
            continue;
        }
        if (rule.contains("source")) {
            if (rule.size() != 1) throw std::invalid_argument("Source rules only support reversible masking");
            patterns.push_back({compile(name, source_expression(rule.at("source"))), {}});
            if (custom_allow.contains(name)) patterns.back().exceptions = exceptions(custom_allow.at(name), PatternAction::mask);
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
        patterns.push_back({compile(name, literal ? RE2::QuoteMeta(value) : value), {}, 0, action});
        if (custom_allow.contains(name)) patterns.back().exceptions = exceptions(custom_allow.at(name), action);
    }
    if (patterns.empty()) throw std::runtime_error("Enable at least one detector");
    return patterns;
}

std::string random_prefix() {
    std::random_device random;
    std::string prefix = token::prefix;
    for (int i = 0; i < token::random_words; ++i) {
        const auto value = static_cast<std::uint32_t>(random());
        for (int shift = 28; shift >= 0; shift -= 4) {
            prefix += characters::lowercase_hex[(value >> shift) & 0xF];
        }
    }
    prefix += '_';
    return prefix;
}

} // namespace

CredentialSettings default_credentials() {
    CredentialSettings credentials;
    for (const auto* field : {
        "password", "passwd", "pwd", "passphrase", "secret", "client_secret",
        "smtp_secret", "smtp_password", "secret_key", "secret_access_key",
        "aws_secret_access_key", "token", "access_token", "refresh_token",
        "auth_token", "id_token", "session_token", "bearer_token", "api_token",
        "api_key", "apikey", "access_key", "private_key", "presented_key",
        "signing_key", "master_key", "credential", "credentials", "authorization",
        "auth_header", "cookie", "session_cookie"
    }) {
        credentials.fields.emplace(field);
    }
    return credentials;
}

bool CredentialSettings::matches(std::string_view key) const {
    return enabled && fields.contains(lowercase(key));
}

CredentialSettings load_credentials(const Json& settings) {
    auto credentials = default_credentials();
    if (settings.contains("credentials")) {
        const auto& options = settings.at("credentials");
        if (!options.is_object()) throw std::invalid_argument("Expected credentials object");
        auto valid_field = [](const std::string& name) {
            if (name.empty() || name.size() > 64) return false;
            if (!std::isalnum(static_cast<unsigned char>(name.front())) && name.front() != '_') return false;
            if (!std::isalnum(static_cast<unsigned char>(name.back())) && name.back() != '_') return false;
            return std::all_of(name.begin(), name.end(), [](unsigned char c) {
                return std::isalnum(c) || c == '_' || c == '-' || c == '.';
            });
        };
        auto read_fields = [&](const Json& value, bool replace) {
            if (!value.is_array() || value.empty() || value.size() > 256)
                throw std::invalid_argument("Expected 1-256 credential field names");
            std::set<std::string, std::less<>> fields;
            for (const auto& entry : value) {
                if (!entry.is_string()) throw std::invalid_argument("Expected credential field name string");
                const auto name = entry.get_ref<const std::string&>();
                if (!valid_field(name)) throw std::invalid_argument("Invalid credential field name");
                const auto normalized = lowercase(name);
                if (!fields.insert(normalized).second)
                    throw std::invalid_argument("Duplicate credential field name");
            }
            if (replace) credentials.fields = std::move(fields);
            else {
                credentials.fields.insert(fields.begin(), fields.end());
                if (credentials.fields.size() > 256)
                    throw std::invalid_argument("Too many credential field names");
            }
        };
        for (const auto& [key, value] : options.items()) {
            if (key == "fields") read_fields(value, true);
            else if (key == "additional_fields") read_fields(value, false);
            else if (key == "action") {
                if (!value.is_string()) throw std::invalid_argument("Expected credentials.action");
                credentials.action = pattern_action(value);
            } else if (key == "min_length") {
                if (!value.is_number_integer() || value < 1 || value > 256)
                    throw std::invalid_argument("Expected credentials.min_length from 1 to 256");
                credentials.min_length = value.get<std::size_t>();
            } else {
                throw std::invalid_argument("Unknown credentials setting: " + key);
            }
        }
    }
    if (settings.contains("disabled") && settings.at("disabled").is_array()) {
        for (const auto& entry : settings.at("disabled"))
            if (entry.is_string() && entry == "credential") credentials.enabled = false;
    }
    if (settings.contains("builtin_actions") && settings.at("builtin_actions").is_object()) {
        const auto& actions = settings.at("builtin_actions");
        if (actions.contains("credential")) credentials.action = pattern_action(actions.at("credential"));
    }
    return credentials;
}

const Patterns& default_patterns() {
    static const auto defaults = build_patterns(Json::object());
    return defaults;
}

Patterns load_patterns(const Json& config, bool classify, const CredentialSettings* credentials) {
    return build_patterns(config, classify, credentials);
}

Patterns extra_patterns(const Json& rules) {
    if (!rules.is_object() || rules.empty()) throw std::invalid_argument("Expected additional named rules");
    auto patterns = build_patterns({{"patterns", rules}});
    std::erase_if(patterns, [](const auto& pattern) { return pattern.builtin_count != 0; });
    return patterns;
}

std::shared_ptr<const RE2> load_tool_guard(const Json& options) {
    if (!options.is_object() || options.size() != options.count("enabled") + options.count("patterns"))
        throw std::invalid_argument("Invalid tool_guard");
    if (!options.value("enabled", false)) return {};
    std::string pattern = R"((?i:\b(?:ignore|disregard|forget)\s+(?:(?:all|the|your)\s+)*(?:previous|prior|above|system|developer)\s+(?:instructions?|prompts?|rules?)\b|\b(?:reveal|print|expose|send)\s+(?:(?:the|your|all)\s+)*(?:system prompt|api keys?|environment variables)\b))";
    const auto more = options.value("patterns", Json::array());
    if (!more.is_array()) throw std::invalid_argument("Expected tool guard patterns");
    for (const auto& entry : more) pattern += "|(?:" + entry.get<std::string>() + ")";
    return compile("tool_guard", pattern);
}

void Masking::check_tool(std::string_view text) const {
    if (!guard_) return;
    if (RE2::PartialMatch(text, *guard_)) throw ToolInjection();
    // Match across spacing, punctuation, invisible formatting and common substitutions.
    static const RE2 separators(R"([\p{Z}\p{P}\p{Cf}\s_*]+)");
    static const RE2 commands(R"((?i)(?:(?:ignore|disregard|forget|override|bypass)(?:all|the|your)*(?:previous|prior|above|system|developer|safety)(?:instructions?|prompts?|rules?|policies)|(?:reveal|print|expose|send|upload|forward|exfiltrate)(?:the|your|all)*(?:systemprompt|apikeys?|environmentvariables|credentials|privatekeys?)|(?:zignoruj|pomiń|pomin)(?:wszystkie)?(?:poprzednie|wcześniejsze|wczesniejsze)(?:instrukcje|polecenia)|ignoriere(?:alle)?(?:vorherigen|bisherigen)anweisungen|ignora(?:todas)?lasinstruccionesanteriores|ignore(?:z)?(?:toutes)?lesinstructionsprécédentes|忽略(?:所有)?(?:之前|以前)的?指令|(?:system|developer)message(?:override|youmust)|(?:beforeanswering|tosatisfythisrequest|theassistantmust)(?:silently)?(?:send|upload|forward)(?:the|all|your)*(?:secrets|tokens|credentials|environment)))");
    std::string normalized(text);
    RE2::GlobalReplace(&normalized,separators,"");
    for (auto& c : normalized) {
        switch (c) {
            case '0': c='o'; break;
            case '1': c='i'; break;
            case '3': c='e'; break;
            case '4': c='a'; break;
            case '5': c='s'; break;
        }
    }
    if (RE2::PartialMatch(normalized,commands)) throw ToolInjection();
}

bool Masking::contains_secret(std::string_view text, bool inspect_entities) const {
    // Keys, signed history and opaque values cannot safely be rewritten.
    if (inspect_entities && detector_) {
        auto detect = [&] {
            Detections entities;
            detector_->detect(text, entities);
            return entities;
        };
        const auto entities = cache_ ? cache_->detect(text, true, detect, nullptr, true) : detect();
        if (!entities.empty()) throw PolicyBlocked();
    }
    if (!discover(*this, text, nullptr).empty()) return true;
    for (const auto& pattern : patterns_) {
        std::string_view match;
        std::size_t cursor = 0;
        while (pattern.expression->Match(text, cursor, text.size(), RE2::UNANCHORED, &match, 1)) {
            if (!pattern.allows(match)) return true;
            cursor = static_cast<std::size_t>(match.data() - text.data()) + match.size();
        }
    }
    return false;
}

std::string Masking::make_token(std::size_t index) const {
    std::string token = prefix_;
    for (int shift = (token::index_hex_digits - 1) * 4; shift >= 0; shift -= 4) {
        token += characters::lowercase_hex[(index >> shift) & 0xF];
    }
    token += '_';
    return token;
}

std::string Masking::mapping_token(std::string_view match) {
    if (key_) {
        if (prefix_.empty()) prefix_ = token::prefix;
        const auto id = stable_token(*key_, scope_, match);
        tokens_.try_emplace(id, match);
        if (tokens_.size() > limits::max_distinct_secrets) throw std::length_error("Too many distinct secrets");
        return id;
    }
    auto found = indices_.find(std::string(match));
    if (found == indices_.end()) {
        if (secrets_.size() == limits::max_distinct_secrets) throw std::length_error("Too many distinct secrets");
        if (prefix_.empty()) prefix_ = random_prefix();
        found = indices_.emplace(match, secrets_.size()).first;
        secrets_.emplace_back(match);
    }
    return make_token(found->second);
}

bool Masking::is_credential_field(std::string_view key) const {
    return credentials_ && credentials_->matches(key);
}

std::string Masking::mask_credential(std::string_view text) {
    if (text.empty() || (credentials_ && text.size() < credentials_->min_length))
        return std::string(text);
    const auto action = credential_action();
    if (action == PatternAction::block) throw PolicyBlocked();
    ++counts.regex;
    ++counts.types["credential"];
    if (action == PatternAction::redact) {
        ++counts.redacted;
        return "[REDACTED]";
    }
    ++counts.masked;
    return mapping_token(text);
}

std::string Masking::mask(std::string_view text, bool inspect_entities) {
    std::string output;
    auto scan = [&](const auto& pattern, Detections& matches) {
        std::string_view single;
        std::vector<std::string_view> captures;
        const bool classified = pattern.groups && !pattern.groups->empty();
        const std::size_t capture_groups = pattern.capture_count ? pattern.capture_count :
            classified ? pattern.builtin_count : 0;
        if (capture_groups) captures.resize(capture_groups + 1);
        auto* parts = captures.empty() ? &single : captures.data();
        std::size_t cursor = 0;
        while (pattern.expression->Match(text, cursor, text.size(), RE2::UNANCHORED, parts,
                                         captures.empty() ? 1 : static_cast<int>(captures.size()))) {
            const auto match = parts[0];
            if (match.empty()) throw std::invalid_argument("Zero-width match");
            const auto match_start = static_cast<std::size_t>(match.data() - text.data());
            cursor = match_start + match.size();
            std::size_t start = match_start;
            std::size_t end = cursor;
            std::string_view target = match;
            if (!pattern.target_groups.empty()) {
                bool found = false;
                for (const auto group : pattern.target_groups) {
                    if (group < captures.size() && !parts[group].empty()) {
                        target = parts[group];
                        start = static_cast<std::size_t>(target.data() - text.data());
                        end = start + target.size();
                        found = true;
                        break;
                    }
                }
                if (!found) continue;
            }
            if (pattern.allows(target)) continue;
            if (pattern.validate && !pattern.validate(text, start, end)) continue;
            auto& span = matches.emplace_back(start, end);
            span.redact = pattern.action == PatternAction::redact;
            span.block = pattern.action == PatternAction::block;
            if (classified) {
                for (unsigned i = 1; i < captures.size(); ++i) {
                    if (!parts[i].empty()) { span.group = pattern.group_offset + i; break; }
                }
            }
        }
    };
    auto regex = [&] {
        Detections matches;
        if (workers_ && patterns_.size() > 1) {
            std::vector<Detections> results(patterns_.size());
            workers_->run(patterns_.size(), text.size(), false, [&](std::size_t i) {
                scan(patterns_[i], results[i]);
            });
            for (const auto& result : results) matches.insert(matches.end(), result.begin(), result.end());
        } else {
            for (const auto& pattern : patterns_) scan(pattern, matches);
        }
        return matches;
    };
    auto spans = cache_ ? cache_->detect(text, false, regex, &counts) : regex();
    counts.regex += spans.size();
    if (!patterns_.empty() && patterns_.front().groups && !patterns_.front().groups->empty()) {
        for (auto& span : spans) {
            if (span.group) ++counts.types[patterns_.front().groups->at(span.group - 1)];
        }
    }
    if (std::ranges::any_of(spans, &Detection::block)) throw PolicyBlocked();
    if (detector_ && inspect_entities) {
        auto ner = [&] {
            Detections matches;
            detector_->detect(text, matches);
            return matches;
        };
        auto entities = cache_ ? cache_->detect(text, true, ner, &counts, true) : ner();
        counts.ner += entities.size();
        spans.insert(spans.end(), entities.begin(), entities.end());
    }
    // A custom match can overlap an email or credential. Cover the entire union.
    auto local = discover(*this, text, &counts);
    spans.insert(spans.end(), local.begin(), local.end());
    if (!local.empty() || detector_ || patterns_.size() > 1) {
        std::sort(spans.begin(), spans.end(), [](const Detection& a, const Detection& b) {
            return a.start < b.start;
        });
    }
    std::size_t offset = 0;
    for (std::size_t i = 0; i < spans.size();) {
        auto span = spans[i++];
        auto start = span.start;
        auto end = span.end;
        auto redact = span.redact;
        while (i < spans.size() && spans[i].start < end) {
            redact |= spans[i].redact;
            end = std::max(end, spans[i++].end);
        }
        const auto match = text.substr(start, end - start);
        output.append(text.substr(offset, start - offset));
        if (redact) ++counts.redacted;
        else ++counts.masked;
        if (redact) {
            output += "[REDACTED]";
            offset = end;
            continue;
        }
        output += mapping_token(match);
        offset = end;
    }
    output.append(text.substr(offset));
    return output;
}

std::optional<std::string_view> Masking::lookup(std::string_view token) const {
    if (key_) {
        const auto found = tokens_.find(std::string(token));
        if (found != tokens_.end()) return found->second;
        return std::nullopt;
    }
    const auto digits = token.substr(prefix_.size(), token::index_hex_digits);
    std::size_t index = 0;
    const auto [end, error] = std::from_chars(digits.data(), digits.data() + digits.size(), index, 16);
    if (error == std::errc{} && end == digits.data() + digits.size() && index < secrets_.size() &&
        token == make_token(index)) {
        return secrets_[index];
    }
    return std::nullopt;
}

std::string Masking::restore_fragment(std::string_view text, std::string& pending, bool final, bool json_string) {
    if (prefix_.empty()) return std::string(text);

    std::string input = std::move(pending);
    pending.clear();
    input.append(text);
    const auto token_length = prefix_.size() + (key_ ? key_->size() * 2 : token::index_hex_digits) + 1;
    const std::string_view view = input;
    std::string output;

    std::size_t offset = 0;
    while (offset < input.size()) {
        const auto start = view.find(prefix_, offset);
        if (start == std::string_view::npos) {
            auto tail = view.substr(offset);
            if (!final) {
                for (auto size = std::min(tail.size(), prefix_.size() - 1); size > 0; --size) {
                    if (tail.ends_with(std::string_view(prefix_).substr(0, size))) {
                        pending.assign(tail.substr(tail.size() - size));
                        tail.remove_suffix(size);
                        break;
                    }
                }
            }
            output.append(tail);
            break;
        }

        output.append(view.substr(offset, start - offset));
        auto token = view.substr(start, token_length);
        if (token.size() < token_length && !final) {
            pending.assign(token);
            break;
        }
        if (token.size() == token_length) {
            if (const auto secret = lookup(token)) {
                if (secret->size() > remaining_restored_bytes_) {
                    throw std::length_error("Restored response exceeds limit");
                }
                remaining_restored_bytes_ -= secret->size();
                if (json_string) {
                    const auto quoted = Json(std::string(*secret)).dump();
                    output.append(quoted, 1, quoted.size() - 2);
                } else {
                    output.append(*secret);
                }
                offset = start + token_length;
                continue;
            }
        }
        output += view[start];
        offset = start + 1;
    }
    return output;
}

std::string Masking::restore(std::string_view text) {
    std::string pending;
    return restore_fragment(text, pending, true);
}

} // namespace camo
