// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "internal.hpp"

#include "masking/masking.hpp"

#include <algorithm>
#include <cctype>
#include <cstddef>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace camo {

using namespace detail;

namespace detail {

std::vector<std::string> parse_context_path(std::string_view raw) {
    if (raw.empty() || raw.size() > 256) throw std::invalid_argument("Invalid JSON context path");
    std::vector<std::string> segments;
    std::string current, bracket;
    bool in_bracket = false;
    bool bracket_closed = false;
    auto push = [&](std::string segment) {
        if (segment.empty() || segments.size() >= 32) throw std::invalid_argument("Invalid JSON context path");
        segments.push_back(std::move(segment));
    };
    for (auto c : raw) {
        if (in_bracket) {
            if (c == ']') {
                if (bracket.empty() || bracket == "*") push("*");
                else if (std::all_of(bracket.begin(), bracket.end(), [](unsigned char x) { return std::isdigit(x); }))
                    push(bracket);
                else throw std::invalid_argument("Invalid JSON context path");
                bracket.clear();
                in_bracket = false;
                bracket_closed = true;
            } else if (std::isalnum(static_cast<unsigned char>(c)) || c == '*' || c == '-') {
                bracket += c;
            } else {
                throw std::invalid_argument("Invalid JSON context path");
            }
            continue;
        }
        if (c == '.') {
            if (current.empty() && bracket_closed) {
                bracket_closed = false;
                continue;
            }
            if (current.empty()) throw std::invalid_argument("Invalid JSON context path");
            push(current);
            current.clear();
            bracket_closed = false;
        } else if (c == '[') {
            if (!current.empty()) push(current);
            current.clear();
            in_bracket = true;
            bracket_closed = false;
        } else if (c == ']') {
            throw std::invalid_argument("Invalid JSON context path");
        } else if (std::isalnum(static_cast<unsigned char>(c)) || c == '_' || c == '-' || c == '*') {
            current += c;
            bracket_closed = false;
        } else {
            throw std::invalid_argument("Invalid JSON context path");
        }
    }
    if (in_bracket || bracket.size()) throw std::invalid_argument("Invalid JSON context path");
    if (!current.empty()) push(current);
    if (segments.empty()) throw std::invalid_argument("Invalid JSON context path");
    return segments;
}

bool match_context_path(const std::vector<std::string>& pattern, std::size_t pi,
                        const std::vector<std::string>& path, std::size_t si) {
    if (pi == pattern.size()) return si == path.size();
    if (pattern[pi] == "**") {
        for (auto next = si; next <= path.size(); ++next)
            if (match_context_path(pattern, pi + 1, path, next)) return true;
        return false;
    }
    if (si >= path.size()) return false;
    if (pattern[pi] != "*" && pattern[pi] != path[si]) return false;
    return match_context_path(pattern, pi + 1, path, si + 1);
}

} // namespace detail

void build_json_context_index(JsonContextSettings& settings) {
    settings.alias_index.clear();
    settings.alias_index.reserve(settings.fields.size() * 8);
    for (std::size_t index = 0; index < settings.fields.size(); ++index)
        for (const auto& alias : settings.fields[index].aliases)
            settings.alias_index.emplace(alias, index);
}

const JsonContextField* JsonContextSettings::match(std::string_view key,
                                                   const std::vector<std::string>& path) const {
    std::string fallback;
    char buffer[96];
    std::size_t length = 0;
    bool fits = true;
    for (const unsigned char value : key) {
        if (value == '_' || value == '-' || value == ' ') continue;
        const auto c = (value >= 'A' && value <= 'Z') ? static_cast<unsigned char>(value - 'A' + 'a') : value;
        if (length < sizeof(buffer)) buffer[length++] = static_cast<char>(c);
        else { fits = false; break; }
    }
    const auto normalized = fits ? std::string_view(buffer, length)
                                 : std::string_view(fallback = normalize_field_name(key));
    const auto alias = alias_index.find(normalized);
    const auto alias_field = alias != alias_index.end() ? alias->second : fields.size();
    for (std::size_t index = 0; index < alias_field; ++index)
        for (const auto& pattern : fields[index].paths)
            if (match_context_path(pattern, 0, path, 0)) return &fields[index];
    if (alias_field < fields.size()) return &fields[alias_field];
    return nullptr;
}

JsonContextSettings default_json_context() {
    JsonContextSettings settings;
    auto add = [&](const char* name, std::initializer_list<const char*> aliases) {
        JsonContextField field;
        field.name = name;
        field.aliases.insert(normalize_field_name(name));
        for (auto* alias : aliases) field.aliases.insert(normalize_field_name(alias));
        settings.fields.push_back(std::move(field));
    };
    add("record_id", {"recordId", "record-id", "patient_id", "customer_id", "employee_id",
                      "member_id", "account_id", "policy_id", "user_id", "customer_number",
                      "customer_no", "invoice_id", "invoice_number", "invoice_no", "case_id",
                      "case_number", "case_no", "patient_number", "patient_no", "record_number",
                      "record_no", "claim_id", "claim_number", "claim_no"});
    add("date_of_birth", {"dateOfBirth", "date-of-birth", "dob", "birth_date", "birthDate", "birthday"});
    add("address", {"street_address", "mailing_address", "home_address", "billing_address",
                    "shipping_address", "postal_address"});
    for (auto& field : settings.fields) {
        if (field.name != "record_id") continue;
        for (const auto* root : {"customer", "invoice", "patient", "case", "record", "claim"}) {
            field.paths.push_back({"**", root, "id"});
            field.paths.push_back({"**", root, "number"});
        }
    }
    build_json_context_index(settings);
    return settings;
}

JsonContextSettings load_json_context(const Json& settings) {
    auto result = default_json_context();
    if (!settings.contains("json_context")) return result;
    const auto& options = settings.at("json_context");
    if (!options.is_object()) throw std::invalid_argument("Expected json_context object");
    for (const auto& [key, value] : options.items()) {
        (void)value;
        if (key != "fields" && key != "additional_fields" && key != "enabled")
            throw std::invalid_argument("Unknown json_context setting: " + key);
    }
    bool disabled = false;
    if (options.contains("enabled")) {
        if (!options.at("enabled").is_boolean()) throw std::invalid_argument("Expected json_context.enabled boolean");
        disabled = !options.at("enabled").get<bool>();
    }
    auto valid_field_name = [](const std::string& name) {
        return !name.empty() && name.size() <= 64 &&
            std::all_of(name.begin(), name.end(), [](unsigned char c) {
                return std::isalnum(c) || c == '_' || c == '-' || c == '.';
            });
    };
    auto parse_map = [&](const Json& map, bool replace) {
        if (!map.is_object()) throw std::invalid_argument("Expected json_context field map");
        if (replace) result.fields.clear();
        for (const auto& [name, value] : map.items()) {
            if (!valid_field_name(name) || normalize_field_name(name).empty())
                throw std::invalid_argument("Invalid json_context field name");
            JsonContextField parsed;
            parsed.name = name;
            parsed.aliases.insert(normalize_field_name(name));
            bool action_set = false;
            auto read_aliases = [&](const Json& aliases) {
                if (!aliases.is_array() || aliases.empty() || aliases.size() > 256)
                    throw std::invalid_argument("Expected json_context aliases array");
                for (const auto& alias : aliases) {
                    if (!alias.is_string()) throw std::invalid_argument("Expected json_context alias string");
                    const auto& text = alias.get_ref<const std::string&>();
                    if (!valid_field_name(text) || normalize_field_name(text).empty())
                        throw std::invalid_argument("Invalid json_context alias");
                    parsed.aliases.insert(normalize_field_name(text));
                }
            };
            auto read_paths = [&](const Json& paths) {
                if (!paths.is_array() || paths.empty() || paths.size() > 256)
                    throw std::invalid_argument("Expected json_context paths array");
                for (const auto& path : paths) {
                    if (!path.is_string()) throw std::invalid_argument("Expected json_context path string");
                    parsed.paths.push_back(parse_context_path(path.get_ref<const std::string&>()));
                }
            };
            if (value.is_array()) {
                read_aliases(value);
            } else if (value.is_object()) {
                for (const auto& [key, child] : value.items()) {
                    if (key == "aliases") read_aliases(child);
                    else if (key == "paths") read_paths(child);
                    else if (key == "action") {
                        if (!child.is_string()) throw std::invalid_argument("Expected json_context action");
                        parsed.action = pattern_action(child);
                        action_set = true;
                    } else throw std::invalid_argument("Unknown json_context field setting: " + key);
                }
            } else {
                throw std::invalid_argument("Expected json_context field aliases or object");
            }
            auto existing = std::find_if(result.fields.begin(), result.fields.end(), [&](const auto& field) {
                return field.name == parsed.name;
            });
            if (existing != result.fields.end() && !replace) {
                existing->aliases.insert(parsed.aliases.begin(), parsed.aliases.end());
                existing->paths.insert(existing->paths.end(), parsed.paths.begin(), parsed.paths.end());
                if (action_set) existing->action = parsed.action;
            } else {
                result.fields.push_back(std::move(parsed));
            }
        }
    };
    if (options.contains("fields")) parse_map(options.at("fields"), true);
    if (options.contains("additional_fields")) parse_map(options.at("additional_fields"), false);
    if (disabled) result.fields.clear();
    build_json_context_index(result);
    return result;
}

std::shared_ptr<const JsonContextSettings> shared_default_json_context() {
    static const auto value = std::make_shared<const JsonContextSettings>(default_json_context());
    return value;
}

} // namespace camo
