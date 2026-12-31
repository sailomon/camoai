// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "internal.hpp"

#include "masking/masking.hpp"

#include <re2/re2.h>

#include <algorithm>
#include <cctype>
#include <cstddef>
#include <memory>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace camo {

using namespace detail;

namespace {

bool credential_space(unsigned char c) {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f';
}

bool credential_word(unsigned char c) {
    return std::isalnum(c) != 0 || c == '_';
}

std::size_t credential_rune_length(std::string_view text, std::size_t position) {
    const auto first = static_cast<unsigned char>(text[position]);
    if (first < 0xC2 || first > 0xF4) return 1;
    std::size_t length = 1;
    if (first < 0xE0) length = 2;
    else if (first < 0xF0) length = 3;
    else length = 4;
    if (position + length > text.size()) return 1;
    for (std::size_t i = 1; i < length; ++i)
        if ((static_cast<unsigned char>(text[position + i]) & 0xC0) != 0x80) return 1;
    if (first == 0xE0 && static_cast<unsigned char>(text[position + 1]) < 0xA0) return 1;
    if (first == 0xED && static_cast<unsigned char>(text[position + 1]) >= 0xA0) return 1;
    if (first == 0xF0 && static_cast<unsigned char>(text[position + 1]) < 0x90) return 1;
    if (first == 0xF4 && static_cast<unsigned char>(text[position + 1]) >= 0x90) return 1;
    return length;
}

std::size_t credential_skip_space(std::string_view text, std::size_t position) {
    while (position < text.size() && credential_space(static_cast<unsigned char>(text[position])))
        ++position;
    return position;
}

bool parse_credential_value_at(std::string_view text, std::size_t position, std::size_t min_length,
                                   std::size_t& full_end, std::size_t& value_start, std::size_t& value_end) {
    position = credential_skip_space(text, position);
    if (position >= text.size()) return false;
    const char quote = text[position];
    if (quote == '"') {
        std::size_t q = position + 1;
        std::size_t units = 0;
        while (q < text.size()) {
            const unsigned char c = static_cast<unsigned char>(text[q]);
            if (c == '"') {
                if (units < min_length) return false;
                value_start = position + 1;
                value_end = q;
                full_end = q + 1;
                return true;
            }
            if (c == '\r' || c == '\n') return false;
            if (c == '\\') {
                if (q + 1 >= text.size() || text[q + 1] == '\n') return false;
                q += 1 + credential_rune_length(text, q + 1);
            } else {
                q += credential_rune_length(text, q);
            }
            ++units;
        }
        return false;
    }
    if (quote == '\'') {
        std::size_t q = position + 1;
        std::size_t units = 0;
        while (q < text.size()) {
            const unsigned char c = static_cast<unsigned char>(text[q]);
            if (c == '\'') {
                if (units < min_length) return false;
                value_start = position + 1;
                value_end = q;
                full_end = q + 1;
                return true;
            }
            if (c == '\r' || c == '\n') return false;
            q += credential_rune_length(text, q);
            ++units;
        }
        return false;
    }
    std::size_t q = position;
    std::size_t units = 0;
    while (q < text.size()) {
        const unsigned char c = static_cast<unsigned char>(text[q]);
        if (credential_space(c) || c == ',' || c == ';' || c == '}' || c == ']' || c == '&' ||
            c == '"' || c == '\'' || c == '<' || c == '>') break;
        q += credential_rune_length(text, q);
        ++units;
    }
    if (units < min_length) return false;
    value_start = position;
    value_end = q;
    full_end = q;
    return true;
}

bool parse_credential_value(std::string_view text, std::size_t position, std::size_t min_length,
                            std::size_t& full_end, std::size_t& value_start, std::size_t& value_end) {
    if (position < text.size() && (text[position] == '"' || text[position] == '\'')) ++position;
    position = credential_skip_space(text, position);
    std::size_t separators[2];
    int separator_count = 0;
    if (position + 1 < text.size() &&
        ((text[position] == ':' && text[position + 1] == '=') ||
         (text[position] == '=' && text[position + 1] == '>'))) {
        separators[separator_count++] = position + 2;
    }
    if (position < text.size() && (text[position] == '=' || text[position] == ':')) {
        separators[separator_count++] = position + 1;
    }
    bool found = false;
    std::size_t best_end = 0, best_start = 0, best_value_end = 0;
    for (int i = 0; i < separator_count; ++i) {
        std::size_t end = 0, start = 0, value = 0;
        if (!parse_credential_value_at(text, separators[i], min_length, end, start, value)) continue;
        if (!found || end > best_end) {
            found = true;
            best_end = end;
            best_start = start;
            best_value_end = value;
        }
    }
    if (!found) return false;
    full_end = best_end;
    value_start = best_start;
    value_end = best_value_end;
    return true;
}

} // namespace

CredentialScanner::CredentialScanner(const std::set<std::string, std::less<>>& fields,
                                     std::size_t min_length)
    : min_length_(std::max<std::size_t>(1, min_length)) {
    std::vector<std::string> ascii_fields;
    std::vector<std::string> unicode_fields;
    auto expand_field = [](const std::string& field, std::vector<std::string>& output) {
        std::vector<std::string> variants{std::string{}};
        for (std::size_t position = 0; position < field.size();) {
            const auto first = static_cast<unsigned char>(field[position]);
            std::size_t length = 1;
            if ((first & 0xE0) == 0xC0) length = 2;
            else if ((first & 0xF0) == 0xE0) length = 3;
            else if ((first & 0xF8) == 0xF0) length = 4;
            if (position + length > field.size()) return false;
            const std::string rune = field.substr(position, length);
            position += length;
            std::vector<std::string> choices;
            if (first < 0x80) {
                choices.push_back(ascii_lower(rune));
            } else if (rune == "\xC3\xB1" || rune == "\xC3\x91") {
                choices = {"\xC3\xB1", "\xC3\x91"};
            } else if (rune == "\xC5\x82" || rune == "\xC5\x81") {
                choices = {"\xC5\x82", "\xC5\x81"};
            } else {
                return false;
            }
            std::vector<std::string> next;
            next.reserve(variants.size() * choices.size());
            for (const auto& base : variants)
                for (const auto& choice : choices) next.push_back(base + choice);
            if (next.size() > 16) return false;
            variants = std::move(next);
        }
        for (auto& variant : variants) output.push_back(std::move(variant));
        return true;
    };
    for (const auto& field : fields) {
        const bool ascii = std::all_of(field.begin(), field.end(),
                                       [](unsigned char c) { return c < 0x80; });
        if (ascii) ascii_fields.push_back(ascii_lower(field));
        else if (!expand_field(field, ascii_fields)) unicode_fields.push_back(field);
    }
    if (!ascii_fields.empty())
        fields_ = std::make_shared<LiteralMatcher>(ascii_fields, true);
    if (!unicode_fields.empty()) {
        std::string names;
        for (const auto& field : unicode_fields) {
            if (!names.empty()) names += '|';
            names += RE2::QuoteMeta(field);
        }
        unicode_fields_ = compile("credential_fields", "(?i:\\b(?:" + names + ")\\b)");
    }
}

void CredentialScanner::scan(std::string_view text, std::string_view lowered,
                             std::vector<CredentialMatch>& matches) const {
    std::vector<CredentialMatch> found;
    auto consider = [&](std::size_t start, std::size_t end) {
        if (start >= end) return;
        const bool before = start > 0 &&
            credential_word(static_cast<unsigned char>(text[start - 1]));
        const bool after = end < text.size() &&
            credential_word(static_cast<unsigned char>(text[end]));
        const bool at_start_word = credential_word(static_cast<unsigned char>(text[start]));
        const bool at_end_word = credential_word(static_cast<unsigned char>(text[end - 1]));
        if (before == at_start_word || after == at_end_word) return;
        std::size_t full_end = 0, value_start = 0, value_end = 0;
        if (!parse_credential_value(text, end, min_length_, full_end, value_start, value_end))
            return;
        // Leave XSRF-TOKEN to cookie_pair and bare token cookies outside its allowlist.
        if (lowered.substr(start, end - start) == "token" && text[end] == '=') {
            if (start >= 5 && lowered.substr(start - 5, 5) == "xsrf-") return;
            if (start == 0 && value_end < text.size() && text[value_end] == ';') {
                const auto next = text.find_first_not_of(" \t", value_end + 1);
                const auto separator = text.find_first_of("=; \t\r\n", next);
                if (separator != text.npos && separator > next && text[separator] == '=') return;
            }
        }
        found.push_back({start, full_end, value_start, value_end});
    };
    if (fields_) {
        fields_->scan(lowered, [&](std::size_t start, std::size_t end) {
            consider(start, end);
        });
    }
    if (unicode_fields_) {
        std::string_view part;
        std::size_t cursor = 0;
        while (unicode_fields_->Match(text, cursor, text.size(), RE2::UNANCHORED, &part, 1)) {
            if (part.empty()) throw std::invalid_argument("Zero-width match");
            const auto start = static_cast<std::size_t>(part.data() - text.data());
            consider(start, start + part.size());
            cursor = start + part.size();
        }
    }
    if (found.empty()) return;
    const auto before = [](const CredentialMatch& a, const CredentialMatch& b) {
        if (a.start != b.start) return a.start < b.start;
        if (a.end != b.end) return a.end > b.end;
        return a.value_start > b.value_start;
    };
    if (!std::is_sorted(found.begin(), found.end(), before))
        std::sort(found.begin(), found.end(), before);
    std::size_t cursor = 0;
    for (const auto& entry : found) {
        if (entry.start < cursor) continue;
        matches.push_back(entry);
        cursor = entry.end;
    }
}

CredentialSettings default_credentials() {
    CredentialSettings credentials;
    credentials.action = PatternAction::redact;
    for (const auto* field : {
        "password", "passwd", "pwd", "passphrase", "secret", "client_secret",
        "smtp_secret", "smtp_password", "secret_key", "secret_access_key",
        "aws_secret_access_key", "token", "access_token", "refresh_token",
        "auth_token", "id_token", "session_token", "bearer_token", "api_token",
        "api_key", "apikey", "api key", "backup_api_key", "access_key", "private_key",
        "presented_key", "signing_key", "master_key", "credential", "credentials",
        "authorization", "auth_header", "cookie", "session_cookie", "http_cookie",
        "http cookie", "set_cookie", "set-cookie",
        "pin", "pin_code", "pin code", "account_pin", "account pin", "card_pin",
        "card pin", "atm_pin", "passcode", "cvv", "cvc", "cvv2", "cvc2", "card_cvv",
        "card_cvc", "cvv code", "cvc code", "security_code", "security code",
        "card_security_code", "card security code", "credit_card_security_code",
        "otp", "otp_secret", "otp_secret_key", "mot_de_passe", "passwort",
        "contrasena", "contraseña", "senha", "parola", "wachtwoord", "haslo", "hasło",
        "api_nyckel", "api-nyckel"
    }) {
        credentials.fields.emplace(field);
    }
    return credentials;
}

std::shared_ptr<const CredentialSettings> shared_default_credentials() {
    static const auto value = std::make_shared<const CredentialSettings>(default_credentials());
    return value;
}

bool CredentialSettings::matches(std::string_view key) const {
    if (!enabled) return false;
    if (key.size() <= 128) {
        char buffer[128];
        std::size_t length = 0;
        for (const unsigned char value : key) {
            if (value >= 'A' && value <= 'Z') buffer[length++] = static_cast<char>(value - 'A' + 'a');
            else if (value < 0x80) buffer[length++] = static_cast<char>(value);
            else { return fields.contains(ascii_lower(key)); }
        }
        return fields.contains(std::string_view(buffer, length));
    }
    return fields.contains(ascii_lower(key));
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
        auto read_fields = [&](const Json& value) {
            if (!value.is_array() || value.empty() || value.size() > 256)
                throw std::invalid_argument("Expected 1-256 credential field names");
            std::set<std::string, std::less<>> fields;
            for (const auto& entry : value) {
                if (!entry.is_string()) throw std::invalid_argument("Expected credential field name string");
                const auto name = entry.get_ref<const std::string&>();
                if (!valid_field(name)) throw std::invalid_argument("Invalid credential field name");
                const auto normalized = ascii_lower(name);
                if (!fields.insert(normalized).second)
                    throw std::invalid_argument("Duplicate credential field name");
            }
            return fields;
        };
        const bool has_fields = options.contains("fields");
        const auto explicit_fields = has_fields ? read_fields(options.at("fields"))
                                                : std::set<std::string, std::less<>>{};
        const auto additional_fields = options.contains("additional_fields")
                                           ? read_fields(options.at("additional_fields"))
                                           : std::set<std::string, std::less<>>{};
        for (const auto& field : additional_fields) {
            if (explicit_fields.contains(field))
                throw std::invalid_argument("Duplicate credential field name");
        }
        if (has_fields) credentials.fields = explicit_fields;
        credentials.fields.insert(additional_fields.begin(), additional_fields.end());
        if (credentials.fields.size() > 256)
            throw std::invalid_argument("Too many credential field names");
        for (const auto& [key, value] : options.items()) {
            if (key == "fields" || key == "additional_fields") continue;
            if (key == "action") {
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

} // namespace camo
