// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include "core/constants.hpp"
#include "masking/byte_kernels.hpp"
#include "masking/masking.hpp"

#include <re2/re2.h>
#include "core/json.hpp"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <random>
#include <stdexcept>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

namespace camo::detail {

using Json = camo::Json;

inline std::shared_ptr<const re2::RE2> compile(const std::string& name, const std::string& pattern) {
    RE2::Options options;
    options.set_log_errors(false);
    options.set_longest_match(true);
    auto regex = std::make_shared<RE2>(pattern, options);
    if (!regex->ok() || RE2::PartialMatch("", *regex)) {
        throw std::runtime_error("Invalid or empty-matching pattern: " + name);
    }
    return regex;
}

inline PatternAction pattern_action(const Json& value) {
    if (value == "mask") return PatternAction::mask;
    if (value == "redact") return PatternAction::redact;
    if (value == "block") return PatternAction::block;
    if (value == "flag") return PatternAction::flag;
    throw std::invalid_argument("Expected mask, redact, flag or block");
}

inline PatternAction builtin_default_action(std::string_view name) {
    return name == "email" ? PatternAction::mask : PatternAction::redact;
}

inline bool unicode_word_codepoint(uint32_t cp) {
    if (cp < 0x80) return std::isalnum(static_cast<unsigned char>(cp)) != 0 || cp == '_';
    if (cp == 0xA0 || cp == 0x1680 || (cp >= 0x2000 && cp <= 0x200A) ||
        cp == 0x2028 || cp == 0x2029 || cp == 0x202F || cp == 0x205F ||
        cp == 0x3000) return false;
    if (cp <= 0xBF) return false;
    if (cp >= 0x2000 && cp <= 0x2BFF) return false;
    if (cp >= 0x3000 && cp <= 0x303F) return false;
    if (cp >= 0xFF01 && cp <= 0xFF0F) return false;
    if (cp >= 0xFF1A && cp <= 0xFF20) return false;
    if (cp >= 0xFF3B && cp <= 0xFF40) return false;
    if (cp >= 0xFF5B && cp <= 0xFF65) return false;
    return true;
}

inline std::size_t previous_codepoint_start(std::string_view text, std::size_t position) {
    auto start = position;
    for (std::size_t continuation = 0; start > 0 && continuation < 3; ++continuation) {
        if ((static_cast<unsigned char>(text[start - 1]) & 0xC0) != 0x80) break;
        --start;
    }
    if (start > 0) --start;
    return start;
}

inline std::pair<uint32_t, std::size_t> decode_codepoint(std::string_view text, std::size_t position) {
    const auto first = static_cast<unsigned char>(text[position]);
    std::size_t length = 1;
    if ((first & 0xE0) == 0xC0) length = 2;
    else if ((first & 0xF0) == 0xE0) length = 3;
    else if ((first & 0xF8) == 0xF0) length = 4;
    if (length > text.size() - position) return {first, 1};
    uint32_t cp = length == 1 ? first : (first & ((1u << (8 - length - 1)) - 1u));
    for (std::size_t i = 1; i < length; ++i) {
        const auto next = static_cast<unsigned char>(text[position + i]);
        if ((next & 0xC0) != 0x80) return {first, 1};
        cp = (cp << 6) | (next & 0x3F);
    }
    constexpr uint32_t minimum[] = {0, 0, 0x80, 0x800, 0x10000};
    if (cp < minimum[length] || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) return {first, 1};
    return {cp, length};
}

inline bool entity_boundaries(std::string_view text, std::size_t start, std::size_t end) {
    if (start) {
        const auto previous = previous_codepoint_start(text, start);
        const auto [cp, length] = decode_codepoint(text, previous);
        (void)length;
        if (unicode_word_codepoint(cp)) return false;
    }
    if (end < text.size()) {
        const auto [cp, length] = decode_codepoint(text, end);
        (void)length;
        if (unicode_word_codepoint(cp)) return false;
    }
    return true;
}

inline std::string lowercase(std::string_view value) {
    std::string result(value);
    for (auto& c : result) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return result;
}

inline std::string normalize_field_name(std::string_view value) {
    auto result = lowercase(value);
    std::erase_if(result, [](char c) { return c == '_' || c == '-' || c == ' '; });
    return result;
}

inline std::string ascii_lower(std::string_view value) {
    std::string result(value);
    if (result.size() < simd::kMinBytes) {
        for (std::size_t i = 0; i < result.size(); ++i) {
            const auto c = static_cast<unsigned char>(result[i]);
            if (c >= 'a' && c <= 'z') continue;
            if (c >= 'A' && c <= 'Z') {
                result[i] = static_cast<char>(c - 'A' + 'a');
                continue;
            }
            if (c < 0x80) continue;
            if (i + 1 < result.size()) {
                const auto second = static_cast<unsigned char>(result[i + 1]);
                if ((c == 0xC4 && (second == 0x84 || second == 0x86 || second == 0x98)) ||
                    (c == 0xC5 && (second == 0x81 || second == 0x83 || second == 0x9A ||
                                   second == 0xB9 || second == 0xBB)) ||
                    ((c == 0xC3 && (second == 0x91 || second == 0x93)))) {
                    const char mapped = c == 0xC3 ? static_cast<char>(second + 0x20)
                                                  : static_cast<char>(second + 1);
                    result[i + 1] = mapped;
                    ++i;
                }
            }
        }
        return result;
    }
    if (!simd::ascii_lower_inplace(result.data(), result.size())) return result;
    for (std::size_t i = 0; i < result.size(); ++i) {
        const auto c = static_cast<unsigned char>(result[i]);
        if (c < 0x80) continue;
        if (i + 1 < result.size()) {
            const auto second = static_cast<unsigned char>(result[i + 1]);
            if ((c == 0xC4 && (second == 0x84 || second == 0x86 || second == 0x98)) ||
                (c == 0xC5 && (second == 0x81 || second == 0x83 || second == 0x9A ||
                               second == 0xB9 || second == 0xBB)) ||
                ((c == 0xC3 && (second == 0x91 || second == 0x93)))) {
                const char mapped = c == 0xC3 ? static_cast<char>(second + 0x20)
                                              : static_cast<char>(second + 1);
                result[i + 1] = mapped;
                ++i;
            }
        }
    }
    return result;
}

inline bool has_ascii_digit(std::string_view text) {
    if (text.size() >= simd::kMinBytes) return simd::has_ascii_digit(text);
    for (unsigned char c : text) if (c >= '0' && c <= '9') return true;
    return false;
}

inline bool has_ascii_alpha(std::string_view text) {
    if (text.size() >= simd::kMinBytes) return simd::has_ascii_alpha(text);
    for (unsigned char c : text)
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) return true;
    return false;
}

inline bool has_ascii_hex(std::string_view text) {
    if (text.size() >= simd::kMinBytes) return simd::has_ascii_hex(text);
    for (unsigned char c : text)
        if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))
            return true;
    return false;
}

inline bool has_alpha_or_non_ascii(std::string_view text) {
    if (text.size() >= simd::kMinBytes) return simd::has_alpha_or_non_ascii(text);
    for (unsigned char c : text)
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c >= 0x80) return true;
    return false;
}

inline std::size_t count_ascii_digits(std::string_view text) {
    if (text.size() >= simd::kMinBytes) return simd::count_ascii_digits(text);
    std::size_t count = 0;
    for (unsigned char c : text) count += c >= '0' && c <= '9';
    return count;
}

inline bool has_digit_run(std::string_view text, std::size_t minimum) {
    if (text.size() >= simd::kMinBytes) return simd::has_digit_run(text, minimum);
    std::size_t run = 0;
    for (unsigned char c : text) {
        if (c >= '0' && c <= '9') {
            if (++run >= minimum) return true;
        } else {
            run = 0;
        }
    }
    return false;
}

inline bool has_ascii_alpha_run(std::string_view text, std::size_t minimum) {
    if (text.size() >= simd::kMinBytes) return simd::has_ascii_alpha_run(text, minimum);
    std::size_t run = 0;
    for (unsigned char c : text) {
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
            if (++run >= minimum) return true;
        } else {
            run = 0;
        }
    }
    return false;
}

inline bool has_ascii_alnum_run(std::string_view text, std::size_t minimum) {
    if (text.size() >= simd::kMinBytes) return simd::has_ascii_alnum_run(text, minimum);
    std::size_t run = 0;
    for (unsigned char c : text) {
        if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
            if (++run >= minimum) return true;
        } else {
            run = 0;
        }
    }
    return false;
}

inline std::size_t find_ascii_digit(std::string_view text, std::size_t from) {
    if (from >= text.size()) return std::string_view::npos;
    const auto first = static_cast<unsigned char>(text[from]);
    if (first >= '0' && first <= '9') return from;
    if (text.size() >= simd::kMinBytes) return simd::find_ascii_digit(text, from + 1);
    for (std::size_t i = from + 1; i < text.size(); ++i) {
        const auto c = static_cast<unsigned char>(text[i]);
        if (c >= '0' && c <= '9') return i;
    }
    return std::string_view::npos;
}

inline std::size_t find_ascii_hex(std::string_view text, std::size_t from) {
    if (from >= text.size()) return std::string_view::npos;
    const auto first = static_cast<unsigned char>(text[from]);
    if ((first >= '0' && first <= '9') || (first >= 'a' && first <= 'f') ||
        (first >= 'A' && first <= 'F')) return from;
    if (text.size() >= simd::kMinBytes) return simd::find_ascii_hex(text, from + 1);
    for (std::size_t i = from + 1; i < text.size(); ++i) {
        const auto c = static_cast<unsigned char>(text[i]);
        if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))
            return i;
    }
    return std::string_view::npos;
}

inline std::size_t find_ascii_any(std::string_view text, std::size_t from,
                                  std::string_view bytes) {
    if (from >= text.size() || bytes.empty()) return std::string_view::npos;
    if (bytes.find(text[from]) != std::string_view::npos) return from;
    if (text.size() >= simd::kMinBytes) return simd::find_ascii_any(text, from + 1, bytes);
    for (std::size_t i = from + 1; i < text.size(); ++i)
        if (bytes.find(text[i]) != std::string_view::npos) return i;
    return std::string_view::npos;
}

inline bool has_postal_code_shape(std::string_view text) {
    for (std::size_t i = 0; i + 6 <= text.size(); ++i) {
        if (std::isdigit(static_cast<unsigned char>(text[i])) &&
            std::isdigit(static_cast<unsigned char>(text[i + 1])) &&
            text[i + 2] == '-' &&
            std::isdigit(static_cast<unsigned char>(text[i + 3])) &&
            std::isdigit(static_cast<unsigned char>(text[i + 4])) &&
            std::isdigit(static_cast<unsigned char>(text[i + 5]))) return true;
    }
    return false;
}

using LiteralList = std::vector<std::pair<std::string, bool>>;

struct GuardPassCache {
    std::string lowered_storage;
    bool lowered_ready = false;
    std::vector<std::pair<const GuardIndex*, std::vector<unsigned char>>> cache;

    std::string_view lowered(std::string_view text) {
        if (!lowered_ready) {
            lowered_storage = ascii_lower(text);
            lowered_ready = true;
        }
        return lowered_storage;
    }

    bool passes(const Pattern& pattern, std::string_view text) {
        if (!pattern.guard) return true;
        const auto* index = pattern.guard_index.get();
        if (!index) return true;
        for (const auto& [cached, values] : cache)
            if (cached == index)
                return pattern.guard_slot < values.size() && values[pattern.guard_slot] != 0;
        auto values = index->evaluate(text, lowered(text));
        const bool result = pattern.guard_slot < values.size() && values[pattern.guard_slot] != 0;
        cache.emplace_back(index, std::move(values));
        return result;
    }
};

using GuardPtr = std::shared_ptr<const PatternGuard>;

inline GuardPtr any_literal(LiteralList literals) {
    // Guards always scan the case-folded text, so they are deliberately
    // case-insensitive over-approximations; the flag documents intent at call sites.
    auto result = std::make_shared<PatternGuard>();
    GuardClause clause;
    clause.literals.reserve(literals.size());
    for (auto& [literal, ignore_case] : literals) {
        (void)ignore_case;
        clause.literals.push_back(ascii_lower(literal));
    }
    result->clauses.push_back(std::move(clause));
    return result;
}

template<class Test>
GuardPtr guard(Test test) {
    auto result = std::make_shared<PatternGuard>();
    GuardClause clause;
    clause.predicate = std::move(test);
    result->clauses.push_back(std::move(clause));
    return result;
}

inline GuardPtr combine_guards(std::vector<GuardPtr> guards) {
    auto result = std::make_shared<PatternGuard>();
    for (const auto& item : guards)
        if (item) result->clauses.insert(result->clauses.end(), item->clauses.begin(), item->clauses.end());
    return result;
}

inline bool fast_word(unsigned char c) {
    return std::isalnum(c) != 0 || c == '_';
}

template<class Function>
inline std::shared_ptr<const Pattern::FastScanner> make_fast_scanner(Function function) {
    return std::make_shared<Pattern::FastScanner>(std::move(function));
}

inline bool digits_at(std::string_view text, std::size_t position, std::size_t count) {
    if (position + count > text.size()) return false;
    for (std::size_t i = 0; i < count; ++i)
        if (std::isdigit(static_cast<unsigned char>(text[position + i])) == 0) return false;
    return true;
}

std::shared_ptr<const Pattern::FastScanner> fast_scanner_for(std::string_view name);
std::shared_ptr<const Pattern::FastScanner> fast_scanner_email();
std::shared_ptr<const Pattern::FastScanner> fast_scanner_bearer();
std::shared_ptr<const Pattern::FastScanner> fast_scanner_payment_code();
std::shared_ptr<const Pattern::FastScanner> fast_scanner_date_of_birth();
std::shared_ptr<const Pattern::FastScanner> fast_scanner_pesel();
std::shared_ptr<const Pattern::FastScanner> fast_scanner_regon();
std::shared_ptr<const Pattern::FastScanner> fast_scanner_ssn();
std::shared_ptr<const Pattern::FastScanner> fast_scanner_nip();
std::shared_ptr<const Pattern::FastScanner> fast_scanner_ipv4();
std::shared_ptr<const Pattern::FastScanner> fast_scanner_payment_card();
std::shared_ptr<const Pattern::FastScanner> fast_scanner_phone();
std::shared_ptr<const Pattern::FastScanner> fast_scanner_iban();
std::shared_ptr<const Pattern::FastScanner> fast_scanner_identifier(std::string_view name);
GuardPtr builtin_prefilter(std::string_view name);

std::vector<std::string> parse_context_path(std::string_view raw);
bool match_context_path(const std::vector<std::string>& pattern, std::size_t pi,
                        const std::vector<std::string>& path, std::size_t si);

struct Deterministic {
    std::string expression;
    std::function<ValidationResult(std::string_view, std::size_t, std::size_t)> validate;
    PatternAction default_action = PatternAction::mask;
    unsigned capture_count = 0;
    std::vector<unsigned> target_groups;
};

bool all_digits(std::string_view value);
int current_year();
bool valid_calendar_date(int year, int month, int day);
int parse_digits(std::string_view value);
std::optional<int> month_number(std::string_view value);
bool validate_bearer_token(std::string_view text, std::size_t start, std::size_t end);
bool validate_date_of_birth(std::string_view text, std::size_t start, std::size_t end);
bool validate_postal_address(std::string_view text, std::size_t start, std::size_t end);
bool validate_record_id(std::string_view text, std::size_t start, std::size_t end);
bool validate_phone(std::string_view text, std::size_t start, std::size_t end);
bool validate_uuid(std::string_view text, std::size_t start, std::size_t end);
bool validate_ipv4(std::string_view text, std::size_t start, std::size_t end);
bool validate_ipv6(std::string_view text, std::size_t start, std::size_t end);
bool validate_mac_address(std::string_view text, std::size_t start, std::size_t end);
bool validate_bic_swift(std::string_view text, std::size_t start, std::size_t end);
ValidationResult validate_iban(std::string_view text, std::size_t start, std::size_t end);
ValidationResult validate_pesel(std::string_view text, std::size_t start, std::size_t end);
ValidationResult validate_nip(std::string_view text, std::size_t start, std::size_t end);
ValidationResult validate_regon(std::string_view text, std::size_t start, std::size_t end);
ValidationResult validate_credit_card(std::string_view text, std::size_t start, std::size_t end);
ValidationResult validate_identifier(std::string_view name, std::string_view text,
                                     std::size_t start, std::size_t end);
bool validate_ssn(std::string_view text, std::size_t start, std::size_t end);
bool validate_vin(std::string_view text, std::size_t start, std::size_t end);
bool validate_imei(std::string_view text, std::size_t start, std::size_t end);
bool validate_iccid(std::string_view text, std::size_t start, std::size_t end);
bool validate_crypto_wallet(std::string_view text, std::size_t start, std::size_t end);

std::string date_of_birth_expression();
std::string postal_address_expression();
std::string record_id_expression();

Patterns build_patterns(const Json& config, bool classify = false,
                        const CredentialSettings* configured = nullptr,
                        std::size_t regex_shards = 1,
                        ParallelStrategy strategy = ParallelStrategy::serial,
                        std::shared_ptr<AdaptiveWeights> adaptive_weights = {});

inline std::string random_prefix() {
    std::random_device random;
    std::string prefix = token::prefix;
    for (std::size_t i = 0; i < token::prefix_hex_digits / 2; ++i) {
        const auto byte = static_cast<unsigned char>(random() & 0xFF);
        prefix += characters::lowercase_hex[byte >> 4];
        prefix += characters::lowercase_hex[byte & 0xF];
    }
    prefix += '_';
    return prefix;
}

} // namespace camo::detail
