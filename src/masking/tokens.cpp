// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "internal.hpp"

#include "core/constants.hpp"
#include "masking/masking.hpp"

#include <charconv>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>

namespace camo {

using namespace detail;

std::string Masking::make_token(std::size_t index) const {
    std::string token = prefix_;
    for (int shift = (token::index_hex_digits - 1) * 4; shift >= 0; shift -= 4) {
        token += characters::lowercase_hex[(index >> shift) & 0xF];
    }
    token += '_';
    return token;
}

std::string Masking::mapping_token(std::string_view match) {
    if (shadow_) return "[CAMO_SHADOW]";
    if (key_) {
        if (prefix_.empty()) prefix_ = token::prefix;
        const auto id = stable_token(*key_, scope_, match);
        if (tokens_.find(id) == tokens_.end()) {
            if (tokens_.size() >= limits::max_distinct_secrets) {
                throw std::length_error("Too many distinct secrets");
            }
            if (tokens_.empty()) tokens_.reserve(16);
            tokens_.emplace(id, std::string(match));
        }
        return id;
    }
    auto found = indices_.find(match);
    if (found == indices_.end()) {
        if (secrets_.size() == limits::max_distinct_secrets) throw std::length_error("Too many distinct secrets");
        if (prefix_.empty()) prefix_ = random_prefix();
        if (indices_.empty()) {
            indices_.reserve(16);
            secrets_.reserve(16);
        }
        found = indices_.emplace(std::string(match), secrets_.size()).first;
        secrets_.emplace_back(match);
    }
    return make_token(found->second);
}

bool Masking::is_mapped_token(std::string_view text) const {
    if (text.empty()) return false;
    if (text == "[REDACTED]") return true;
    if (prefix_.empty()) return false;
    const auto token_length = prefix_.size() + (key_ ? token::stable_hex_digits : token::index_hex_digits) + 1;
    return text.size() == token_length && lookup(text).has_value();
}

void Masking::rescope(std::string& payload, std::string scope) {
    scope_ = std::move(scope);
    if (!key_ || tokens_.empty()) return;
    const auto token_length = prefix_.size() + token::stable_hex_digits + 1;
    std::unordered_map<std::string, std::string, StringHash, std::equal_to<>> replacements;
    std::unordered_map<std::string, std::string, StringHash, std::equal_to<>> updated;
    replacements.reserve(tokens_.size());
    updated.reserve(tokens_.size());
    for (const auto& [old_id, match] : tokens_) {
        auto new_id = stable_token(*key_, scope_, match);
        if (updated.find(new_id) == updated.end()) {
            if (updated.size() >= limits::max_distinct_secrets) {
                throw std::length_error("Too many distinct secrets");
            }
            updated.emplace(new_id, match);
        }
        replacements.emplace(old_id, std::move(new_id));
    }
    std::string output;
    output.reserve(payload.size());
    const std::string_view view(payload);
    std::size_t offset = 0;
    while (offset < payload.size()) {
        const auto start = view.find(prefix_, offset);
        if (start == std::string_view::npos) {
            output.append(payload, offset, payload.size() - offset);
            break;
        }
        output.append(payload, offset, start - offset);
        const auto candidate = view.substr(start, token_length);
        if (candidate.size() == token_length) {
            if (auto found = replacements.find(candidate); found != replacements.end()) {
                output += found->second;
                offset = start + token_length;
                continue;
            }
        }
        output += payload[start];
        offset = start + 1;
    }
    tokens_ = std::move(updated);
    payload = std::move(output);
}

std::optional<std::string_view> Masking::lookup(std::string_view token) const {
    if (key_) {
        const auto found = tokens_.find(token);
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

} // namespace camo
