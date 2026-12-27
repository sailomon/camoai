// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "internal.hpp"

#include "core/constants.hpp"
#include "masking/masking.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <stdexcept>
#include <string>
#include <string_view>

namespace camo {

using namespace detail;

namespace {
std::size_t json_escaped_size(std::string_view value) {
    std::size_t size = 0;
    for (unsigned char c : value) {
        if (c == '"' || c == '\\' || c == '\b' || c == '\f' || c == '\n' || c == '\r' || c == '\t')
            size += 2;
        else if (c < 0x20)
            size += 6;
        else
            ++size;
    }
    return size;
}
}

bool Masking::restore_fragment_needed(std::string_view text, std::string_view pending,
                                      bool final) const {
    if (!restore_enabled_ || prefix_.empty()) return false;
    if (!pending.empty()) return true;
    if (text.find(prefix_) != std::string_view::npos) return true;
    if (final) return false;
    const auto limit = std::min(text.size(), prefix_.size() - 1);
    for (std::size_t size = limit; size > 0; --size) {
        if (text.ends_with(prefix_.substr(0, size))) return true;
    }
    return false;
}

std::string Masking::restore_fragment(std::string_view text, std::string& pending, bool final, bool json_string) {
    if (!restore_enabled_) {
        pending.clear();
        return std::string(text);
    }
    if (prefix_.empty()) return std::string(text);

    std::string input = std::move(pending);
    pending.clear();
    input.append(text);
    const auto token_length = prefix_.size() + (key_ ? token::stable_hex_digits : token::index_hex_digits) + 1;
    const std::string_view view = input;
    std::string output;
    output.reserve(input.size());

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
                if (json_string) {
                    if (json_escaped_size(*secret) > remaining_restored_bytes_) {
                        throw std::length_error("Restored response exceeds limit");
                    }
                    const auto quoted = Json(std::string(*secret)).dump();
                    const auto escaped = quoted.size() - 2;
                    if (escaped > remaining_restored_bytes_) {
                        throw std::length_error("Restored response exceeds limit");
                    }
                    remaining_restored_bytes_ -= escaped;
                    output.append(quoted, 1, escaped);
                } else {
                    if (secret->size() > remaining_restored_bytes_) {
                        throw std::length_error("Restored response exceeds limit");
                    }
                    remaining_restored_bytes_ -= secret->size();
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

void Masking::restore_tokens(
    std::string_view text,
    const std::function<void(std::size_t, std::size_t, std::string_view)>& emit) {
    if (!restore_enabled_ || prefix_.empty() || text.empty()) return;
    const auto token_length = prefix_.size() + (key_ ? token::stable_hex_digits : token::index_hex_digits) + 1;
    std::size_t offset = 0;
    while (offset < text.size()) {
        const auto start = text.find(prefix_, offset);
        if (start == std::string_view::npos) return;
        const auto token = text.substr(start, token_length);
        if (token.size() == token_length) {
            if (const auto secret = lookup(token)) {
                if (secret->size() > remaining_restored_bytes_) {
                    throw std::length_error("Restored response exceeds limit");
                }
                remaining_restored_bytes_ -= secret->size();
                emit(start, start + token_length, *secret);
                offset = start + token_length;
                continue;
            }
        }
        offset = start + 1;
    }
}

} // namespace camo
