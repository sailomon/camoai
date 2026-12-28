// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <cctype>
#include <cstddef>
#include <string_view>

namespace camo::detail::id {

inline bool word_char(unsigned char c) {
    return std::isalnum(c) != 0 || c == '_';
}

inline bool token_bounds(std::string_view text, std::size_t start, std::size_t end) {
    if (start >= end || end > text.size()) return false;
    if (start && word_char(static_cast<unsigned char>(text[start - 1]))) return false;
    if (end < text.size() && word_char(static_cast<unsigned char>(text[end]))) return false;
    return true;
}

inline bool digits_at(std::string_view text, std::size_t position, std::size_t count) {
    if (position + count > text.size()) return false;
    for (std::size_t i = 0; i < count; ++i) {
        const char c = text[position + i];
        if (c < '0' || c > '9') return false;
    }
    return true;
}

inline bool alnum_at(std::string_view text, std::size_t position, std::size_t count) {
    if (position + count > text.size()) return false;
    for (std::size_t i = 0; i < count; ++i) {
        const char c = text[position + i];
        if (!((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')))
            return false;
    }
    return true;
}

// Calls `visit(start, end)` for every maximal ASCII digit run.
template<class Visit>
void for_each_digit_run(std::string_view text, Visit&& visit) {
    std::size_t i = 0;
    while (i < text.size()) {
        while (i < text.size() && (text[i] < '0' || text[i] > '9')) ++i;
        const auto start = i;
        while (i < text.size() && text[i] >= '0' && text[i] <= '9') ++i;
        if (i > start) visit(start, i);
    }
}

// Calls `visit(start, end)` for every maximal ASCII alphanumeric run.
template<class Visit>
void for_each_alnum_run(std::string_view text, Visit&& visit) {
    std::size_t i = 0;
    while (i < text.size()) {
        while (i < text.size()) {
            const char c = text[i];
            if ((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')) break;
            ++i;
        }
        const auto start = i;
        while (i < text.size()) {
            const char c = text[i];
            if (!((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')))
                break;
            ++i;
        }
        if (i > start) visit(start, i);
    }
}

// Calls `visit(start, end)` for digit groups separated by single `separator`
// characters (for example spaced or hyphenated national identifiers).
template<class Visit>
void for_each_grouped_digit_run(std::string_view text, char separator, std::size_t min_digits,
                                std::size_t max_digits, Visit&& visit) {
    std::size_t i = 0;
    while (i < text.size()) {
        if (text[i] < '0' || text[i] > '9') {
            ++i;
            continue;
        }
        if (i > 0 && word_char(static_cast<unsigned char>(text[i - 1]))) {
            ++i;
            continue;
        }
        std::size_t end = i;
        std::size_t digits = 0;
        std::size_t groups = 1;
        while (end < text.size()) {
            if (text[end] >= '0' && text[end] <= '9') {
                ++digits;
                ++end;
                continue;
            }
            if (text[end] == separator && end + 1 < text.size() &&
                text[end + 1] >= '0' && text[end + 1] <= '9' && groups < 8) {
                ++groups;
                ++end;
                continue;
            }
            break;
        }
        if (digits >= min_digits && digits <= max_digits &&
            (end == text.size() || !word_char(static_cast<unsigned char>(text[end])))) {
            visit(i, end);
            i = end;
        } else {
            ++i;
        }
    }
}

} // namespace camo::detail::id
