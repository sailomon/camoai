// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "../internal.hpp"

#include <cstddef>
#include <memory>
#include <string_view>
#include <vector>

namespace camo::detail {

std::shared_ptr<const Pattern::FastScanner> fast_scanner_email() {
    return make_fast_scanner([](std::string_view text, std::string_view, std::vector<Detection>& out) {
        const auto n = text.size();
        auto local = [](unsigned char c) {
            return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                   c == '.' || c == '!' || c == '#' || c == '$' || c == '%' || c == '&' ||
                   c == '\'' || c == '*' || c == '+' || c == '/' || c == '=' || c == '?' ||
                   c == '^' || c == '_' || c == 96 || c == '{' || c == '|' || c == '}' ||
                   c == '~' || c == '-';
        };
        auto domain = [](unsigned char c) {
            return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                   c == '-';
        };
        auto alpha = [](unsigned char c) {
            return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
        };
        for (std::size_t i = 0; i < n;) {
            if (!local(static_cast<unsigned char>(text[i]))) { ++i; continue; }
            std::size_t at = i;
            while (at < n && local(static_cast<unsigned char>(text[at]))) ++at;
            if (at >= n || text[at] != '@') { i = at; continue; }
            std::size_t position = at + 1;
            std::size_t best = 0;
            auto read_label = [&](std::size_t start, std::size_t& end) {
                end = start;
                while (end < n && domain(static_cast<unsigned char>(text[end]))) ++end;
                return end > start;
            };
            std::size_t label_end = 0;
            if (read_label(position, label_end)) {
                position = label_end;
                while (position < n && text[position] == '.') {
                    std::size_t next_end = 0;
                    if (!read_label(position + 1, next_end)) break;
                    const auto label_start = position + 1;
                    std::size_t letters = label_start;
                    while (letters < next_end &&
                           alpha(static_cast<unsigned char>(text[letters]))) ++letters;
                    const auto length = letters - label_start;
                    if (length >= 2 &&
                        (letters == n || !fast_word(static_cast<unsigned char>(text[letters])))) {
                        if (letters > best) best = letters;
                    }
                    position = next_end;
                }
            }
            if (best) {
                out.emplace_back(i, best);
                i = best;
            } else {
                i = at + 1;
            }
        }
    });
}

} // namespace camo::detail
