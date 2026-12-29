// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "../internal.hpp"

#include <algorithm>
#include <cctype>
#include <cstddef>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace camo::detail {

std::shared_ptr<const Pattern::FastScanner> fast_scanner_date_of_birth() {
    return make_fast_scanner([](std::string_view text, std::string_view, std::vector<Detection>& out) {
        const auto n = text.size();
        auto digit = [&](std::size_t position) {
            return position < n && std::isdigit(static_cast<unsigned char>(text[position])) != 0;
        };
        auto separator = [&](std::size_t position) {
            return position < n &&
                   (text[position] == '-' || text[position] == '/' || text[position] == '.');
        };
        auto word = [&](std::size_t position) {
            return position < n &&
                   (std::isalnum(static_cast<unsigned char>(text[position])) != 0 || text[position] == '_');
        };
        auto blocks_end = [&](std::size_t position) {
            if (position >= n) return false;
            const auto next = static_cast<unsigned char>(text[position]);
            if (next == '_') return true;
            if (std::isalpha(next) == 0) return false;
            return !((next == 'r' || next == 'R') && position + 1 < n && text[position + 1] == '.');
        };
        auto digits_run = [&](std::size_t position) {
            std::size_t count = 0;
            while (digit(position + count)) ++count;
            return count;
        };
        // Mirrors greedy `\d{1,2}[-/.]`: one or two digits immediately followed by a separator.
        auto match_part = [&](std::size_t position, std::size_t& after_separator) -> bool {
            const auto run = digits_run(position);
            if (run >= 2 && separator(position + 2)) {
                after_separator = position + 3;
                return true;
            }
            if (run >= 1 && separator(position + 1)) {
                after_separator = position + 2;
                return true;
            }
            return false;
        };
        auto parse_date = [&](std::size_t start) -> std::size_t {
            // YYYY-MM-DD
            if (digit(start) && digit(start + 3) && separator(start + 4)) {
                std::size_t after_month = 0;
                if (match_part(start + 5, after_month)) {
                    const auto day = digits_run(after_month);
                    if (day >= 1) return after_month + std::min<std::size_t>(2, day);
                }
            }
            // DD-MM-YYYY
            std::size_t after_day = 0;
            if (match_part(start, after_day)) {
                std::size_t after_month = 0;
                if (match_part(after_day, after_month)) {
                    const auto year = digits_run(after_month);
                    if (year >= 2) return after_month + std::min<std::size_t>(4, year);
                }
            }
            return 0;
        };
        std::size_t i = 0;
        while (i < n) {
            if (!digit(i)) {
                ++i;
                continue;
            }
            const auto end = parse_date(i);
            if (end && (i == 0 || !word(i - 1)) && !blocks_end(end)) {
                out.emplace_back(i, end);
                i = end;
            } else {
                ++i;
            }
        }
    });
}

} // namespace camo::detail
