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
            if (next == '_' || std::isdigit(next) != 0) return true;
            if (std::isalpha(next) == 0) return false;
            return !((next == 'r' || next == 'R') && position + 1 < n && text[position + 1] == '.');
        };
        // Read at most `limit` digits starting at `position`, returning their count.
        auto bounded_digits = [&](std::size_t position, std::size_t limit) {
            std::size_t count = 0;
            while (count < limit && digit(position + count)) ++count;
            return count;
        };
        // Mirrors greedy `\d{1,2}[-/.]`: one or two digits immediately followed by a separator.
        auto match_part = [&](std::size_t position, std::size_t& after_separator) -> bool {
            if (separator(position + 1) && digit(position)) {
                after_separator = position + 2;
                return true;
            }
            if (digit(position) && digit(position + 1) && separator(position + 2)) {
                after_separator = position + 3;
                return true;
            }
            return false;
        };
        auto parse_date = [&](std::size_t start) -> std::size_t {
            // YYYY-MM-DD
            if (bounded_digits(start, 4) == 4 && separator(start + 4)) {
                std::size_t after_month = 0;
                if (match_part(start + 5, after_month)) {
                    const auto day = bounded_digits(after_month, 2);
                    if (day >= 1) return after_month + day;
                }
            }
            // DD-MM-YYYY
            std::size_t after_day = 0;
            if (match_part(start, after_day)) {
                std::size_t after_month = 0;
                if (match_part(after_day, after_month)) {
                    const auto year = bounded_digits(after_month, 4);
                    if (year >= 2) return after_month + year;
                }
            }
            return 0;
        };
        std::size_t i = 0;
        while (i < n) {
            if (!digit(i) || (i > 0 && word(i - 1))) {
                ++i;
                continue;
            }
            const auto end = parse_date(i);
            if (end && !blocks_end(end)) {
                out.emplace_back(i, end);
                i = end;
            } else {
                ++i;
            }
        }
    });
}

} // namespace camo::detail
