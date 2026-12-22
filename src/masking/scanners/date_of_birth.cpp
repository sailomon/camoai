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
    return make_fast_scanner([](std::string_view text, std::string_view lowered, std::vector<Detection>& out) {
        const std::string_view folded = lowered;
        const auto n = text.size();
        auto starts = [&](std::size_t position, std::string_view literal) {
            return position + literal.size() <= n &&
                   std::string_view(folded).substr(position, literal.size()) == literal;
        };
        auto skip = [&](std::size_t position) {
            while (position < n) {
                const auto c = static_cast<unsigned char>(folded[position]);
                if (c != ' ' && c != '\t' && c != '\n' && c != '\r' && c != '\f')
                    break;
                ++position;
            }
            return position;
        };
        auto skip_plus = [&](std::size_t position) {
            const auto next = skip(position);
            return next > position ? next : n + 1;
        };
        auto match_context = [&](std::size_t position, std::vector<std::size_t>& ends) {
            ends.clear();
            const auto initial = static_cast<unsigned char>(folded[position]);
            if (initial == 'd') {
                if (starts(position, "date")) {
                    auto p = skip_plus(position + 4);
                    if (p <= n && starts(p, "of")) {
                        p = skip_plus(p + 2);
                        if (p <= n && starts(p, "birth")) ends.push_back(p + 5);
                    }
                }
                if (starts(position, "data")) {
                    auto p = skip_plus(position + 4);
                    if (p <= n && starts(p, "urodzenia")) ends.push_back(p + 9);
                }
                if (starts(position, "dob")) ends.push_back(position + 3);
                return;
            }
            if (initial == 'b') {
                if (starts(position, "born")) {
                    ends.push_back(position + 4);
                    auto p = skip_plus(position + 4);
                    if (p <= n && starts(p, "on")) ends.push_back(p + 2);
                }
                if (starts(position, "birth")) {
                    auto p = skip(position + 5);
                    if (p <= n && starts(p, "date")) ends.push_back(p + 4);
                    if (p <= n && starts(p, "day")) ends.push_back(p + 3);
                }
                if (starts(position, "birthday")) ends.push_back(position + 8);
                return;
            }
            if (starts(position, "urodzony")) ends.push_back(position + 8);
            if (starts(position, "urodzona")) ends.push_back(position + 8);
            if (starts(position, "urodził")) {
                auto p = skip_plus(position + 8);
                if (p <= n && starts(p, "się")) ends.push_back(p + 4);
            }
            if (starts(position, "urodziła")) {
                auto p = skip_plus(position + 9);
                if (p <= n && starts(p, "się")) ends.push_back(p + 4);
            }
            if (starts(position, "ur.")) ends.push_back(position + 3);
        };
        static constexpr std::string_view months[] = {
            "january", "jan", "february", "feb", "march", "mar", "april", "apr",
            "may", "june", "jun", "july", "jul", "august", "aug", "september",
            "sept", "sep", "october", "oct", "november", "nov", "december", "dec",
            "stycznia", "lutego", "marca", "kwietnia", "maja", "czerwca", "lipca",
            "sierpnia", "września", "wrzesnia", "października", "pazdziernika",
            "listopada", "grudnia"
        };
        auto match_month = [&](std::size_t position) -> std::size_t {
            std::size_t best = 0;
            for (const auto month : months) {
                if (month.size() > best && starts(position, month) &&
                    position + month.size() <= n) best = month.size();
            }
            return best;
        };
        auto digits_run = [&](std::size_t position) {
            std::size_t count = 0;
            while (position + count < n &&
                   std::isdigit(static_cast<unsigned char>(folded[position + count])) != 0) ++count;
            return count;
        };
        auto parse_date = [&](std::size_t position) -> std::size_t {
            if (position >= n) return 0;
            const auto first = static_cast<unsigned char>(folded[position]);
            if (std::isdigit(first) != 0) {
                // YYYY-MM-DD / DD-MM-YYYY variants.
                const auto run1 = digits_run(position);
                if (run1 == 4 && position + 4 < n &&
                    (folded[position + 4] == '-' || folded[position + 4] == '/' || folded[position + 4] == '.')) {
                    std::size_t p = position + 5;
                    const auto run2 = digits_run(p);
                    if (run2 >= 1 && run2 <= 2 && p + run2 < n &&
                        (folded[p + run2] == '-' || folded[p + run2] == '/' || folded[p + run2] == '.')) {
                        p += run2 + 1;
                        const auto run3 = digits_run(p);
                        if (run3 >= 1) return p + std::min<std::size_t>(2, run3);
                    }
                }
                if (run1 >= 1 && run1 <= 2 && position + run1 < n &&
                    (folded[position + run1] == '-' || folded[position + run1] == '/' || folded[position + run1] == '.')) {
                    std::size_t p = position + run1 + 1;
                    const auto run2 = digits_run(p);
                    if (run2 >= 1 && run2 <= 2 && p + run2 < n &&
                        (folded[p + run2] == '-' || folded[p + run2] == '/' || folded[p + run2] == '.')) {
                        p += run2 + 1;
                        const auto run3 = digits_run(p);
                        if (run3 >= 2) return p + std::min<std::size_t>(4, run3);
                    }
                }
                // DD Month YYYY
                if (run1 >= 1 && run1 <= 2) {
                    std::size_t p = position + run1;
                    for (auto suffix : {"st", "nd", "rd", "th"}) {
                        if (starts(p, suffix)) { p += 2; break; }
                    }
                    p = skip_plus(p);
                    if (p <= n) {
                        const auto month = match_month(p);
                        if (month) {
                            p = skip_plus(p + month);
                            if (p <= n && digits_run(p) >= 4) return p + 4;
                        }
                    }
                }
                return 0;
            }
            const auto month = match_month(position);
            if (!month) return 0;
            std::size_t p = skip_plus(position + month);
            if (p > n) return 0;
            const auto day = digits_run(p);
            if (day < 1 || day > 2) return 0;
            p += day;
            if (p < n && folded[p] == ',') ++p;
            p = skip_plus(p);
            if (p > n || digits_run(p) < 4) return 0;
            return p + 4;
        };
        auto parse_one = [&](std::size_t date_start, std::size_t& date_end) -> bool {
            const auto end = parse_date(date_start);
            if (!end) return false;
            date_end = end;
            const auto suffix = skip(date_end);
            if (suffix > date_end && suffix + 1 < n && folded[suffix] == 'r' &&
                folded[suffix + 1] == '.')
                date_end = suffix + 2;
            return true;
        };
        std::vector<std::size_t> context_ends;
        std::size_t i = 0;
        while (i < n) {
            i = folded.find_first_of("dbu", i);
            if (i == std::string::npos) break;
            if (i > 0 && fast_word(static_cast<unsigned char>(folded[i - 1]))) {
                ++i;
                continue;
            }
            match_context(i, context_ends);
            if (context_ends.empty()) {
                ++i;
                continue;
            }
            std::size_t best_end = 0, best_date_start = 0, best_date_end = 0;
            for (const auto context_end : context_ends) {
                auto p = skip(context_end);
                if (p < n && (folded[p] == ':' || folded[p] == '=' || folded[p] == '-')) {
                    ++p;
                } else if (p + 2 < n && static_cast<unsigned char>(folded[p]) == 0xE2 &&
                           static_cast<unsigned char>(folded[p + 1]) == 0x80 &&
                           (static_cast<unsigned char>(folded[p + 2]) == 0x93 ||
                            static_cast<unsigned char>(folded[p + 2]) == 0x94)) {
                    p += 3;
                } else if (p + 2 <= n && starts(p, "is") &&
                           (p == 0 || !fast_word(static_cast<unsigned char>(folded[p - 1]))) &&
                           (p + 2 == n || !fast_word(static_cast<unsigned char>(folded[p + 2])))) {
                    p += 2;
                } else if (p + 3 <= n && starts(p, "was") &&
                           (p == 0 || !fast_word(static_cast<unsigned char>(folded[p - 1]))) &&
                           (p + 3 == n || !fast_word(static_cast<unsigned char>(folded[p + 3])))) {
                    p += 3;
                }
                p = skip(p);
                std::size_t date_end = 0;
                if (!parse_one(p, date_end)) continue;
                if (date_end > best_end) {
                    best_end = date_end;
                    best_date_start = p;
                    best_date_end = date_end;
                }
            }
            if (best_end) {
                out.emplace_back(best_date_start, best_date_end);
                i = best_end;
            } else {
                ++i;
            }
        }
    });
}

} // namespace camo::detail
