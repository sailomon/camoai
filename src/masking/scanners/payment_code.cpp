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

std::shared_ptr<const Pattern::FastScanner> fast_scanner_payment_code() {
    auto matcher = std::make_shared<LiteralMatcher>(std::vector<std::string>{
        "pin", "pin code", "accountpin", "account pin", "account_pin", "account-pin",
        "cardpin", "card pin", "card_pin", "card-pin", "card security code",
        "securitycode", "security code", "security_code", "security-code",
        "cvv", "cvv2", "cvc", "cvc2"}, true);
    return make_fast_scanner([matcher](std::string_view text, std::string_view lowered, std::vector<Detection>& out) {
        const std::string_view folded = lowered;
        const auto n = text.size();
        auto skip_space = [&](std::size_t p) {
            while (p < n) {
                const auto c = static_cast<unsigned char>(folded[p]);
                if (c != ' ' && c != '\t' && c != '\n' && c != '\r' && c != '\f')
                    break;
                ++p;
            }
            return p;
        };
        auto starts = [&](std::size_t p, std::string_view literal) {
            return p + literal.size() <= n &&
                   std::string_view(folded).substr(p, literal.size()) == literal;
        };
        struct Found { std::size_t start; std::size_t keyword_end; std::size_t value_start; std::size_t value_end; };
        std::vector<Found> found;
        auto parse_after = [&](std::size_t keyword_end, std::size_t& value_start,
                               std::size_t& value_end) -> bool {
            auto p = skip_space(keyword_end);
            if (p + 2 < n && starts(p, "is")) {
                const auto after = skip_space(p + 2);
                if (after > p + 2 && after <= n) p = after;
            }
            if (p < n && (folded[p] == ':' || folded[p] == '=')) ++p;
            p = skip_space(p);
            std::size_t q = p;
            while (q < n && std::isdigit(static_cast<unsigned char>(folded[q])) != 0) ++q;
            const auto run = q - p;
            if (run < 3 || run > 6 ||
                (q < n && fast_word(static_cast<unsigned char>(folded[q]))))
                return false;
            value_start = p;
            value_end = q;
            return true;
        };
        matcher->scan(folded, [&](std::size_t start, std::size_t end) {
            if ((start == 0 || !fast_word(static_cast<unsigned char>(folded[start - 1]))) &&
                (end == n || !fast_word(static_cast<unsigned char>(folded[end])))) {
                std::size_t value_start = 0, value_end = 0;
                if (parse_after(end, value_start, value_end))
                    found.push_back({start, end, value_start, value_end});
            }
        });
        if (found.empty()) return;
        const auto before = [](const Found& a, const Found& b) {
            return a.start != b.start ? a.start < b.start : a.keyword_end > b.keyword_end;
        };
        if (!std::is_sorted(found.begin(), found.end(), before))
            std::sort(found.begin(), found.end(), before);
        std::size_t cursor = 0;
        for (const auto& entry : found) {
            if (entry.start < cursor) continue;
            out.emplace_back(entry.value_start, entry.value_end);
            cursor = entry.value_end;
        }
    });
}

} // namespace camo::detail
