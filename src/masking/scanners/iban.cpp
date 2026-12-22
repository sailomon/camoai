// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "../internal.hpp"

#include <cstddef>
#include <memory>
#include <string_view>
#include <vector>

namespace camo::detail {

std::shared_ptr<const Pattern::FastScanner> fast_scanner_iban() {
    return make_fast_scanner([](std::string_view text, std::string_view, std::vector<Detection>& out) {
        const auto n = text.size();
        auto alnum = [](unsigned char c) {
            return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
        };
        auto alpha = [](unsigned char c) {
            return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
        };
        auto digit = [](unsigned char c) { return c >= '0' && c <= '9'; };
        for (std::size_t i = 0; i < n;) {
            if (i + 4 > n || !alpha(static_cast<unsigned char>(text[i])) ||
                !alpha(static_cast<unsigned char>(text[i + 1])) ||
                !digit(static_cast<unsigned char>(text[i + 2])) ||
                !digit(static_cast<unsigned char>(text[i + 3])) ||
                (i > 0 && fast_word(static_cast<unsigned char>(text[i - 1])))) {
                ++i;
                continue;
            }
            std::size_t p = i + 4;
            while (p < n && alnum(static_cast<unsigned char>(text[p]))) ++p;
            std::size_t best = 0;
            const auto compact = p - (i + 4);
            if (compact >= 11 && compact <= 30 &&
                (p == n || !fast_word(static_cast<unsigned char>(text[p]))))
                best = p;
            std::size_t position = i + 4;
            for (int group = 1; group <= 7; ++group) {
                if (position >= n || text[position] != ' ' || position + 5 > n) break;
                bool ok = true;
                for (std::size_t k = 1; k <= 4; ++k)
                    if (!alnum(static_cast<unsigned char>(text[position + k]))) ok = false;
                if (!ok) break;
                position += 5;
                const auto consider = [&](std::size_t end) {
                    if (end > best && (end == n || !fast_word(static_cast<unsigned char>(text[end]))))
                        best = end;
                };
                if (group >= 2) {
                    consider(position);
                    if (position < n && text[position] == ' ') {
                        std::size_t q = position + 1;
                        while (q < n && alnum(static_cast<unsigned char>(text[q]))) ++q;
                        const auto run = q - (position + 1);
                        if (run >= 1 && run <= 4) consider(q);
                    }
                }
            }
            if (best) {
                out.emplace_back(i, best);
                i = best;
            } else {
                ++i;
            }
        }
    });
}

} // namespace camo::detail
