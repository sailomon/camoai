// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "../internal.hpp"

#include <algorithm>
#include <cctype>
#include <cstddef>
#include <memory>
#include <string_view>
#include <vector>

namespace camo::detail {

std::shared_ptr<const Pattern::FastScanner> fast_scanner_payment_card() {
    return make_fast_scanner([](std::string_view text, std::string_view, std::vector<Detection>& out) {
        const auto n = text.size();
        for (std::size_t i = 0; i < n;) {
            i = find_ascii_digit(text, i);
            if (i == std::string_view::npos) break;
            if (i > 0 && fast_word(static_cast<unsigned char>(text[i - 1]))) {
                ++i;
                continue;
            }
            std::size_t position = i;
            std::vector<std::size_t> ends;
            ends.reserve(20);
            while (position < n &&
                   std::isdigit(static_cast<unsigned char>(text[position])) != 0) {
                ++position;
                ends.push_back(position);
                if (ends.size() >= 20) break;
                if (position < n &&
                    std::isdigit(static_cast<unsigned char>(text[position])) != 0) {
                    continue;
                }
                if (position + 1 < n && (text[position] == ' ' || text[position] == '-') &&
                    std::isdigit(static_cast<unsigned char>(text[position + 1])) != 0) {
                    ++position;
                } else {
                    break;
                }
            }
            bool matched = false;
            for (std::size_t count = std::min<std::size_t>(ends.size(), 19); count >= 13; --count) {
                const auto end = ends[count - 1];
                if (end == n || !fast_word(static_cast<unsigned char>(text[end]))) {
                    out.emplace_back(i, end);
                    i = end;
                    matched = true;
                    break;
                }
            }
            if (!matched) ++i;
        }
    });
}

} // namespace camo::detail
