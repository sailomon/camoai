// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "../internal.hpp"

#include <cctype>
#include <cstddef>
#include <memory>
#include <string_view>
#include <vector>

namespace camo::detail {

std::shared_ptr<const Pattern::FastScanner> fast_scanner_nip() {
    return make_fast_scanner([](std::string_view text, std::string_view, std::vector<Detection>& out) {
        const auto n = text.size();
        for (std::size_t i = 0; i < n;) {
            i = find_ascii_digit(text, i);
            if (i == std::string_view::npos) break;
            if (i > 0 && fast_word(static_cast<unsigned char>(text[i - 1]))) {
                ++i;
                continue;
            }
            const auto ends = [&](std::size_t end) {
                return end == n || !fast_word(static_cast<unsigned char>(text[end]));
            };
            const bool first = i + 13 <= n &&
                digits_at(text, i, 3) && text[i + 3] == '-' && digits_at(text, i + 4, 3) &&
                text[i + 7] == '-' && digits_at(text, i + 8, 2) && text[i + 10] == '-' &&
                digits_at(text, i + 11, 2) && ends(i + 13);
            const bool second = !first && i + 13 <= n &&
                digits_at(text, i, 3) && text[i + 3] == '-' && digits_at(text, i + 4, 2) &&
                text[i + 6] == '-' && digits_at(text, i + 7, 2) && text[i + 9] == '-' &&
                digits_at(text, i + 10, 3) && ends(i + 13);
            if (first || second) {
                out.emplace_back(i, i + 13);
                i += 13;
            } else if (digits_at(text, i, 10) && ends(i + 10)) {
                out.emplace_back(i, i + 10);
                i += 10;
            } else {
                ++i;
            }
        }
    });
}

} // namespace camo::detail
