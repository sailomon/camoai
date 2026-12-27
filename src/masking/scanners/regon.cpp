// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "../internal.hpp"

#include <cctype>
#include <cstddef>
#include <memory>
#include <string_view>
#include <vector>

namespace camo::detail {

std::shared_ptr<const Pattern::FastScanner> fast_scanner_regon() {
    return make_fast_scanner([](std::string_view text, std::string_view, std::vector<Detection>& out) {
        const auto n = text.size();
        for (std::size_t i = 0; i < n;) {
            i = find_ascii_digit(text, i);
            if (i == std::string_view::npos) break;
            if (i > 0 && fast_word(static_cast<unsigned char>(text[i - 1]))) {
                ++i;
                continue;
            }
            std::size_t end = i;
            while (end < n && std::isdigit(static_cast<unsigned char>(text[end])) != 0) ++end;
            const auto length = end - i;
            if ((length == 9 || length == 14) &&
                (end == n || !fast_word(static_cast<unsigned char>(text[end])))) {
                out.emplace_back(i, end);
                i = end;
            } else {
                ++i;
            }
        }
    });
}

} // namespace camo::detail
