// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "../internal.hpp"

#include <cctype>
#include <cstddef>
#include <memory>
#include <string_view>
#include <vector>

namespace camo::detail {

std::shared_ptr<const Pattern::FastScanner> fast_scanner_ssn() {
    return make_fast_scanner([](std::string_view text, std::string_view, std::vector<Detection>& out) {
        const auto n = text.size();
        for (std::size_t i = 0; i < n;) {
            i = find_ascii_digit(text, i);
            if (i == std::string_view::npos) break;
            if (i > 0 && fast_word(static_cast<unsigned char>(text[i - 1]))) {
                ++i;
                continue;
            }
            if (i + 11 <= n &&
                std::isdigit(static_cast<unsigned char>(text[i + 1])) &&
                std::isdigit(static_cast<unsigned char>(text[i + 2])) &&
                text[i + 3] == '-' &&
                std::isdigit(static_cast<unsigned char>(text[i + 4])) &&
                std::isdigit(static_cast<unsigned char>(text[i + 5])) &&
                text[i + 6] == '-' &&
                std::isdigit(static_cast<unsigned char>(text[i + 7])) &&
                std::isdigit(static_cast<unsigned char>(text[i + 8])) &&
                std::isdigit(static_cast<unsigned char>(text[i + 9])) &&
                std::isdigit(static_cast<unsigned char>(text[i + 10])) &&
                (i + 11 == n || !fast_word(static_cast<unsigned char>(text[i + 11])))) {
                out.emplace_back(i, i + 11);
                i += 11;
            } else {
                ++i;
            }
        }
    });
}

} // namespace camo::detail
