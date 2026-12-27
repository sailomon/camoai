// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "../internal.hpp"

#include <cctype>
#include <cstddef>
#include <memory>
#include <string_view>
#include <vector>

namespace camo::detail {

std::shared_ptr<const Pattern::FastScanner> fast_scanner_ipv4() {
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
            bool ok = true;
            for (int segment = 0; segment < 3; ++segment) {
                std::size_t count = 0;
                while (position < n &&
                       std::isdigit(static_cast<unsigned char>(text[position])) != 0) {
                    ++position;
                    if (++count > 3) break;
                }
                if (count == 0 || count > 3 || position >= n || text[position] != '.') {
                    ok = false;
                    break;
                }
                ++position;
            }
            if (ok) {
                std::size_t count = 0;
                while (position < n &&
                       std::isdigit(static_cast<unsigned char>(text[position])) != 0) {
                    ++position;
                    if (++count > 3) break;
                }
                if (count == 0 || count > 3 ||
                    (position < n && fast_word(static_cast<unsigned char>(text[position]))))
                    ok = false;
            }
            if (ok) {
                out.emplace_back(i, position);
                i = position;
            } else {
                ++i;
            }
        }
    });
}

} // namespace camo::detail
