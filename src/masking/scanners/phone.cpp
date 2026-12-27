// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "../internal.hpp"

#include <cctype>
#include <cstddef>
#include <memory>
#include <string_view>
#include <vector>

namespace camo::detail {

std::shared_ptr<const Pattern::FastScanner> fast_scanner_phone() {
    return make_fast_scanner([](std::string_view text, std::string_view, std::vector<Detection>& out) {
        const auto n = text.size();
        auto allowed = [](unsigned char c) {
            return std::isdigit(c) != 0 || c == ' ' || c == '(' || c == ')' ||
                   c == '.' || c == '-';
        };
        for (std::size_t i = 0; i < n;) {
            i = find_ascii_any(text, i, "+0");
            if (i == std::string_view::npos) break;
            if (text[i] == '+' && i + 1 < n &&
                std::isdigit(static_cast<unsigned char>(text[i + 1])) != 0) {
                std::size_t q = i + 2;
                std::size_t last_digit = std::string_view::npos;
                while (q < n && allowed(static_cast<unsigned char>(text[q]))) {
                    if (std::isdigit(static_cast<unsigned char>(text[q])) != 0) last_digit = q;
                    ++q;
                }
                if (last_digit != std::string_view::npos && last_digit >= i + 8) {
                    out.emplace_back(i, last_digit + 1);
                    i = last_digit + 1;
                    continue;
                }
            }
            if (text[i] == '0' && i + 2 < n && text[i + 1] == '0' &&
                std::isdigit(static_cast<unsigned char>(text[i + 2])) != 0 &&
                (i == 0 || !fast_word(static_cast<unsigned char>(text[i - 1])))) {
                std::size_t q = i + 3;
                std::size_t last_digit = std::string_view::npos;
                while (q < n && allowed(static_cast<unsigned char>(text[q]))) {
                    if (std::isdigit(static_cast<unsigned char>(text[q])) != 0) last_digit = q;
                    ++q;
                }
                if (last_digit != std::string_view::npos && last_digit >= i + 9) {
                    out.emplace_back(i, last_digit + 1);
                    i = last_digit + 1;
                    continue;
                }
            }
            ++i;
        }
    });
}

} // namespace camo::detail
