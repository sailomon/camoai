// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "../internal.hpp"

#include <cstddef>
#include <memory>
#include <string_view>
#include <vector>

namespace camo::detail {

std::shared_ptr<const Pattern::FastScanner> fast_scanner_bearer() {
    return make_fast_scanner([](std::string_view text, std::string_view, std::vector<Detection>& out) {
        const auto n = text.size();
        static constexpr char word[] = "bearer";
        auto token_char = [](unsigned char c) {
            return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                   c == '.' || c == '_' || c == '~' || c == '+' || c == '/' || c == '=' ||
                   c == '-';
        };
        for (std::size_t i = 0; i < n;) {
            i = find_ascii_any(text, i, "bB");
            if (i == std::string_view::npos) break;
            const auto c = static_cast<unsigned char>(text[i]);
            if ((c == 'b' || c == 'B') && i + 6 <= n &&
                (i == 0 || !fast_word(static_cast<unsigned char>(text[i - 1])))) {
                bool match = true;
                for (std::size_t k = 0; k < 6; ++k) {
                    auto value = static_cast<unsigned char>(text[i + k]);
                    if (value >= 'A' && value <= 'Z') value = static_cast<unsigned char>(value - 'A' + 'a');
                    if (value != static_cast<unsigned char>(word[k])) { match = false; break; }
                }
                if (match) {
                    std::size_t p = i + 6;
                    while (p < n) {
                        const auto s = static_cast<unsigned char>(text[p]);
                        if (s != ' ' && s != '\t' && s != '\n' && s != '\r' && s != '\f')
                            break;
                        ++p;
                    }
                    if (p > i + 6) {
                        std::size_t q = p;
                        while (q < n && token_char(static_cast<unsigned char>(text[q]))) ++q;
                        if (q - p >= 12) {
                            out.emplace_back(p, q);
                            i = q;
                            continue;
                        }
                    }
                }
            }
            ++i;
        }
    });
}

} // namespace camo::detail
