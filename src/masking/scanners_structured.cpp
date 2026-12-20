#include "internal.hpp"

#include <algorithm>
#include <cctype>
#include <cstddef>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace camo::detail {

std::shared_ptr<const Pattern::FastScanner> fast_scanner_structured(std::string_view name) {
    auto make = [](auto function) {
        return std::make_shared<Pattern::FastScanner>(std::move(function));
    };
    auto digits = [](std::string_view text, std::size_t position, std::size_t count) {
        if (position + count > text.size()) return false;
        for (std::size_t i = 0; i < count; ++i)
            if (std::isdigit(static_cast<unsigned char>(text[position + i])) == 0) return false;
        return true;
    };
    if (name == "pesel") {
        return make([digits](std::string_view text, std::string_view, std::vector<Detection>& out) {
            const auto n = text.size();
            for (std::size_t i = 0; i < n;) {
                if (std::isdigit(static_cast<unsigned char>(text[i])) == 0 ||
                    (i > 0 && fast_word(static_cast<unsigned char>(text[i - 1])))) {
                    ++i;
                    continue;
                }
                if (digits(text, i, 11) && (i + 11 == n || !fast_word(static_cast<unsigned char>(text[i + 11])))) {
                    out.emplace_back(i, i + 11);
                    i += 11;
                } else {
                    ++i;
                }
            }
        });
    }
    if (name == "regon") {
        return make([](std::string_view text, std::string_view, std::vector<Detection>& out) {
            const auto n = text.size();
            for (std::size_t i = 0; i < n;) {
                if (std::isdigit(static_cast<unsigned char>(text[i])) == 0 ||
                    (i > 0 && fast_word(static_cast<unsigned char>(text[i - 1])))) {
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
    if (name == "ssn") {
        return make([](std::string_view text, std::string_view, std::vector<Detection>& out) {
            const auto n = text.size();
            for (std::size_t i = 0; i < n;) {
                if (std::isdigit(static_cast<unsigned char>(text[i])) == 0 ||
                    (i > 0 && fast_word(static_cast<unsigned char>(text[i - 1])))) {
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
    if (name == "nip") {
        return make([digits](std::string_view text, std::string_view, std::vector<Detection>& out) {
            const auto n = text.size();
            for (std::size_t i = 0; i < n;) {
                if (std::isdigit(static_cast<unsigned char>(text[i])) == 0 ||
                    (i > 0 && fast_word(static_cast<unsigned char>(text[i - 1])))) {
                    ++i;
                    continue;
                }
                const auto ends = [&](std::size_t end) {
                    return end == n || !fast_word(static_cast<unsigned char>(text[end]));
                };
                const bool first = i + 13 <= n &&
                    digits(text, i, 3) && text[i + 3] == '-' && digits(text, i + 4, 3) &&
                    text[i + 7] == '-' && digits(text, i + 8, 2) && text[i + 10] == '-' &&
                    digits(text, i + 11, 2) && ends(i + 13);
                const bool second = !first && i + 13 <= n &&
                    digits(text, i, 3) && text[i + 3] == '-' && digits(text, i + 4, 2) &&
                    text[i + 6] == '-' && digits(text, i + 7, 2) && text[i + 9] == '-' &&
                    digits(text, i + 10, 3) && ends(i + 13);
                if (first || second) {
                    out.emplace_back(i, i + 13);
                    i += 13;
                } else if (digits(text, i, 10) && ends(i + 10)) {
                    out.emplace_back(i, i + 10);
                    i += 10;
                } else {
                    ++i;
                }
            }
        });
    }
    if (name == "ipv4") {
        return make([](std::string_view text, std::string_view, std::vector<Detection>& out) {
            const auto n = text.size();
            for (std::size_t i = 0; i < n;) {
                if (std::isdigit(static_cast<unsigned char>(text[i])) == 0 ||
                    (i > 0 && fast_word(static_cast<unsigned char>(text[i - 1])))) {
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
    if (name == "payment_card") {
        return make([](std::string_view text, std::string_view, std::vector<Detection>& out) {
            const auto n = text.size();
            for (std::size_t i = 0; i < n;) {
                if (std::isdigit(static_cast<unsigned char>(text[i])) == 0 ||
                    (i > 0 && fast_word(static_cast<unsigned char>(text[i - 1])))) {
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
    if (name == "phone") {
        return make([](std::string_view text, std::string_view, std::vector<Detection>& out) {
            const auto n = text.size();
            auto allowed = [](unsigned char c) {
                return std::isdigit(c) != 0 || c == ' ' || c == '(' || c == ')' ||
                       c == '.' || c == '-';
            };
            for (std::size_t i = 0; i < n;) {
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
    if (name == "iban") {
        return make([](std::string_view text, std::string_view, std::vector<Detection>& out) {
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
    return nullptr;
}

} // namespace camo::detail
