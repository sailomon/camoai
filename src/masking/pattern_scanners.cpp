#include "internal.hpp"

#include <re2/re2.h>

#include <algorithm>
#include <cctype>
#include <cstddef>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace camo::detail {

std::shared_ptr<const Pattern::FastScanner> fast_scanner_for(std::string_view name) {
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
    if (name == "email") {
        return make([](std::string_view text, std::string_view, std::vector<Detection>& out) {
            const auto n = text.size();
            auto local = [](unsigned char c) {
                return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                       c == '.' || c == '!' || c == '#' || c == '$' || c == '%' || c == '&' ||
                       c == '\'' || c == '*' || c == '+' || c == '/' || c == '=' || c == '?' ||
                       c == '^' || c == '_' || c == 96 || c == '{' || c == '|' || c == '}' ||
                       c == '~' || c == '-';
            };
            auto domain = [](unsigned char c) {
                return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                       c == '-';
            };
            auto alpha = [](unsigned char c) {
                return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
            };
            for (std::size_t i = 0; i < n;) {
                if (!local(static_cast<unsigned char>(text[i]))) { ++i; continue; }
                std::size_t at = i;
                while (at < n && local(static_cast<unsigned char>(text[at]))) ++at;
                if (at >= n || text[at] != '@') { i = at; continue; }
                std::size_t position = at + 1;
                std::size_t best = 0;
                auto read_label = [&](std::size_t start, std::size_t& end) {
                    end = start;
                    while (end < n && domain(static_cast<unsigned char>(text[end]))) ++end;
                    return end > start;
                };
                std::size_t label_end = 0;
                if (read_label(position, label_end)) {
                    position = label_end;
                    while (position < n && text[position] == '.') {
                        std::size_t next_end = 0;
                        if (!read_label(position + 1, next_end)) break;
                        const auto label_start = position + 1;
                        std::size_t letters = label_start;
                        while (letters < next_end &&
                               alpha(static_cast<unsigned char>(text[letters]))) ++letters;
                        const auto length = letters - label_start;
                        if (length >= 2 &&
                            (letters == n || !fast_word(static_cast<unsigned char>(text[letters])))) {
                            if (letters > best) best = letters;
                        }
                        position = next_end;
                    }
                }
                if (best) {
                    out.emplace_back(i, best);
                    i = best;
                } else {
                    i = at + 1;
                }
            }
        });
    }
    if (name == "bearer") {
        return make([](std::string_view text, std::string_view, std::vector<Detection>& out) {
            const auto n = text.size();
            static constexpr char word[] = "bearer";
            auto token_char = [](unsigned char c) {
                return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                       c == '.' || c == '_' || c == '~' || c == '+' || c == '/' || c == '=' ||
                       c == '-';
            };
            for (std::size_t i = 0; i < n;) {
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
    if (name == "payment_code") {
        auto matcher = std::make_shared<LiteralMatcher>(std::vector<std::string>{
            "pin", "pin code", "accountpin", "account pin", "account_pin", "account-pin",
            "cardpin", "card pin", "card_pin", "card-pin", "card security code",
            "securitycode", "security code", "security_code", "security-code",
            "cvv", "cvv2", "cvc", "cvc2"}, true);
        return make([matcher](std::string_view text, std::string_view lowered, std::vector<Detection>& out) {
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
    if (name == "date_of_birth") {
        return make([](std::string_view text, std::string_view lowered, std::vector<Detection>& out) {
            const std::string_view folded = lowered;
            const auto n = text.size();
            auto starts = [&](std::size_t position, std::string_view literal) {
                return position + literal.size() <= n &&
                       std::string_view(folded).substr(position, literal.size()) == literal;
            };
            auto skip = [&](std::size_t position) {
                while (position < n) {
                    const auto c = static_cast<unsigned char>(folded[position]);
                    if (c != ' ' && c != '\t' && c != '\n' && c != '\r' && c != '\f')
                        break;
                    ++position;
                }
                return position;
            };
            auto skip_plus = [&](std::size_t position) {
                const auto next = skip(position);
                return next > position ? next : n + 1;
            };
            auto match_context = [&](std::size_t position, std::vector<std::size_t>& ends) {
                ends.clear();
                const auto initial = static_cast<unsigned char>(folded[position]);
                if (initial == 'd') {
                    if (starts(position, "date")) {
                        auto p = skip_plus(position + 4);
                        if (p <= n && starts(p, "of")) {
                            p = skip_plus(p + 2);
                            if (p <= n && starts(p, "birth")) ends.push_back(p + 5);
                        }
                    }
                    if (starts(position, "data")) {
                        auto p = skip_plus(position + 4);
                        if (p <= n && starts(p, "urodzenia")) ends.push_back(p + 9);
                    }
                    if (starts(position, "dob")) ends.push_back(position + 3);
                    return;
                }
                if (initial == 'b') {
                    if (starts(position, "born")) {
                        ends.push_back(position + 4);
                        auto p = skip_plus(position + 4);
                        if (p <= n && starts(p, "on")) ends.push_back(p + 2);
                    }
                    if (starts(position, "birth")) {
                        auto p = skip(position + 5);
                        if (p <= n && starts(p, "date")) ends.push_back(p + 4);
                        if (p <= n && starts(p, "day")) ends.push_back(p + 3);
                    }
                    if (starts(position, "birthday")) ends.push_back(position + 8);
                    return;
                }
                if (starts(position, "urodzony")) ends.push_back(position + 8);
                if (starts(position, "urodzona")) ends.push_back(position + 8);
                if (starts(position, "urodził")) {
                    auto p = skip_plus(position + 8);
                    if (p <= n && starts(p, "się")) ends.push_back(p + 4);
                }
                if (starts(position, "urodziła")) {
                    auto p = skip_plus(position + 9);
                    if (p <= n && starts(p, "się")) ends.push_back(p + 4);
                }
                if (starts(position, "ur.")) ends.push_back(position + 3);
            };
            static constexpr std::string_view months[] = {
                "january", "jan", "february", "feb", "march", "mar", "april", "apr",
                "may", "june", "jun", "july", "jul", "august", "aug", "september",
                "sept", "sep", "october", "oct", "november", "nov", "december", "dec",
                "stycznia", "lutego", "marca", "kwietnia", "maja", "czerwca", "lipca",
                "sierpnia", "września", "wrzesnia", "października", "pazdziernika",
                "listopada", "grudnia"
            };
            auto match_month = [&](std::size_t position) -> std::size_t {
                std::size_t best = 0;
                for (const auto month : months) {
                    if (month.size() > best && starts(position, month) &&
                        position + month.size() <= n) best = month.size();
                }
                return best;
            };
            auto digits_run = [&](std::size_t position) {
                std::size_t count = 0;
                while (position + count < n &&
                       std::isdigit(static_cast<unsigned char>(folded[position + count])) != 0) ++count;
                return count;
            };
            auto parse_date = [&](std::size_t position) -> std::size_t {
                if (position >= n) return 0;
                const auto first = static_cast<unsigned char>(folded[position]);
                if (std::isdigit(first) != 0) {
                    // YYYY-MM-DD / DD-MM-YYYY variants.
                    const auto run1 = digits_run(position);
                    if (run1 == 4 && position + 4 < n &&
                        (folded[position + 4] == '-' || folded[position + 4] == '/' || folded[position + 4] == '.')) {
                        std::size_t p = position + 5;
                        const auto run2 = digits_run(p);
                        if (run2 >= 1 && run2 <= 2 && p + run2 < n &&
                            (folded[p + run2] == '-' || folded[p + run2] == '/' || folded[p + run2] == '.')) {
                            p += run2 + 1;
                            const auto run3 = digits_run(p);
                            if (run3 >= 1) return p + std::min<std::size_t>(2, run3);
                        }
                    }
                    if (run1 >= 1 && run1 <= 2 && position + run1 < n &&
                        (folded[position + run1] == '-' || folded[position + run1] == '/' || folded[position + run1] == '.')) {
                        std::size_t p = position + run1 + 1;
                        const auto run2 = digits_run(p);
                        if (run2 >= 1 && run2 <= 2 && p + run2 < n &&
                            (folded[p + run2] == '-' || folded[p + run2] == '/' || folded[p + run2] == '.')) {
                            p += run2 + 1;
                            const auto run3 = digits_run(p);
                            if (run3 >= 2) return p + std::min<std::size_t>(4, run3);
                        }
                    }
                    // DD Month YYYY
                    if (run1 >= 1 && run1 <= 2) {
                        std::size_t p = position + run1;
                        for (auto suffix : {"st", "nd", "rd", "th"}) {
                            if (starts(p, suffix)) { p += 2; break; }
                        }
                        p = skip_plus(p);
                        if (p <= n) {
                            const auto month = match_month(p);
                            if (month) {
                                p = skip_plus(p + month);
                                if (p <= n && digits_run(p) >= 4) return p + 4;
                            }
                        }
                    }
                    return 0;
                }
                const auto month = match_month(position);
                if (!month) return 0;
                std::size_t p = skip_plus(position + month);
                if (p > n) return 0;
                const auto day = digits_run(p);
                if (day < 1 || day > 2) return 0;
                p += day;
                if (p < n && folded[p] == ',') ++p;
                p = skip_plus(p);
                if (p > n || digits_run(p) < 4) return 0;
                return p + 4;
            };
            auto parse_one = [&](std::size_t date_start, std::size_t& date_end) -> bool {
                const auto end = parse_date(date_start);
                if (!end) return false;
                date_end = end;
                const auto suffix = skip(date_end);
                if (suffix > date_end && suffix + 1 < n && folded[suffix] == 'r' &&
                    folded[suffix + 1] == '.')
                    date_end = suffix + 2;
                return true;
            };
            std::vector<std::size_t> context_ends;
            std::size_t i = 0;
            while (i < n) {
                i = folded.find_first_of("dbu", i);
                if (i == std::string::npos) break;
                if (i > 0 && fast_word(static_cast<unsigned char>(folded[i - 1]))) {
                    ++i;
                    continue;
                }
                match_context(i, context_ends);
                if (context_ends.empty()) {
                    ++i;
                    continue;
                }
                std::size_t best_end = 0, best_date_start = 0, best_date_end = 0;
                for (const auto context_end : context_ends) {
                    auto p = skip(context_end);
                    if (p < n && (folded[p] == ':' || folded[p] == '=' || folded[p] == '-')) {
                        ++p;
                    } else if (p + 2 < n && static_cast<unsigned char>(folded[p]) == 0xE2 &&
                               static_cast<unsigned char>(folded[p + 1]) == 0x80 &&
                               (static_cast<unsigned char>(folded[p + 2]) == 0x93 ||
                                static_cast<unsigned char>(folded[p + 2]) == 0x94)) {
                        p += 3;
                    } else if (p + 2 <= n && starts(p, "is") &&
                               (p == 0 || !fast_word(static_cast<unsigned char>(folded[p - 1]))) &&
                               (p + 2 == n || !fast_word(static_cast<unsigned char>(folded[p + 2])))) {
                        p += 2;
                    } else if (p + 3 <= n && starts(p, "was") &&
                               (p == 0 || !fast_word(static_cast<unsigned char>(folded[p - 1]))) &&
                               (p + 3 == n || !fast_word(static_cast<unsigned char>(folded[p + 3])))) {
                        p += 3;
                    }
                    p = skip(p);
                    std::size_t date_end = 0;
                    if (!parse_one(p, date_end)) continue;
                    if (date_end > best_end) {
                        best_end = date_end;
                        best_date_start = p;
                        best_date_end = date_end;
                    }
                }
                if (best_end) {
                    out.emplace_back(best_date_start, best_date_end);
                    i = best_end;
                } else {
                    ++i;
                }
            }
        });
    }
    return nullptr;
}

GuardPtr builtin_prefilter(std::string_view name) {
    if (name == "private_key") return any_literal({{"PRIVATE KEY", false}});
    if (name == "email") return any_literal({{"@", false}});
    if (name == "openai") return any_literal({{"sk-", false}});
    if (name == "aws") return any_literal({{"AKIA", false}, {"ASIA", false}});
    if (name == "github") return any_literal({{"gh", false}});
    if (name == "gitlab") return any_literal({{"gl", false}});
    if (name == "azure") return any_literal({{"accountkey", true}, {"sharedaccesskey", true},
                                             {"azdo", true}, {"sig=", true}});
    if (name == "google") return any_literal({{"AIza", false}, {"ya29.", false}, {"GOCSPX-", false}});
    if (name == "api_key") return any_literal({{"sl.", true}, {"lnkd-", true}, {"fb-", true},
                                               {"sk-ant-", true}, {"pk_live_", true}, {"pk_test_", true},
                                               {"rk_live_", true}, {"rk_test_", true}, {"npm_", true},
                                               {"pypi-", true}, {"hf_", true}});
    if (name == "cookie_header") return any_literal({{"cookie", true}});
    if (name == "stripe") return any_literal({{"sk_", false}, {"rk_", false}, {"whsec_", false}});
    if (name == "connection_string")
        return any_literal({{"postgres", true}, {"mysql", true}, {"mariadb", true}, {"mongodb", true},
                            {"redis", true}, {"amqp", true}, {"mssql", true}, {"password", true},
                            {"pwd", true}});
    if (name == "github_pat") return any_literal({{"github_pat_", false}});
    if (name == "slack") return any_literal({{"xox", false}});
    if (name == "jwt") return any_literal({{"eyJ", false}});
    if (name == "phone") return guard([](std::string_view text, std::string_view) {
        return (text.find('+') != std::string_view::npos || text.find("00") != std::string_view::npos) &&
               count_ascii_digits(text) >= 2;
    });
    if (name == "ipv4") return guard([](std::string_view text, std::string_view) {
        return text.find('.') != std::string_view::npos && has_ascii_digit(text);
    });
    if (name == "ipv6") return guard([](std::string_view text, std::string_view) {
        return text.find(':') != std::string_view::npos && has_ascii_hex(text);
    });
    if (name == "payment_card") return guard([](std::string_view text, std::string_view) {
        return count_ascii_digits(text) >= 13;
    });
    if (name == "iban") return guard([](std::string_view text, std::string_view) {
        return has_ascii_digit(text) && has_ascii_alpha(text);
    });
    if (name == "pesel") return guard([](std::string_view text, std::string_view) {
        return has_digit_run(text, 11);
    });
    if (name == "nip") return guard([](std::string_view text, std::string_view) {
        return count_ascii_digits(text) >= 10;
    });
    if (name == "regon") return guard([](std::string_view text, std::string_view) {
        return has_digit_run(text, 9);
    });
    if (name == "ssn") return guard([](std::string_view text, std::string_view) {
        return text.find('-') != std::string_view::npos && count_ascii_digits(text) >= 9;
    });
    if (name == "bearer") return any_literal({{"bearer", true}});
    if (name == "prose_secret") return any_literal({{"password", true}, {"passwd", true}, {"pwd", true},
                                                    {"passphrase", true}, {"passcode", true}, {"pin", true},
                                                    {"cvv", true}, {"cvc", true}, {"secret", true},
                                                    {"security", true}});
    if (name == "payment_code") return any_literal({{"pin", true}, {"security", true}, {"cvv", true},
                                                    {"cvc", true}});
    if (name == "postal_address") {
        auto matcher = std::make_shared<LiteralMatcher>(std::vector<std::string>{
            "street", "st", "avenue", "ave", "road", "rd", "boulevard", "blvd", "lane", "ln",
            "drive", "dr", "court", "ct", "way", "place", "pl", "square", "sq", "terrace",
            "ter", "crescent", "cres", "circle", "cir", "parkway", "pkwy", "ul.", "al.", "aleja",
            "os.", "plac"}, true);
        return guard([matcher](std::string_view text, std::string_view lowered) {
            if (!has_ascii_digit(text) || !has_ascii_alpha(text)) return false;
            if (has_postal_code_shape(text)) return true;
            for (std::size_t i = 0; i + 6 < text.size(); ++i) {
                if (i && std::isdigit(static_cast<unsigned char>(text[i - 1]))) continue;
                std::size_t digits = 0;
                while (i + digits < text.size() &&
                       std::isdigit(static_cast<unsigned char>(text[i + digits]))) ++digits;
                if (digits == 5 && std::isspace(static_cast<unsigned char>(text[i + 5])) &&
                    (std::isalpha(static_cast<unsigned char>(text[i + 6])) != 0 ||
                     static_cast<unsigned char>(text[i + 6]) >= 0x80)) return true;
            }
            bool found = false;
            matcher->scan(lowered, [&](std::size_t start, std::size_t end) {
                if (found) return;
                const bool before = start == 0 ||
                    !fast_word(static_cast<unsigned char>(lowered[start - 1]));
                const bool after = end == lowered.size() ||
                    !fast_word(static_cast<unsigned char>(lowered[end]));
                if (before && after) found = true;
            });
            return found;
        });
    }
    if (name == "date_of_birth") return any_literal({{"date of birth", true}, {"dob", true}, {"born", true},
                                                     {"birth", true}, {"urodzen", true}, {"urodz", true},
                                                     {"ur.", true}});
    if (name == "record_id") return any_literal({{"customer", true}, {"invoice", true}, {"patient", true},
                                                 {"case", true}, {"record", true}, {"policy", true},
                                                 {"member", true}, {"claim", true}, {"order", true}});
    return nullptr;
}

} // namespace camo::detail
