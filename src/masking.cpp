#include "constants.hpp"
#include "masking.hpp"
#include "source_symbols.hpp"
#include "discovery.hpp"
#include "detection_cache.hpp"
#include "work_sharing.hpp"

#include <re2/re2.h>
#include <arpa/inet.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <chrono>
#include <cstring>
#include <map>
#include <optional>
#include <tuple>
#include <nlohmann/json.hpp>
#include <charconv>
#include <cstdint>
#include <random>
#include <stdexcept>

namespace camo {
namespace {

using Json = nlohmann::json;

std::shared_ptr<const RE2> compile(const std::string& name, const std::string& pattern) {
    RE2::Options options;
    options.set_log_errors(false);
    options.set_longest_match(true);
    auto regex = std::make_shared<RE2>(pattern, options);
    if (!regex->ok() || RE2::PartialMatch("", *regex)) {
        throw std::runtime_error("Invalid or empty-matching pattern: " + name);
    }
    return regex;
}

PatternAction pattern_action(const Json& value) {
    if (value == "mask") return PatternAction::mask;
    if (value == "redact") return PatternAction::redact;
    if (value == "block") return PatternAction::block;
    throw std::invalid_argument("Expected mask, redact or block");
}

PatternAction builtin_default_action(std::string_view name) {
    return name == "email" ? PatternAction::mask : PatternAction::redact;
}

bool unicode_word_codepoint(uint32_t cp) {
    if (cp < 0x80) return std::isalnum(static_cast<unsigned char>(cp)) != 0 || cp == '_';
    if (cp == 0xA0 || cp == 0x1680 || (cp >= 0x2000 && cp <= 0x200A) ||
        cp == 0x2028 || cp == 0x2029 || cp == 0x202F || cp == 0x205F ||
        cp == 0x3000) return false;
    if (cp <= 0xBF) return false;
    if (cp >= 0x2000 && cp <= 0x2BFF) return false;
    if (cp >= 0x3000 && cp <= 0x303F) return false;
    if (cp >= 0xFF01 && cp <= 0xFF0F) return false;
    if (cp >= 0xFF1A && cp <= 0xFF20) return false;
    if (cp >= 0xFF3B && cp <= 0xFF40) return false;
    if (cp >= 0xFF5B && cp <= 0xFF65) return false;
    return true;
}

std::size_t previous_codepoint_start(std::string_view text, std::size_t position) {
    auto start = position;
    while (start > 0 && (static_cast<unsigned char>(text[start - 1]) & 0xC0) == 0x80) --start;
    if (start > 0) --start;
    return start;
}

std::pair<uint32_t, std::size_t> decode_codepoint(std::string_view text, std::size_t position) {
    const auto first = static_cast<unsigned char>(text[position]);
    std::size_t length = 1;
    if ((first & 0xE0) == 0xC0) length = 2;
    else if ((first & 0xF0) == 0xE0) length = 3;
    else if ((first & 0xF8) == 0xF0) length = 4;
    if (length > text.size() - position) return {first, 1};
    uint32_t cp = length == 1 ? first : (first & ((1u << (8 - length - 1)) - 1u));
    for (std::size_t i = 1; i < length; ++i) {
        const auto next = static_cast<unsigned char>(text[position + i]);
        if ((next & 0xC0) != 0x80) return {first, 1};
        cp = (cp << 6) | (next & 0x3F);
    }
    return {cp, length};
}

bool entity_boundaries(std::string_view text, std::size_t start, std::size_t end) {
    if (start) {
        const auto previous = previous_codepoint_start(text, start);
        const auto [cp, length] = decode_codepoint(text, previous);
        (void)length;
        if (unicode_word_codepoint(cp)) return false;
    }
    if (end < text.size()) {
        const auto [cp, length] = decode_codepoint(text, end);
        (void)length;
        if (unicode_word_codepoint(cp)) return false;
    }
    return true;
}

std::string lowercase(std::string_view value) {
    std::string result(value);
    for (auto& c : result) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return result;
}

std::string normalize_field_name(std::string_view value) {
    auto result = lowercase(value);
    std::erase_if(result, [](char c) { return c == '_' || c == '-' || c == ' '; });
    return result;
}

std::string ascii_lower(std::string_view value) {
    std::string result(value);
    for (std::size_t i = 0; i < result.size(); ++i) {
        const auto c = static_cast<unsigned char>(result[i]);
        if (c >= 'a' && c <= 'z') continue;
        if (c >= 'A' && c <= 'Z') {
            result[i] = static_cast<char>(c - 'A' + 'a');
            continue;
        }
        if (c < 0x80) continue;
        if (i + 1 < result.size()) {
            const auto second = static_cast<unsigned char>(result[i + 1]);
            if ((c == 0xC4 && (second == 0x84 || second == 0x86 || second == 0x98)) ||
                (c == 0xC5 && (second == 0x81 || second == 0x83 || second == 0x9A ||
                               second == 0xB9 || second == 0xBB)) ||
                ((c == 0xC3 && (second == 0x91 || second == 0x93)))) {
                const char mapped = c == 0xC3 ? static_cast<char>(second + 0x20)
                                              : static_cast<char>(second + 1);
                result[i + 1] = mapped;
                ++i;
            }
        }
    }
    return result;
}

bool has_ascii_digit(std::string_view text) {
    for (unsigned char c : text) if (std::isdigit(c) != 0) return true;
    return false;
}

bool has_ascii_alpha(std::string_view text) {
    for (unsigned char c : text)
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) return true;
    return false;
}

bool has_ascii_hex(std::string_view text) {
    for (unsigned char c : text)
        if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))
            return true;
    return false;
}

std::size_t count_ascii_digits(std::string_view text) {
    std::size_t count = 0;
    for (unsigned char c : text) count += std::isdigit(c) != 0;
    return count;
}

bool has_digit_run(std::string_view text, std::size_t minimum) {
    std::size_t run = 0;
    for (unsigned char c : text) {
        if (std::isdigit(c) != 0) {
            if (++run >= minimum) return true;
        } else {
            run = 0;
        }
    }
    return false;
}

bool has_postal_code_shape(std::string_view text) {
    for (std::size_t i = 0; i + 6 <= text.size(); ++i) {
        if (std::isdigit(static_cast<unsigned char>(text[i])) &&
            std::isdigit(static_cast<unsigned char>(text[i + 1])) &&
            text[i + 2] == '-' &&
            std::isdigit(static_cast<unsigned char>(text[i + 3])) &&
            std::isdigit(static_cast<unsigned char>(text[i + 4])) &&
            std::isdigit(static_cast<unsigned char>(text[i + 5]))) return true;
    }
    return false;
}

using LiteralList = std::vector<std::pair<std::string, bool>>;

struct GuardPassCache {
    std::string lowered_storage;
    bool lowered_ready = false;
    std::vector<std::pair<const GuardIndex*, std::vector<unsigned char>>> cache;

    std::string_view lowered(std::string_view text) {
        if (!lowered_ready) {
            lowered_storage = ascii_lower(text);
            lowered_ready = true;
        }
        return lowered_storage;
    }

    bool passes(const Pattern& pattern, std::string_view text) {
        if (!pattern.guard) return true;
        const auto* index = pattern.guard_index.get();
        if (!index) return true;
        for (const auto& [cached, values] : cache)
            if (cached == index)
                return pattern.guard_slot < values.size() && values[pattern.guard_slot] != 0;
        auto values = index->evaluate(text, lowered(text));
        const bool result = pattern.guard_slot < values.size() && values[pattern.guard_slot] != 0;
        cache.emplace_back(index, std::move(values));
        return result;
    }
};


using GuardPtr = std::shared_ptr<const PatternGuard>;

GuardPtr any_literal(LiteralList literals) {
    // Guards always scan the case-folded text, so they are deliberately
    // case-insensitive over-approximations; the flag documents intent at call sites.
    auto result = std::make_shared<PatternGuard>();
    GuardClause clause;
    clause.literals.reserve(literals.size());
    for (auto& [literal, ignore_case] : literals) {
        (void)ignore_case;
        clause.literals.push_back(ascii_lower(literal));
    }
    result->clauses.push_back(std::move(clause));
    return result;
}

template<class Test>
GuardPtr guard(Test test) {
    auto result = std::make_shared<PatternGuard>();
    GuardClause clause;
    clause.predicate = std::move(test);
    result->clauses.push_back(std::move(clause));
    return result;
}

GuardPtr combine_guards(std::vector<GuardPtr> guards) {
    auto result = std::make_shared<PatternGuard>();
    for (const auto& item : guards)
        if (item) result->clauses.insert(result->clauses.end(), item->clauses.begin(), item->clauses.end());
    return result;
}

bool fast_word(unsigned char c) {
    return std::isalnum(c) != 0 || c == '_';
}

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

std::vector<std::string> parse_context_path(std::string_view raw) {
    if (raw.empty() || raw.size() > 256) throw std::invalid_argument("Invalid JSON context path");
    std::vector<std::string> segments;
    std::string current, bracket;
    bool in_bracket = false;
    bool bracket_closed = false;
    auto push = [&](std::string segment) {
        if (segment.empty() || segments.size() >= 32) throw std::invalid_argument("Invalid JSON context path");
        segments.push_back(std::move(segment));
    };
    for (auto c : raw) {
        if (in_bracket) {
            if (c == ']') {
                if (bracket.empty() || bracket == "*") push("*");
                else if (std::all_of(bracket.begin(), bracket.end(), [](unsigned char x) { return std::isdigit(x); }))
                    push(bracket);
                else throw std::invalid_argument("Invalid JSON context path");
                bracket.clear();
                in_bracket = false;
                bracket_closed = true;
            } else if (std::isalnum(static_cast<unsigned char>(c)) || c == '*' || c == '-') {
                bracket += c;
            } else {
                throw std::invalid_argument("Invalid JSON context path");
            }
            continue;
        }
        if (c == '.') {
            if (current.empty() && bracket_closed) {
                bracket_closed = false;
                continue;
            }
            if (current.empty()) throw std::invalid_argument("Invalid JSON context path");
            push(current);
            current.clear();
            bracket_closed = false;
        } else if (c == '[') {
            if (!current.empty()) push(current);
            current.clear();
            in_bracket = true;
            bracket_closed = false;
        } else if (c == ']') {
            throw std::invalid_argument("Invalid JSON context path");
        } else if (std::isalnum(static_cast<unsigned char>(c)) || c == '_' || c == '-' || c == '*') {
            current += c;
            bracket_closed = false;
        } else {
            throw std::invalid_argument("Invalid JSON context path");
        }
    }
    if (in_bracket || bracket.size()) throw std::invalid_argument("Invalid JSON context path");
    if (!current.empty()) push(current);
    if (segments.empty()) throw std::invalid_argument("Invalid JSON context path");
    return segments;
}

bool match_context_path(const std::vector<std::string>& pattern, std::size_t pi,
                        const std::vector<std::string>& path, std::size_t si) {
    if (pi == pattern.size()) return si == path.size();
    if (pattern[pi] == "**") {
        for (auto next = si; next <= path.size(); ++next)
            if (match_context_path(pattern, pi + 1, path, next)) return true;
        return false;
    }
    if (si >= path.size()) return false;
    if (pattern[pi] != "*" && pattern[pi] != path[si]) return false;
    return match_context_path(pattern, pi + 1, path, si + 1);
}

struct Deterministic {
    std::string expression;
    std::function<bool(std::string_view, std::size_t, std::size_t)> validate;
    PatternAction default_action = PatternAction::mask;
    unsigned capture_count = 0;
    std::vector<unsigned> target_groups;
};

bool all_digits(std::string_view value);

bool validate_bearer_token(std::string_view text, std::size_t start, std::size_t end) {
    const auto token = text.substr(start, end - start);
    if (token.size() < 12) return false;
    if (token.size() >= 20) return true;
    return std::any_of(token.begin(), token.end(), [](unsigned char c) {
        return std::isdigit(c) || c == '.' || c == '_' || c == '~' || c == '+' ||
               c == '/' || c == '=' || c == '-';
    });
}

int current_year() {
    const auto today = std::chrono::year_month_day{
        std::chrono::floor<std::chrono::days>(std::chrono::system_clock::now())};
    return static_cast<int>(today.year());
}

bool valid_calendar_date(int year, int month, int day) {
    if (month < 1 || month > 12 || day < 1) return false;
    static constexpr int days[] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    int limit = days[month - 1];
    const bool leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    if (month == 2 && leap) limit = 29;
    return day <= limit;
}

int parse_digits(std::string_view value) {
    int result = 0;
    for (auto c : value) result = result * 10 + (c - '0');
    return result;
}

std::optional<int> month_number(std::string_view value) {
    std::string name = ascii_lower(value);
    if (name.ends_with(".")) name.pop_back();
    static const std::map<std::string_view, int> months{
        {"january", 1}, {"jan", 1}, {"february", 2}, {"feb", 2},
        {"march", 3}, {"mar", 3}, {"april", 4}, {"apr", 4}, {"may", 5},
        {"june", 6}, {"jun", 6}, {"july", 7}, {"jul", 7}, {"august", 8}, {"aug", 8},
        {"september", 9}, {"sep", 9}, {"sept", 9}, {"october", 10}, {"oct", 10},
        {"november", 11}, {"nov", 11}, {"december", 12}, {"dec", 12},
        {"stycznia", 1}, {"lutego", 2}, {"marca", 3}, {"kwietnia", 4}, {"maja", 5},
        {"czerwca", 6}, {"lipca", 7}, {"sierpnia", 8}, {"września", 9}, {"wrzesnia", 9},
        {"października", 10}, {"pazdziernika", 10}, {"listopada", 11}, {"grudnia", 12}
    };
    if (auto found = months.find(name); found != months.end()) return found->second;
    return std::nullopt;
}

bool validate_date_of_birth(std::string_view text, std::size_t start, std::size_t end) {
    auto raw = text.substr(start, end - start);
    while (!raw.empty() && std::isspace(static_cast<unsigned char>(raw.front()))) raw.remove_prefix(1);
    while (!raw.empty() && (std::isspace(static_cast<unsigned char>(raw.back())) || raw.back() == ','))
        raw.remove_suffix(1);
    if (raw.size() >= 2 && (raw[raw.size() - 2] == 'r' || raw[raw.size() - 2] == 'R') &&
        raw.back() == '.') {
        raw.remove_suffix(2);
        while (!raw.empty() && std::isspace(static_cast<unsigned char>(raw.back()))) raw.remove_suffix(1);
    }
    if (raw.empty()) return false;
    int year = -1, month = -1, day = -1;
    const bool has_alpha = std::any_of(raw.begin(), raw.end(), [](unsigned char c) { return std::isalpha(c) != 0; });
    if (has_alpha) {
        std::vector<std::string_view> tokens;
        std::size_t position = 0;
        while (position < raw.size()) {
            while (position < raw.size() && (std::isspace(static_cast<unsigned char>(raw[position])) || raw[position] == ',')) ++position;
            const auto begin = position;
            while (position < raw.size() && !std::isspace(static_cast<unsigned char>(raw[position])) && raw[position] != ',') ++position;
            if (position > begin) tokens.push_back(raw.substr(begin, position - begin));
        }
        std::vector<int> numbers;
        for (auto token : tokens) {
            if (auto found = month_number(token); found) {
                month = *found;
                continue;
            }
            std::string core(token);
            while (!core.empty() && core.back() == '.') core.pop_back();
            const auto suffix = core.size() >= 2 ? lowercase(std::string_view(core).substr(core.size() - 2)) : std::string{};
            if (suffix == "st" || suffix == "nd" || suffix == "rd" || suffix == "th") core.resize(core.size() - 2);
            if (core.empty() || core.size() > 4 || !all_digits(core)) return false;
            numbers.push_back(parse_digits(core));
        }
        if (month < 0 || numbers.size() != 2) return false;
        if (numbers[0] <= 31 && numbers[1] >= 2) {
            day = numbers[0];
            year = numbers[1];
        } else if (numbers[1] <= 31 && numbers[0] >= 1000) {
            year = numbers[0];
            day = numbers[1];
        } else return false;
        if (year < 100) year += (2000 + year <= current_year() ? 2000 : 1900);
    } else {
        char separator = 0;
        for (auto c : raw)
            if (c == '-' || c == '/' || c == '.') { separator = c; break; }
        if (!separator) return false;
        std::vector<std::string_view> parts;
        std::size_t position = 0;
        for (;;) {
            const auto found = raw.find(separator, position);
            const auto part = raw.substr(position, found == std::string_view::npos ? raw.size() - position : found - position);
            if (part.empty() || !all_digits(part)) return false;
            parts.push_back(part);
            if (found == std::string_view::npos) break;
            position = found + 1;
        }
        if (parts.size() != 3) return false;
        if (parts[0].size() == 4) {
            year = parse_digits(parts[0]);
            month = parse_digits(parts[1]);
            day = parse_digits(parts[2]);
        } else {
            const int first = parse_digits(parts[0]);
            const int second = parse_digits(parts[1]);
            year = parse_digits(parts[2]);
            if (parts[2].size() == 2) year += (2000 + year <= current_year() ? 2000 : 1900);
            if (valid_calendar_date(year, second, first)) {
                day = first; month = second;
            } else if (valid_calendar_date(year, first, second)) {
                day = second; month = first;
            } else return false;
        }
    }
    if (year < 1900 || year > current_year()) return false;
    return valid_calendar_date(year, month, day);
}

bool validate_postal_address(std::string_view text, std::size_t start, std::size_t end) {
    const auto raw = text.substr(start, end - start);
    if (raw.size() < 8 || raw.size() > 512) return false;
    const bool has_digit = std::any_of(raw.begin(), raw.end(), [](unsigned char c) { return std::isdigit(c) != 0; });
    if (!has_digit) return false;
    if (!std::any_of(raw.begin(), raw.end(), [](unsigned char c) {
            return std::isalpha(c) != 0 || c >= 0x80;
        })) return false;
    // The English expression is case-insensitive, so prose such as
    // "In 2020 the Supreme Court issued a ruling" looks like a street address.
    // English matches always begin with the house number. Require the street
    // portion to read like a proper name rather than a sentence fragment:
    // reject lowercase function words in the street name and legal court names.
    if (!std::isdigit(static_cast<unsigned char>(raw.front()))) {
        bool has_postal = false;
        for (std::size_t i = 0; i + 6 < raw.size(); ++i) {
            if (i && std::isdigit(static_cast<unsigned char>(raw[i - 1]))) continue;
            std::size_t digits = 0;
            while (i + digits < raw.size() && std::isdigit(static_cast<unsigned char>(raw[i + digits]))) ++digits;
            if (digits == 5 && i + 5 < raw.size() &&
                std::isspace(static_cast<unsigned char>(raw[i + 5])) &&
                (std::isalpha(static_cast<unsigned char>(raw[i + 6])) != 0 ||
                 static_cast<unsigned char>(raw[i + 6]) >= 0x80)) {
                has_postal = true;
                break;
            }
            const bool polish = digits == 2 && i + 5 < raw.size() && raw[i + 2] == '-' &&
                std::isdigit(static_cast<unsigned char>(raw[i + 3])) &&
                std::isdigit(static_cast<unsigned char>(raw[i + 4])) &&
                std::isdigit(static_cast<unsigned char>(raw[i + 5])) &&
                i + 6 < raw.size() && std::isspace(static_cast<unsigned char>(raw[i + 6]));
            if (polish) { has_postal = true; break; }
        }
        if (!has_postal) return false;
    }
    if (std::isdigit(static_cast<unsigned char>(raw.front()))) {
        const auto line_end = raw.find_first_of("\r\n");
        const auto first_line = raw.substr(0, line_end == std::string_view::npos ? raw.size() : line_end);
        // Parse the words between the house number and the designator suffix.
        std::size_t position = 0;
        while (position < first_line.size() && !std::isspace(static_cast<unsigned char>(first_line[position]))) ++position;
        const auto first_number = first_line.substr(0, position);
        const bool year_like = first_number.size() == 4 && all_digits(first_number) &&
            parse_digits(first_number) >= 1800 && parse_digits(first_number) <= 2100;
        std::vector<std::string> words;
        while (position < first_line.size()) {
            while (position < first_line.size() && std::isspace(static_cast<unsigned char>(first_line[position]))) ++position;
            const auto begin = position;
            while (position < first_line.size() && !std::isspace(static_cast<unsigned char>(first_line[position])) &&
                   first_line[position] != ',') ++position;
            if (position > begin) words.emplace_back(first_line.substr(begin, position - begin));
            if (position < first_line.size() && first_line[position] == ',') break;
        }
        if (words.size() < 2) return false;
        // A lowercase determiner/preposition in the street portion indicates a
        // sentence ("2020 the Supreme Court", "42 of the Court").
        if (year_like && (lowercase(words.front()) == "the" || lowercase(words.front()) == "a" ||
                          lowercase(words.front()) == "an"))
            return false;
        static const std::set<std::string, std::less<>> stopwords{
            "the", "a", "an", "of", "in", "on", "at", "to", "for", "by", "and", "or"
        };
        for (std::size_t i = 0; i + 1 < words.size(); ++i)
            if (stopwords.contains(lowercase(words[i]))) return false;
        // Legal prose uses titles such as "Supreme Court" that are not streets.
        const auto& designator = lowercase(words.back());
        if (designator == "court" || designator == "ct" || designator == "ct.") {
            static const std::set<std::string, std::less<>> legal{
                "supreme", "district", "circuit", "federal", "appeal", "appeals",
                "appellate", "high", "county", "municipal", "family", "tax",
                "criminal", "civil", "constitutional", "administrative", "bankruptcy",
                "international", "regional", "lower", "upper", "juvenile", "probate",
                "magistrate", "tribunal", "commission", "arbitration"
            };
            for (std::size_t i = 0; i + 1 < words.size(); ++i)
                if (legal.contains(lowercase(words[i]))) return false;
        }
    }
    return true;
}

bool all_digits(std::string_view value) {
    return !value.empty() && std::all_of(value.begin(), value.end(), [](unsigned char c) { return std::isdigit(c); });
}

bool validate_record_id(std::string_view text, std::size_t start, std::size_t end) {
    const auto value = text.substr(start, end - start);
    if (value.size() < 3 || value.size() > 64) return false;
    bool digit = false;
    for (unsigned char c : value) {
        if (std::isdigit(c)) digit = true;
        else if (!std::isalpha(c) && c != '-' && c != '_' && c != '.' && c != '/') return false;
    }
    return digit;
}

bool token_boundaries(std::string_view text, std::size_t start, std::size_t end) {
    if (start && (std::isalnum(static_cast<unsigned char>(text[start - 1])) || text[start - 1] == '_')) return false;
    if (end < text.size() && (std::isalnum(static_cast<unsigned char>(text[end])) || text[end] == '_')) return false;
    return true;
}

bool luhn(std::string_view digits) {
    int sum = 0;
    bool doubled = false;
    for (auto it = digits.rbegin(); it != digits.rend(); ++it) {
        int digit = *it - '0';
        if (doubled) {
            digit *= 2;
            if (digit > 9) digit -= 9;
        }
        sum += digit;
        doubled = !doubled;
    }
    return sum % 10 == 0;
}

bool validate_credit_card(std::string_view text, std::size_t start, std::size_t end) {
    if (!token_boundaries(text, start, end)) return false;
    std::string digits;
    for (auto c : text.substr(start, end - start)) {
        if (c == ' ' || c == '-') continue;
        if (!std::isdigit(static_cast<unsigned char>(c))) return false;
        digits += c;
    }
    if (digits.size() < 13 || digits.size() > 19 || digits.front() < '2' || digits.front() > '6') return false;
    if (std::all_of(digits.begin(), digits.end(), [&](char c) { return c == digits.front(); })) return false;
    return luhn(digits);
}

bool validate_phone(std::string_view text, std::size_t start, std::size_t end) {
    if (start && (std::isalnum(static_cast<unsigned char>(text[start - 1])) || text[start - 1] == '+')) return false;
    if (end < text.size() && (std::isalnum(static_cast<unsigned char>(text[end])) || text[end] == '+')) return false;
    auto raw = text.substr(start, end - start);
    if (!raw.starts_with('+') && !raw.starts_with("00")) return false;
    std::string digits;
    for (auto c : raw) {
        if (c == ' ' || c == '-' || c == '(' || c == ')' || c == '.' || c == '+') continue;
        if (!std::isdigit(static_cast<unsigned char>(c))) return false;
        digits += c;
    }
    if (raw.starts_with("00")) digits.erase(0, 2);
    else if (!raw.starts_with('+')) return false;
    if (digits.size() < 7 || digits.size() > 15 || digits.front() == '0') return false;
    if (std::all_of(digits.begin(), digits.end(), [&](char c) { return c == digits.front(); })) return false;
    return true;
}

bool version_context(std::string_view text, std::size_t start) {
    auto position = start;
    while (position && (std::isspace(static_cast<unsigned char>(text[position - 1])) ||
           text[position - 1] == '(' || text[position - 1] == '[' || text[position - 1] == ':' ||
           text[position - 1] == '=' || text[position - 1] == '-' || text[position - 1] == '_')) --position;
    const auto begin = position;
    while (position && std::isalpha(static_cast<unsigned char>(text[position - 1]))) --position;
    const auto word = lowercase(text.substr(position, begin - position));
    return word == "v" || word == "ver" || word == "version" || word == "versions" ||
           word == "release" || word == "build";
}

bool validate_ipv4(std::string_view text, std::size_t start, std::size_t end) {
    if (!token_boundaries(text, start, end)) return false;
    if (start && text[start - 1] == '.') return false;
    if (end < text.size() && text[end] == '.' &&
        end + 1 < text.size() && std::isdigit(static_cast<unsigned char>(text[end + 1]))) return false;
    if (version_context(text, start)) return false;
    const auto raw = text.substr(start, end - start);
    std::array<unsigned, 4> octets{};
    std::size_t count = 0;
    std::size_t position = 0;
    while (position <= raw.size()) {
        const auto dot = raw.find('.', position);
        const auto part = raw.substr(position, dot == std::string_view::npos ? raw.size() - position : dot - position);
        if (part.empty() || part.size() > 3 || !all_digits(part)) return false;
        if (part.size() > 1 && part.front() == '0') return false;
        unsigned value = 0;
        for (auto c : part) value = value * 10 + static_cast<unsigned>(c - '0');
        if (value > 255 || count >= 4) return false;
        octets[count++] = value;
        if (dot == std::string_view::npos) break;
        position = dot + 1;
    }
    if (count != 4) return false;
    if ((octets[0] == 0 && octets[1] == 0 && octets[2] == 0 && octets[3] == 0) ||
        octets[0] == 127 || octets[0] >= 224) return false;
    return true;
}

bool validate_ipv6(std::string_view text, std::size_t start, std::size_t end) {
    if (!token_boundaries(text, start, end)) return false;
    const auto raw = text.substr(start, end - start);
    if (raw.find(':') == std::string_view::npos) return false;
    if (start && (text[start - 1] == ':' || text[start - 1] == '.')) return false;
    if (end < text.size() && (text[end] == ':' || text[end] == '.')) return false;
    std::string value(raw);
    in6_addr address{};
    if (inet_pton(AF_INET6, value.c_str(), &address) != 1) return false;
    static const in6_addr loopback = IN6ADDR_LOOPBACK_INIT;
    static const in6_addr any = IN6ADDR_ANY_INIT;
    if (std::memcmp(&address, &loopback, sizeof(address)) == 0 ||
        std::memcmp(&address, &any, sizeof(address)) == 0) return false;
    if (address.s6_addr[0] == 0xff) return false;
    return true;
}

bool validate_iban(std::string_view text, std::size_t start, std::size_t end) {
    if (!token_boundaries(text, start, end)) return false;
    std::string normalized;
    bool previous_space = false;
    for (auto c : text.substr(start, end - start)) {
        if (c == ' ') {
            if (previous_space) return false;
            previous_space = true;
            continue;
        }
        if (c == '-') return false;
        previous_space = false;
        normalized += static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    }
    static const std::map<std::string, std::size_t> lengths{
        {"AD",24},{"AE",23},{"AL",28},{"AT",20},{"AZ",28},{"BA",20},{"BE",16},{"BG",22},{"BH",22},
        {"BI",27},{"BR",29},{"BY",28},{"CH",21},{"CR",22},{"CY",28},{"CZ",24},{"DE",22},{"DJ",27},
        {"DK",18},{"DO",28},{"EE",20},{"EG",29},{"ES",24},{"FI",18},{"FK",18},{"FO",18},{"FR",27},
        {"GB",22},{"GE",22},{"GI",23},{"GL",18},{"GR",27},{"GT",28},{"HR",21},{"HU",28},{"IE",22},
        {"IL",23},{"IQ",23},{"IS",26},{"IT",27},{"JO",30},{"KW",30},{"KZ",20},{"LB",28},{"LC",32},
        {"LI",21},{"LT",20},{"LU",20},{"LV",21},{"LY",25},{"MC",27},{"MD",24},{"ME",22},{"MK",19},
        {"MN",20},{"MR",27},{"MT",31},{"MU",30},{"NI",28},{"NL",18},{"NO",15},{"OM",23},{"PK",24},
        {"PL",28},{"PS",29},{"PT",25},{"QA",29},{"RO",24},{"RS",22},{"SA",24},{"SC",31},{"SD",18},
        {"SE",24},{"SI",19},{"SK",24},{"SM",27},{"SO",23},{"ST",25},{"SV",28},{"TL",23},{"TN",24},
        {"TR",26},{"UA",29},{"VA",22},{"VG",24},{"XK",20},{"YE",30}
    };
    if (normalized.size() < 15 || normalized.size() > 34) return false;
    if (!std::isalpha(static_cast<unsigned char>(normalized[0])) ||
        !std::isalpha(static_cast<unsigned char>(normalized[1])) ||
        !std::isdigit(static_cast<unsigned char>(normalized[2])) ||
        !std::isdigit(static_cast<unsigned char>(normalized[3]))) return false;
    const auto country = normalized.substr(0, 2);
    const auto expected = lengths.find(country);
    if (expected == lengths.end() || expected->second != normalized.size()) return false;
    const auto rearranged = normalized.substr(4) + normalized.substr(0, 4);
    unsigned remainder = 0;
    for (auto c : rearranged) {
        if (std::isdigit(static_cast<unsigned char>(c))) remainder = (remainder * 10 + (c - '0')) % 97;
        else if (std::isalpha(static_cast<unsigned char>(c))) remainder = (remainder * 100 + 10 + (c - 'A')) % 97;
        else return false;
    }
    return remainder == 1;
}

bool validate_pesel(std::string_view text, std::size_t start, std::size_t end) {
    if (!token_boundaries(text, start, end)) return false;
    const auto raw = text.substr(start, end - start);
    if (raw.size() != 11 || !all_digits(raw)) return false;
    static constexpr int weights[10] = {1,3,7,9,1,3,7,9,1,3};
    int sum = 0;
    for (int i = 0; i < 10; ++i) sum += (raw[i] - '0') * weights[i];
    if ((10 - sum % 10) % 10 != raw[10] - '0') return false;
    auto number = [&](int offset, int count) {
        int value = 0;
        for (int i = 0; i < count; ++i) value = value * 10 + (raw[offset + i] - '0');
        return value;
    };
    const int month = number(2, 2);
    const int day = number(4, 2);
    int century = 1900, month_base = month;
    if (month >= 1 && month <= 12) century = 1900;
    else if (month >= 21 && month <= 32) { century = 2000; month_base = month - 20; }
    else if (month >= 41 && month <= 52) { century = 2100; month_base = month - 40; }
    else if (month >= 61 && month <= 72) { century = 2200; month_base = month - 60; }
    else if (month >= 81 && month <= 92) { century = 2300; month_base = month - 80; }
    else return false;
    const int year = century + number(0, 2);
    static constexpr int days[12] = {31,28,31,30,31,30,31,31,30,31,30,31};
    int limit = days[month_base - 1];
    if (month_base == 2 && (year % 4 == 0 && (year % 100 != 0 || year % 400 == 0))) limit = 29;
    return day >= 1 && day <= limit;
}

bool validate_nip(std::string_view text, std::size_t start, std::size_t end) {
    if (!token_boundaries(text, start, end)) return false;
    if (start && (text[start - 1] == '-' || text[start - 1] == '+' || text[start - 1] == '.')) return false;
    const auto raw = text.substr(start, end - start);
    std::string digits;
    for (auto c : raw) {
        if (c == '-') continue;
        if (!std::isdigit(static_cast<unsigned char>(c))) return false;
        digits += c;
    }
    if (digits.size() != 10) return false;
    static constexpr int weights[9] = {6,5,7,2,3,4,5,6,7};
    int sum = 0;
    for (int i = 0; i < 9; ++i) sum += (digits[i] - '0') * weights[i];
    const int control = sum % 11;
    return control != 10 && control == digits[9] - '0';
}

bool validate_regon(std::string_view text, std::size_t start, std::size_t end) {
    if (!token_boundaries(text, start, end)) return false;
    const auto raw = text.substr(start, end - start);
    if (!all_digits(raw) || (raw.size() != 9 && raw.size() != 14)) return false;
    auto check_nine = [](std::string_view digits) {
        static constexpr int weights[8] = {8,9,2,3,4,5,6,7};
        int sum = 0;
        for (int i = 0; i < 8; ++i) sum += (digits[i] - '0') * weights[i];
        int control = sum % 11;
        if (control == 10) control = 0;
        return control == digits[8] - '0';
    };
    if (!check_nine(raw.substr(0, 9))) return false;
    if (raw.size() == 9) return true;
    static constexpr int weights[13] = {2,4,8,5,0,9,7,3,6,1,2,4,8};
    int sum = 0;
    for (int i = 0; i < 13; ++i) sum += (raw[i] - '0') * weights[i];
    int control = sum % 11;
    if (control == 10) control = 0;
    return control == raw[13] - '0';
}

bool validate_ssn(std::string_view text, std::size_t start, std::size_t end) {
    if (!token_boundaries(text, start, end)) return false;
    const auto raw = text.substr(start, end - start);
    if (raw.size() != 11 || raw[3] != '-' || raw[6] != '-') return false;
    const auto area = raw.substr(0,3), group = raw.substr(4,2), serial = raw.substr(7,4);
    if (!all_digits(area) || !all_digits(group) || !all_digits(serial)) return false;
    int a = std::stoi(std::string(area));
    int g = std::stoi(std::string(group));
    int s = std::stoi(std::string(serial));
    if (a == 0 || a == 666 || a >= 900 || g == 0 || s == 0) return false;
    return true;
}

bool validate_finnish_id(std::string_view text, std::size_t start, std::size_t end) {
    if (!token_boundaries(text, start, end)) return false;
    const auto raw = text.substr(start, end - start);
    if (raw.size() != 11) return false;
    if (!all_digits(raw.substr(0, 6)) || !all_digits(raw.substr(7, 3))) return false;
    const auto marker = raw[6];
    int century = 1900;
    if (marker == '+') century = 1800;
    else if (marker == 'A' || marker == 'B' || marker == 'C' || marker == 'D' ||
             marker == 'E' || marker == 'F') century = 2000;
    else if (marker == '-' || marker == 'Y' || marker == 'X' || marker == 'W' ||
             marker == 'V' || marker == 'U') century = 1900;
    else return false;
    const int day = parse_digits(raw.substr(0, 2));
    const int month = parse_digits(raw.substr(2, 2));
    const int year = century + parse_digits(raw.substr(4, 2));
    if (year < 1800 || year > current_year() || !valid_calendar_date(year, month, day)) return false;
    const int individual = parse_digits(raw.substr(7, 3));
    if (individual < 2 || individual > 899) return false;
    static constexpr std::string_view checksum = "0123456789ABCDEFHJKLMNPRSTUVWXY";
    std::string number(raw.substr(0, 6));
    number += raw.substr(7, 3);
    const int index = static_cast<int>(std::stoll(number) % 31);
    return raw[10] == checksum[static_cast<std::size_t>(index)];
}

std::string date_of_birth_expression() {
    const std::string months =
        "january|jan|february|feb|march|mar|april|apr|may|june|jun|july|jul|"
        "august|aug|september|sept|sep|october|oct|november|nov|december|dec|"
        "stycznia|lutego|marca|kwietnia|maja|czerwca|lipca|sierpnia|"
        "września|wrzesnia|października|pazdziernika|listopada|grudnia";
    const std::string date =
        "(?:(?:\\d{4}[-/.]\\d{1,2}[-/.]\\d{1,2}|"
        "\\d{1,2}[-/.]\\d{1,2}[-/.]\\d{2,4}|"
        "\\d{1,2}(?:st|nd|rd|th)?\\s+(?:" + months + ")\\s+\\d{4}|"
        "(?:" + months + ")\\s+\\d{1,2},?\\s+\\d{4})(?:\\s+r\\.)?)";
    const std::string context =
        "\\b(?:date\\s+of\\s+birth|dob|born(?:\\s+on)?|birth\\s*(?:date|day)|birthday|"
        "data\\s+urodzenia|urodzony|urodzona|urodził\\s+się|urodziła\\s+się|ur\\.)";
    return "(?i:(" + context + "(?:\\s*(?:[:=–—-]|\\bis\\b|\\bwas\\b))?\\s*(" + date + ")))";
}

std::string postal_address_expression() {
    const std::string english =
        R"REG(\b\d{1,6}[A-Za-z]?(?:-\d{1,6})?[ \t]+(?:[A-Za-z][A-Za-z'.-]*[ \t]+){1,5}(?:Street|St\.?|Avenue|Ave\.?|Road|Rd\.?|Boulevard|Blvd\.?|Lane|Ln\.?|Drive|Dr\.?|Court|Ct\.?|Way|Place|Pl\.?|Square|Sq\.?|Terrace|Ter\.?|Crescent|Cres\.?|Circle|Cir\.?|Parkway|Pkwy\.?)\b(?:[ \t]*(?:,|\r?\n)[ \t]*(?:Suite|Ste\.?|Apt\.?|Apartment|Unit|#)[ \t]*[A-Za-z0-9-]+)?(?:[ \t]*(?:,|\r?\n)[ \t]*(?:[A-Za-z](?:[A-Za-z .'-]*[A-Za-z])?,[ \t]*[A-Z]{2}[ \t]+\d{5}(?:-\d{4})?|(?-i:[A-Z][A-Za-z.'-]*(?:[ \t]+[A-Z][A-Za-z.'-]*)*)))?)REG";
    const std::string polish =
        R"REG(\b(?:(?:ul\.|al\.|aleja|os\.|plac|pl\.)[ \t]*)?[A-Za-zĄĆĘŁŃÓŚŹŻąćęłńóśźż][A-Za-zĄĆĘŁŃÓŚŹŻąćęłńóśźż'.-]*(?:[ \t]+[A-Za-zĄĆĘŁŃÓŚŹŻąćęłńóśźż'.-]+){0,3}[ \t]+\d{1,4}[A-Za-z]?(?:[/\\]\d{1,4})?\b(?:[ \t]*(?:,|\r?\n)[ \t]*(?:m\.|lok\.?)?[ \t]*\d+[A-Za-z]?)?[ \t]*(?:,|\r?\n)[ \t]*\d{2}-\d{3}[ \t]+[A-Za-zĄĆĘŁŃÓŚŹŻąćęłńóśźż](?:[A-Za-zĄĆĘŁŃÓŚŹŻąćęłńóśźż .'-]*[A-Za-zĄĆĘŁŃÓŚŹŻąćęłńóśźż])?)REG";
    const std::string finnish =
        R"REG(\b[A-Za-zÅÄÖåäö][A-Za-zÅÄÖåäö'.-]*(?:[ \t]+[A-Za-zÅÄÖåäö'.-]+){0,3}[ \t]+\d{1,4}[A-Za-z]?(?:[ \t]+[A-Za-z])?(?:[ \t]*,[ \t]*|\r?\n)\d{5}[ \t]+[A-Za-zÅÄÖåäö](?:[A-Za-zÅÄÖåäö .'-]*[A-Za-zÅÄÖåäö])?)REG";
    return "(?i:(?:" + english + "|" + polish + "|" + finnish + "))";
}

std::string record_id_expression() {
    const std::string keyword = "(?:customer|invoice|patient|case|record|policy|member|claim)";
    const std::string qualifier =
        "(?:number|no\\.?|id|identifier|reference|ref\\.?|code|file|record)";
    const std::string label =
        "(?:" + keyword + "\\s+" + qualifier + "(?:\\s+(?:number|no\\.?|id))?|" +
        keyword + "\\s*(?:#|no\\.)\\s*)";
    const std::string separator = "\\s*(?:[:=#]\\s*)?";
    const std::string value = "([A-Za-z0-9][A-Za-z0-9._/-]{1,61}[A-Za-z0-9])";
    return "(?i:(" + label + separator + value + "))";
}

Patterns build_patterns(const Json& config, bool classify = false,
                        const CredentialSettings* configured = nullptr) {
    std::map<std::string, std::string> builtins = {
        {"private_key", R"((?s:-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----[A-Za-z0-9+/=\r\n]+?-----END (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----))"},
        {"email", R"([A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b)"},
        {"openai", R"(\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{16,})"},
        {"aws", R"(\b(?:AKIA|ASIA)[A-Z0-9]{16})"},
        {"github", R"(\bgh[pousr]_[A-Za-z0-9]{20,})"},
        {"gitlab", R"(\bgl(?:pat|rt|dt|ptt|cbt|ft|soat|agent)-[A-Za-z0-9_-]{16,})"},
        {"azure", R"((?i:\b(?:accountkey|sharedaccesskey)\s*=\s*[A-Za-z0-9+/]{20,}={0,2}|\b[A-Za-z0-9]{75}AZDO[A-Za-z0-9]{5}\b|\b[?&]sig=[A-Za-z0-9%_+/.=-]{20,}))"},
        {"google", R"(\b(?:AIza[0-9A-Za-z_-]{20,}|ya29\.[0-9A-Za-z_.-]{16,}|GOCSPX-[0-9A-Za-z_-]{16,}))"},
        {"api_key", R"RE((?i:\b(?:sl\.[A-Za-z0-9_-]{16,}|lnkd-[A-Za-z0-9_-]{16,}|fb-[A-Za-z0-9_-]{16,}|sk-ant-[A-Za-z0-9_-]{16,}|(?:pk|rk)_(?:live|test)_[A-Za-z0-9_-]{16,}|npm_[A-Za-z0-9]{20,}|pypi-[A-Za-z0-9_-]{20,}|hf_[A-Za-z0-9]{20,})))RE"},
        {"cookie_header", R"RE((?i:\b(?:set-)?cookie\s*[:=]\s*[^\r\n]*=[^\r\n]+))RE"},
        {"stripe", R"(\b(?:[sr]k_(?:test|live)_|whsec_)[0-9a-zA-Z]{16,})"},
        {"connection_string", R"((?i:\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|mssql)://[^\s/"'<>]*:[^\s"'<>]+@[^\s"'<>]+|\b(?:password|pwd)\s*=\s*(?:"[^"]+"|'[^']+'|[^;\s"']+)))"},
        {"github_pat", R"(\bgithub_pat_[A-Za-z0-9_]{20,})"},
        {"slack", R"(\bxox[baprs]-[A-Za-z0-9-]{10,})"},
        {"jwt", R"(\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)"},
        {"phone", {}},
        {"ipv4", {}},
        {"ipv6", {}},
        {"payment_card", {}},
        {"iban", {}},
        {"pesel", {}},
        {"nip", {}},
        {"regon", {}},
        {"ssn", {}},
        {"finnish_id", {}},
        {"bearer", {}},
        {"prose_secret", {}},
        {"payment_code", {}},
        {"postal_address", {}},
        {"date_of_birth", {}},
        {"record_id", {}},
        {"credential", {}},
    };
    std::map<std::string, Deterministic> deterministic = {
        {"phone", {R"((?:\+\d[\d ().-]{6,}\d|\b00\d[\d ().-]{6,}\d))", validate_phone}},
        {"ipv4", {R"(\b(?:\d{1,3}\.){3}\d{1,3}\b)", validate_ipv4}},
        {"ipv6", {R"((?i:[0-9a-f:]*:[0-9a-f:]*[0-9a-f](?:\.[0-9]{1,3}){0,3}))", validate_ipv6}},
        {"payment_card", {R"(\b(?:\d[ -]?){12,18}\d\b)", validate_credit_card}},
        {"iban", {R"(\b[A-Za-z]{2}\d{2}(?:[A-Za-z0-9]{11,30}|(?: [A-Za-z0-9]{4}){2,7}(?: [A-Za-z0-9]{1,4})?)\b)", validate_iban}},
        {"pesel", {R"(\b\d{11}\b)", validate_pesel}},
        {"nip", {R"(\b(?:\d{3}-\d{3}-\d{2}-\d{2}|\d{3}-\d{2}-\d{2}-\d{3}|\d{10})\b)", validate_nip}},
        {"regon", {R"(\b(?:\d{14}|\d{9})\b)", validate_regon}},
        {"ssn", {R"(\b\d{3}-\d{2}-\d{4}\b)", validate_ssn}},
        {"finnish_id", {R"(\b\d{6}[-+A-FUVWXY]\d{3}[0-9A-Z]\b)", validate_finnish_id}},
        {"bearer", {
            R"RE((?i:(\bBearer\s+([A-Za-z0-9._~+/=-]{12,}))))RE",
            validate_bearer_token, PatternAction::redact, 2, {2}
        }},
        {"prose_secret", {
            R"RE((?i:((?:\b(?:password|passwd|pwd|passphrase|passcode|pin|account[ _-]?pin|card[ _-]?pin|cvv|cvc|security[ _-]?code|secret)\b\s+(?:is\s+)?(?:"((?:[^"\\\r\n]|\\.){3,})"|'([^'\r\n]{3,})'))|(?:(?:"((?:[^"\\\r\n]|\\.){3,})"|'([^'\r\n]{3,})')\s+(?:as\s+|is\s+)?(?:your\s+)?\b(?:password|passwd|pwd|passphrase|passcode|pin|account[ _-]?pin|card[ _-]?pin|cvv|cvc|security[ _-]?code|secret)\b))))RE",
            {}, PatternAction::redact, 5, {2, 3, 4, 5}
        }},
        {"payment_code", {
            R"RE((?i:(\b(?:pin|pin code|account[ _-]?pin|card[ _-]?pin|card pin|security[ _-]?code|card security code|cvv|cvc|cvv2|cvc2)\b\s*(?:is\s+)?(?::|=)?\s*(\d{3,6})\b)))RE",
            {}, PatternAction::redact, 2, {2}
        }},
        {"postal_address", {postal_address_expression(), validate_postal_address}},
        {"date_of_birth", {date_of_birth_expression(), validate_date_of_birth, PatternAction::mask, 2, {2}}},
        {"record_id", {record_id_expression(), validate_record_id, PatternAction::mask, 2, {2}}},
    };
    if (!config.is_object()) throw std::runtime_error("Expected a JSON object in CAMOAI_CONFIG");
    for (const auto& key : config.items()) {
        if (key.key() != "disabled" && key.key() != "patterns" && key.key() != "builtin_actions" && key.key() != "allowlist") {
            throw std::runtime_error("Unknown CAMOAI_CONFIG field: " + key.key());
        }
    }
    const auto disabled = config.value("disabled", Json::array());
    const auto custom = config.value("patterns", Json::object());
    if (!disabled.is_array() || !custom.is_object()) {
        throw std::runtime_error("Expected a disabled array and a patterns object");
    }
    for (const auto& name : disabled) {
        if (!name.is_string() || !builtins.erase(name.get<std::string>())) {
            throw std::runtime_error("Unknown or repeated disabled detector");
        }
    }
    const auto credentials = configured ? *configured : default_credentials();
    const auto actions = config.value("builtin_actions", Json::object());
    if (!actions.is_object()) throw std::invalid_argument("Expected a builtin_actions object");
    for (const auto& [name, value] : actions.items()) {
        if (!builtins.contains(name)) throw std::invalid_argument("Unknown or disabled built-in rule");
        pattern_action(value);
    }

    const auto allow = config.value("allowlist", Json::object());
    if (!allow.is_object() || allow.size() != allow.count("builtin") + allow.count("custom"))
        throw std::invalid_argument("Expected builtin or custom allowlist");
    const auto builtin_allow = allow.value("builtin", Json::object());
    const auto custom_allow = allow.value("custom", Json::object());
    if (!builtin_allow.is_object() || !custom_allow.is_object())
        throw std::invalid_argument("Expected allowlist objects");
    auto exceptions = [](const Json& values, PatternAction action) {
        if (!values.is_array() || values.empty() || action != PatternAction::mask)
            throw std::invalid_argument("Allowlist requires a mask rule and exact values");
        auto result = std::make_shared<Pattern::Exceptions>();
        for (const auto& entry : values) {
            if (!entry.is_string() || entry.get_ref<const std::string&>().empty())
                throw std::invalid_argument("Invalid allowlist entry");
            result->insert(entry.get<std::string>());
        }
        return result;
    };

    // Different actions must scan independently so a longer mask cannot hide a block.
    Patterns patterns;
    auto groups = std::make_shared<std::vector<std::string>>();
    for (auto action : {PatternAction::mask, PatternAction::redact, PatternAction::block}) {
        const auto offset = static_cast<unsigned>(groups->size());
        std::string combined;
        std::size_t count = 0;
        std::string only_name;
        bool guardable = true;
        std::vector<GuardPtr> guards;
        for (const auto& [name, pattern] : builtins) {
            if (name == "credential" || deterministic.contains(name)) continue;
            const auto selected = actions.contains(name) ? pattern_action(actions.at(name)) : builtin_default_action(name);
            if (selected != action || builtin_allow.contains(name)) continue;
            ++count;
            only_name = count == 1 ? name : std::string{};
            if (auto guard = builtin_prefilter(name)) guards.push_back(std::move(guard));
            else guardable = false;
            if (!combined.empty()) combined += '|';
            if (classify) {
                groups->push_back(name);
                combined += "(" + pattern + ")";
            } else combined += pattern;
        }
        if (count) {
            Pattern pattern{compile("builtins", combined), groups, count, action, offset};
            if (guardable && !guards.empty()) pattern.guard = combine_guards(std::move(guards));
            if (count == 1 && !only_name.empty()) pattern.fast_scanner = fast_scanner_for(only_name);
            patterns.push_back(std::move(pattern));
        }
    }
    if (builtins.contains("credential") && credentials.enabled && !credentials.fields.empty()) {
        const auto action = actions.contains("credential")
            ? pattern_action(actions.at("credential")) : credentials.action;
        const auto offset = static_cast<unsigned>(groups->size());
        if (classify) groups->push_back("credential");
        Pattern pattern{nullptr, groups, 1, action, offset};
        pattern.credential_scanner = std::make_shared<CredentialScanner>(
            credentials.fields, credentials.min_length);
        pattern.capture_count = 4;
        pattern.target_groups = {2, 3, 4};
        pattern.credential_pattern = true;
        if (builtin_allow.contains("credential"))
            pattern.exceptions = exceptions(builtin_allow.at("credential"), action);
        patterns.push_back(std::move(pattern));
    }
    for (const auto& [name, rule] : deterministic) {
        if (!builtins.contains(name)) continue;
        const auto action = actions.contains(name) ? pattern_action(actions.at(name)) : rule.default_action;
        const auto offset = static_cast<unsigned>(groups->size());
        auto expression = rule.expression;
        if (classify) groups->push_back(name);
        if (!rule.target_groups.empty()) {
            // Expressions with a target capture already carry a classification
            // capture group 1 around the full match.
        } else if (classify) {
            expression = "(" + expression + ")";
        }
        auto fast_scanner = fast_scanner_for(name);
        std::shared_ptr<const re2::RE2> compiled;
        if (!fast_scanner) compiled = compile(name, expression);
        Pattern pattern{compiled, groups, 1, action, offset};
        pattern.validate = rule.validate;
        pattern.capture_count = rule.capture_count;
        pattern.target_groups = rule.target_groups;
        pattern.guard = builtin_prefilter(name);
        pattern.fast_scanner = std::move(fast_scanner);
        if (builtin_allow.contains(name))
            pattern.exceptions = exceptions(builtin_allow.at(name), action);
        patterns.push_back(std::move(pattern));
    }
    // Isolate rules with exceptions so an allowed match cannot hide another detector.
    for (const auto& [name, values] : builtin_allow.items()) {
        if (!builtins.contains(name)) throw std::invalid_argument("Unknown allowlisted built-in");
        if (name == "credential" || deterministic.contains(name)) continue;
        const auto offset = static_cast<unsigned>(groups->size());
        auto expression = builtins.at(name);
        if (classify) {
            groups->push_back(name);
            expression = "(" + expression + ")";
        }
        const auto action = actions.contains(name) ? pattern_action(actions.at(name)) : builtin_default_action(name);
        Pattern pattern{compile(name, expression), groups, 1, action, offset, exceptions(values, action)};
        pattern.guard = builtin_prefilter(name);
        patterns.push_back(std::move(pattern));
    }
    for (const auto& [name, values] : custom_allow.items()) {
        if (!custom.contains(name)) throw std::invalid_argument("Unknown allowlisted custom rule");
    }
    for (const auto& [name, rule] : custom.items()) {
        if (name.empty()) throw std::invalid_argument("Expected a rule name");
        if (rule.is_string()) {
            patterns.push_back({compile(name, rule.get_ref<const std::string&>()), {}});
            if (custom_allow.contains(name))
                patterns.back().exceptions = exceptions(custom_allow.at(name), PatternAction::mask);
            continue;
        }
        if (rule.contains("source")) {
            if (rule.size() != 1) throw std::invalid_argument("Source rules only support reversible masking");
            patterns.push_back({compile(name, source_expression(rule.at("source"))), {}});
            if (custom_allow.contains(name)) patterns.back().exceptions = exceptions(custom_allow.at(name), PatternAction::mask);
            continue;
        }
        const bool literal = rule.contains("literal");
        if (!rule.is_object() || literal == rule.contains("regex") ||
            rule.size() != (rule.contains("action") ? 2u : 1u))
            throw std::invalid_argument("Expected regex or literal with an optional action");
        const auto& text = rule.at(literal ? "literal" : "regex");
        if (!text.is_string()) throw std::invalid_argument("Expected a rule string");
        const auto& value = text.get_ref<const std::string&>();
        const auto action = pattern_action(rule.value("action", Json("mask")));
        patterns.push_back({compile(name, literal ? RE2::QuoteMeta(value) : value), {}, 0, action});
        if (custom_allow.contains(name)) patterns.back().exceptions = exceptions(custom_allow.at(name), action);
    }
    if (patterns.empty()) throw std::runtime_error("Enable at least one detector");
    bool has_guard = false;
    for (const auto& pattern : patterns)
        if (pattern.guard) { has_guard = true; break; }
    if (has_guard) {
        auto index = std::make_shared<GuardIndex>(patterns);
        for (std::size_t i = 0; i < patterns.size(); ++i) {
            patterns[i].guard_index = index;
            patterns[i].guard_slot = i;
        }
    }
    return patterns;
}

std::string random_prefix() {
    std::random_device random;
    std::string prefix = token::prefix;
    for (int i = 0; i < token::random_words; ++i) {
        const auto value = static_cast<std::uint32_t>(random());
        for (int shift = 28; shift >= 0; shift -= 4) {
            prefix += characters::lowercase_hex[(value >> shift) & 0xF];
        }
    }
    prefix += '_';
    return prefix;
}

} // namespace

struct GuardIndex::Impl {
    struct Clause {
        std::vector<std::size_t> literals;
        std::function<bool(std::string_view, std::string_view)> predicate;
    };
    struct Slot {
        std::size_t clause_begin = 0;
        std::size_t clause_end = 0;
    };
    std::vector<std::string> literals;
    std::shared_ptr<const LiteralMatcher> matcher;
    std::vector<Clause> clauses;
    std::vector<Slot> slots;

    explicit Impl(const Patterns& patterns) {
        slots.resize(patterns.size());
        std::unordered_map<std::string, std::size_t> literal_ids;
        std::vector<std::string> unique_literals;
        for (std::size_t index = 0; index < patterns.size(); ++index) {
            slots[index].clause_begin = clauses.size();
            if (patterns[index].guard) {
                for (const auto& source : patterns[index].guard->clauses) {
                    Clause clause;
                    clause.predicate = source.predicate;
                    for (const auto& literal : source.literals) {
                        auto inserted = literal_ids.emplace(literal, unique_literals.size());
                        if (inserted.second) unique_literals.push_back(literal);
                        clause.literals.push_back(inserted.first->second);
                    }
                    clauses.push_back(std::move(clause));
                }
            }
            slots[index].clause_end = clauses.size();
        }
        literals = std::move(unique_literals);
        if (!literals.empty())
            matcher = std::make_shared<LiteralMatcher>(literals, true);
    }
};

GuardIndex::GuardIndex(const Patterns& patterns)
    : impl_(std::make_shared<Impl>(patterns)) {}

GuardIndex::~GuardIndex() = default;

std::vector<unsigned char> GuardIndex::evaluate(std::string_view text,
                                                std::string_view lowered) const {
    std::vector<unsigned char> pass(impl_->slots.size(), 1);
    std::vector<unsigned char> hits(impl_->literals.size(), 0);
    if (impl_->matcher) {
        impl_->matcher->scan_ids(lowered, [&](std::size_t, std::size_t, std::uint32_t id) {
            if (id < hits.size()) hits[id] = 1;
        });
    }
    for (std::size_t index = 0; index < impl_->slots.size(); ++index) {
        const auto& slot = impl_->slots[index];
        if (slot.clause_begin == slot.clause_end) continue;
        bool matched = false;
        for (auto clause_index = slot.clause_begin; clause_index < slot.clause_end; ++clause_index) {
            const auto& clause = impl_->clauses[clause_index];
            bool literals_ok = clause.literals.empty();
            if (!literals_ok) {
                for (const auto id : clause.literals)
                    if (hits[id]) { literals_ok = true; break; }
            }
            if (!literals_ok) continue;
            if (clause.predicate && !clause.predicate(text, lowered)) continue;
            matched = true;
            break;
        }
        pass[index] = matched ? 1 : 0;
    }
    return pass;
}

namespace {

bool credential_space(unsigned char c) {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f';
}

bool credential_word(unsigned char c) {
    return std::isalnum(c) != 0 || c == '_';
}

std::size_t credential_rune_length(std::string_view text, std::size_t position) {
    const auto first = static_cast<unsigned char>(text[position]);
    if (first < 0xC2 || first > 0xF4) return 1;
    std::size_t length = 1;
    if (first < 0xE0) length = 2;
    else if (first < 0xF0) length = 3;
    else length = 4;
    if (position + length > text.size()) return 1;
    for (std::size_t i = 1; i < length; ++i)
        if ((static_cast<unsigned char>(text[position + i]) & 0xC0) != 0x80) return 1;
    if (first == 0xE0 && static_cast<unsigned char>(text[position + 1]) < 0xA0) return 1;
    if (first == 0xED && static_cast<unsigned char>(text[position + 1]) >= 0xA0) return 1;
    if (first == 0xF0 && static_cast<unsigned char>(text[position + 1]) < 0x90) return 1;
    if (first == 0xF4 && static_cast<unsigned char>(text[position + 1]) >= 0x90) return 1;
    return length;
}

std::size_t credential_skip_space(std::string_view text, std::size_t position) {
    while (position < text.size() && credential_space(static_cast<unsigned char>(text[position])))
        ++position;
    return position;
}

bool parse_credential_value_at(std::string_view text, std::size_t position, std::size_t min_length,
                                   std::size_t& full_end, std::size_t& value_start, std::size_t& value_end) {
    position = credential_skip_space(text, position);
    if (position >= text.size()) return false;
    const char quote = text[position];
    if (quote == '"') {
        std::size_t q = position + 1;
        std::size_t units = 0;
        while (q < text.size()) {
            const unsigned char c = static_cast<unsigned char>(text[q]);
            if (c == '"') {
                if (units < min_length) return false;
                value_start = position + 1;
                value_end = q;
                full_end = q + 1;
                return true;
            }
            if (c == '\r' || c == '\n') return false;
            if (c == '\\') {
                if (q + 1 >= text.size() || text[q + 1] == '\n') return false;
                q += 1 + credential_rune_length(text, q + 1);
            } else {
                q += credential_rune_length(text, q);
            }
            ++units;
        }
        return false;
    }
    if (quote == '\'') {
        std::size_t q = position + 1;
        std::size_t units = 0;
        while (q < text.size()) {
            const unsigned char c = static_cast<unsigned char>(text[q]);
            if (c == '\'') {
                if (units < min_length) return false;
                value_start = position + 1;
                value_end = q;
                full_end = q + 1;
                return true;
            }
            if (c == '\r' || c == '\n') return false;
            q += credential_rune_length(text, q);
            ++units;
        }
        return false;
    }
    std::size_t q = position;
    std::size_t units = 0;
    while (q < text.size()) {
        const unsigned char c = static_cast<unsigned char>(text[q]);
        if (credential_space(c) || c == ',' || c == ';' || c == '}' || c == ']' || c == '&' ||
            c == '"' || c == '\'' || c == '<' || c == '>') break;
        q += credential_rune_length(text, q);
        ++units;
    }
    if (units < min_length) return false;
    value_start = position;
    value_end = q;
    full_end = q;
    return true;
}

bool parse_credential_value(std::string_view text, std::size_t position, std::size_t min_length,
                            std::size_t& full_end, std::size_t& value_start, std::size_t& value_end) {
    if (position < text.size() && (text[position] == '"' || text[position] == '\'')) ++position;
    position = credential_skip_space(text, position);
    std::size_t separators[2];
    int separator_count = 0;
    if (position + 1 < text.size() &&
        ((text[position] == ':' && text[position + 1] == '=') ||
         (text[position] == '=' && text[position + 1] == '>'))) {
        separators[separator_count++] = position + 2;
    }
    if (position < text.size() && (text[position] == '=' || text[position] == ':')) {
        separators[separator_count++] = position + 1;
    }
    bool found = false;
    std::size_t best_end = 0, best_start = 0, best_value_end = 0;
    for (int i = 0; i < separator_count; ++i) {
        std::size_t end = 0, start = 0, value = 0;
        if (!parse_credential_value_at(text, separators[i], min_length, end, start, value)) continue;
        if (!found || end > best_end) {
            found = true;
            best_end = end;
            best_start = start;
            best_value_end = value;
        }
    }
    if (!found) return false;
    full_end = best_end;
    value_start = best_start;
    value_end = best_value_end;
    return true;
}

} // namespace

CredentialScanner::CredentialScanner(const std::set<std::string, std::less<>>& fields,
                                     std::size_t min_length)
    : min_length_(std::max<std::size_t>(1, min_length)) {
    std::vector<std::string> ascii_fields;
    std::vector<std::string> unicode_fields;
    auto expand_field = [](const std::string& field, std::vector<std::string>& output) {
        std::vector<std::string> variants{std::string{}};
        for (std::size_t position = 0; position < field.size();) {
            const auto first = static_cast<unsigned char>(field[position]);
            std::size_t length = 1;
            if ((first & 0xE0) == 0xC0) length = 2;
            else if ((first & 0xF0) == 0xE0) length = 3;
            else if ((first & 0xF8) == 0xF0) length = 4;
            if (position + length > field.size()) return false;
            const std::string rune = field.substr(position, length);
            position += length;
            std::vector<std::string> choices;
            if (first < 0x80) {
                choices.push_back(ascii_lower(rune));
            } else if (rune == "\xC3\xB1" || rune == "\xC3\x91") {
                choices = {"\xC3\xB1", "\xC3\x91"};
            } else if (rune == "\xC5\x82" || rune == "\xC5\x81") {
                choices = {"\xC5\x82", "\xC5\x81"};
            } else {
                return false;
            }
            std::vector<std::string> next;
            next.reserve(variants.size() * choices.size());
            for (const auto& base : variants)
                for (const auto& choice : choices) next.push_back(base + choice);
            if (next.size() > 16) return false;
            variants = std::move(next);
        }
        for (auto& variant : variants) output.push_back(std::move(variant));
        return true;
    };
    for (const auto& field : fields) {
        const bool ascii = std::all_of(field.begin(), field.end(),
                                       [](unsigned char c) { return c < 0x80; });
        if (ascii) ascii_fields.push_back(ascii_lower(field));
        else if (!expand_field(field, ascii_fields)) unicode_fields.push_back(field);
    }
    if (!ascii_fields.empty())
        fields_ = std::make_shared<LiteralMatcher>(ascii_fields, true);
    if (!unicode_fields.empty()) {
        std::string names;
        for (const auto& field : unicode_fields) {
            if (!names.empty()) names += '|';
            names += RE2::QuoteMeta(field);
        }
        unicode_fields_ = compile("credential_fields", "(?i:\\b(?:" + names + ")\\b)");
    }
}

void CredentialScanner::scan(std::string_view text, std::string_view lowered,
                             std::vector<CredentialMatch>& matches) const {
    std::vector<CredentialMatch> found;
    auto consider = [&](std::size_t start, std::size_t end) {
        if (start >= end) return;
        const bool before = start > 0 &&
            credential_word(static_cast<unsigned char>(text[start - 1]));
        const bool after = end < text.size() &&
            credential_word(static_cast<unsigned char>(text[end]));
        const bool at_start_word = credential_word(static_cast<unsigned char>(text[start]));
        const bool at_end_word = credential_word(static_cast<unsigned char>(text[end - 1]));
        if (before == at_start_word || after == at_end_word) return;
        std::size_t full_end = 0, value_start = 0, value_end = 0;
        if (!parse_credential_value(text, end, min_length_, full_end, value_start, value_end))
            return;
        found.push_back({start, full_end, value_start, value_end});
    };
    if (fields_) {
        fields_->scan(lowered, [&](std::size_t start, std::size_t end) {
            consider(start, end);
        });
    }
    if (unicode_fields_) {
        std::string_view part;
        std::size_t cursor = 0;
        while (unicode_fields_->Match(text, cursor, text.size(), RE2::UNANCHORED, &part, 1)) {
            if (part.empty()) throw std::invalid_argument("Zero-width match");
            const auto start = static_cast<std::size_t>(part.data() - text.data());
            consider(start, start + part.size());
            cursor = start + part.size();
        }
    }
    if (found.empty()) return;
    const auto before = [](const CredentialMatch& a, const CredentialMatch& b) {
        if (a.start != b.start) return a.start < b.start;
        if (a.end != b.end) return a.end > b.end;
        return a.value_start > b.value_start;
    };
    if (!std::is_sorted(found.begin(), found.end(), before))
        std::sort(found.begin(), found.end(), before);
    std::size_t cursor = 0;
    for (const auto& entry : found) {
        if (entry.start < cursor) continue;
        matches.push_back(entry);
        cursor = entry.end;
    }
}

void build_json_context_index(JsonContextSettings& settings) {
    settings.alias_index.clear();
    settings.alias_index.reserve(settings.fields.size() * 8);
    for (std::size_t index = 0; index < settings.fields.size(); ++index)
        for (const auto& alias : settings.fields[index].aliases)
            settings.alias_index.emplace(alias, index);
}

void resolve_detections(std::vector<Detection>& spans) {
    auto source_rank = [](DetectionSource source) {
        switch (source) {
            case DetectionSource::validator: return 5;
            case DetectionSource::regex: return 4;
            case DetectionSource::context: return 3;
            case DetectionSource::ner: return 2;
            case DetectionSource::repeated: return 1;
        }
        return 0;
    };
    auto outranks = [&](const Detection& a, const Detection& b) {
        if (a.block != b.block) return a.block;
        if (a.redact != b.redact) return a.redact;
        if (a.confidence != b.confidence) return a.confidence > b.confidence;
        if (source_rank(a.source) != source_rank(b.source))
            return source_rank(a.source) > source_rank(b.source);
        if (a.end != b.end) return a.end > b.end;
        return a.group < b.group;
    };
    std::ranges::sort(spans, [&](const Detection& a, const Detection& b) {
        if (a.start != b.start) return a.start < b.start;
        if (a.end != b.end) return a.end > b.end;
        if (a.block != b.block) return a.block;
        if (a.redact != b.redact) return a.redact;
        if (a.confidence != b.confidence) return a.confidence > b.confidence;
        if (source_rank(a.source) != source_rank(b.source))
            return source_rank(a.source) > source_rank(b.source);
        return a.group < b.group;
    });
    std::vector<Detection> resolved;
    resolved.reserve(spans.size());
    for (auto span : spans) {
        if (span.start >= span.end) continue;
        if (!resolved.empty() && span.start < resolved.back().end) {
            auto& current = resolved.back();
            const auto prefer_span = outranks(span, current);
            Detection preferred = prefer_span ? span : current;
            current.start = std::min(current.start, span.start);
            current.end = std::max(current.end, span.end);
            current.block = current.block || span.block;
            current.redact = current.redact || span.redact;
            current.confidence = std::max(current.confidence, span.confidence);
            current.source = preferred.source;
            current.group = preferred.group;
        } else {
            resolved.push_back(span);
        }
    }
    spans = std::move(resolved);
}

const JsonContextField* JsonContextSettings::match(std::string_view key,
                                                   const std::vector<std::string>& path) const {
    std::string fallback;
    char buffer[96];
    std::size_t length = 0;
    bool fits = true;
    for (const unsigned char value : key) {
        if (value == '_' || value == '-' || value == ' ') continue;
        const auto c = (value >= 'A' && value <= 'Z') ? static_cast<unsigned char>(value - 'A' + 'a') : value;
        if (length < sizeof(buffer)) buffer[length++] = static_cast<char>(c);
        else { fits = false; break; }
    }
    const auto normalized = fits ? std::string_view(buffer, length)
                                 : std::string_view(fallback = normalize_field_name(key));
    const auto alias = alias_index.find(normalized);
    const auto alias_field = alias != alias_index.end() ? alias->second : fields.size();
    for (std::size_t index = 0; index < alias_field; ++index)
        for (const auto& pattern : fields[index].paths)
            if (match_context_path(pattern, 0, path, 0)) return &fields[index];
    if (alias_field < fields.size()) return &fields[alias_field];
    return nullptr;
}

JsonContextSettings default_json_context() {
    JsonContextSettings settings;
    auto add = [&](const char* name, std::initializer_list<const char*> aliases) {
        JsonContextField field;
        field.name = name;
        field.aliases.insert(normalize_field_name(name));
        for (auto* alias : aliases) field.aliases.insert(normalize_field_name(alias));
        settings.fields.push_back(std::move(field));
    };
    add("record_id", {"recordId", "record-id", "patient_id", "customer_id", "employee_id",
                      "member_id", "account_id", "policy_id", "user_id", "customer_number",
                      "customer_no", "invoice_id", "invoice_number", "invoice_no", "case_id",
                      "case_number", "case_no", "patient_number", "patient_no", "record_number",
                      "record_no", "claim_id", "claim_number", "claim_no"});
    add("date_of_birth", {"dateOfBirth", "date-of-birth", "dob", "birth_date", "birthDate", "birthday"});
    add("address", {"street_address", "mailing_address", "home_address", "billing_address",
                    "shipping_address", "postal_address"});
    for (auto& field : settings.fields) {
        if (field.name != "record_id") continue;
        for (const auto* root : {"customer", "invoice", "patient", "case", "record", "claim"}) {
            field.paths.push_back({"**", root, "id"});
            field.paths.push_back({"**", root, "number"});
        }
    }
    build_json_context_index(settings);
    return settings;
}

JsonContextSettings load_json_context(const Json& settings) {
    auto result = default_json_context();
    if (!settings.contains("json_context")) return result;
    const auto& options = settings.at("json_context");
    if (!options.is_object()) throw std::invalid_argument("Expected json_context object");
    for (const auto& [key, value] : options.items()) {
        (void)value;
        if (key != "fields" && key != "additional_fields" && key != "enabled")
            throw std::invalid_argument("Unknown json_context setting: " + key);
    }
    bool disabled = false;
    if (options.contains("enabled")) {
        if (!options.at("enabled").is_boolean()) throw std::invalid_argument("Expected json_context.enabled boolean");
        disabled = !options.at("enabled").get<bool>();
    }
    auto valid_field_name = [](const std::string& name) {
        return !name.empty() && name.size() <= 64 &&
            std::all_of(name.begin(), name.end(), [](unsigned char c) {
                return std::isalnum(c) || c == '_' || c == '-' || c == '.';
            });
    };
    auto parse_map = [&](const Json& map, bool replace) {
        if (!map.is_object()) throw std::invalid_argument("Expected json_context field map");
        if (replace) result.fields.clear();
        for (const auto& [name, value] : map.items()) {
            if (!valid_field_name(name) || normalize_field_name(name).empty())
                throw std::invalid_argument("Invalid json_context field name");
            JsonContextField parsed;
            parsed.name = name;
            parsed.aliases.insert(normalize_field_name(name));
            bool action_set = false;
            auto read_aliases = [&](const Json& aliases) {
                if (!aliases.is_array() || aliases.empty() || aliases.size() > 256)
                    throw std::invalid_argument("Expected json_context aliases array");
                for (const auto& alias : aliases) {
                    if (!alias.is_string()) throw std::invalid_argument("Expected json_context alias string");
                    const auto& text = alias.get_ref<const std::string&>();
                    if (!valid_field_name(text) || normalize_field_name(text).empty())
                        throw std::invalid_argument("Invalid json_context alias");
                    parsed.aliases.insert(normalize_field_name(text));
                }
            };
            auto read_paths = [&](const Json& paths) {
                if (!paths.is_array() || paths.empty() || paths.size() > 256)
                    throw std::invalid_argument("Expected json_context paths array");
                for (const auto& path : paths) {
                    if (!path.is_string()) throw std::invalid_argument("Expected json_context path string");
                    parsed.paths.push_back(parse_context_path(path.get_ref<const std::string&>()));
                }
            };
            if (value.is_array()) {
                read_aliases(value);
            } else if (value.is_object()) {
                for (const auto& [key, child] : value.items()) {
                    if (key == "aliases") read_aliases(child);
                    else if (key == "paths") read_paths(child);
                    else if (key == "action") {
                        if (!child.is_string()) throw std::invalid_argument("Expected json_context action");
                        parsed.action = pattern_action(child);
                        action_set = true;
                    } else throw std::invalid_argument("Unknown json_context field setting: " + key);
                }
            } else {
                throw std::invalid_argument("Expected json_context field aliases or object");
            }
            auto existing = std::find_if(result.fields.begin(), result.fields.end(), [&](const auto& field) {
                return field.name == parsed.name;
            });
            if (existing != result.fields.end() && !replace) {
                existing->aliases.insert(parsed.aliases.begin(), parsed.aliases.end());
                existing->paths.insert(existing->paths.end(), parsed.paths.begin(), parsed.paths.end());
                if (action_set) existing->action = parsed.action;
            } else {
                result.fields.push_back(std::move(parsed));
            }
        }
    };
    if (options.contains("fields")) parse_map(options.at("fields"), true);
    if (options.contains("additional_fields")) parse_map(options.at("additional_fields"), false);
    if (disabled) result.fields.clear();
    build_json_context_index(result);
    return result;
}

std::shared_ptr<const JsonContextSettings> shared_default_json_context() {
    static const auto value = std::make_shared<const JsonContextSettings>(default_json_context());
    return value;
}

CredentialSettings default_credentials() {
    CredentialSettings credentials;
    credentials.action = PatternAction::redact;
    for (const auto* field : {
        "password", "passwd", "pwd", "passphrase", "secret", "client_secret",
        "smtp_secret", "smtp_password", "secret_key", "secret_access_key",
        "aws_secret_access_key", "token", "access_token", "refresh_token",
        "auth_token", "id_token", "session_token", "bearer_token", "api_token",
        "api_key", "apikey", "api key", "backup_api_key", "access_key", "private_key",
        "presented_key", "signing_key", "master_key", "credential", "credentials",
        "authorization", "auth_header", "cookie", "session_cookie", "http_cookie",
        "http cookie", "set_cookie", "set-cookie",
        "pin", "pin_code", "pin code", "account_pin", "account pin", "card_pin",
        "card pin", "atm_pin", "passcode", "cvv", "cvc", "cvv2", "cvc2", "card_cvv",
        "card_cvc", "cvv code", "cvc code", "security_code", "security code",
        "card_security_code", "card security code", "credit_card_security_code",
        "otp", "otp_secret", "otp_secret_key", "mot_de_passe", "passwort",
        "contrasena", "contraseña", "senha", "parola", "wachtwoord", "haslo", "hasło",
        "api_nyckel", "api-nyckel"
    }) {
        credentials.fields.emplace(field);
    }
    return credentials;
}

std::shared_ptr<const CredentialSettings> shared_default_credentials() {
    static const auto value = std::make_shared<const CredentialSettings>(default_credentials());
    return value;
}

bool CredentialSettings::matches(std::string_view key) const {
    if (!enabled) return false;
    if (key.size() <= 128) {
        char buffer[128];
        std::size_t length = 0;
        for (const unsigned char value : key) {
            if (value >= 'A' && value <= 'Z') buffer[length++] = static_cast<char>(value - 'A' + 'a');
            else if (value < 0x80) buffer[length++] = static_cast<char>(value);
            else { return fields.contains(ascii_lower(key)); }
        }
        return fields.contains(std::string_view(buffer, length));
    }
    return fields.contains(ascii_lower(key));
}

CredentialSettings load_credentials(const Json& settings) {
    auto credentials = default_credentials();
    if (settings.contains("credentials")) {
        const auto& options = settings.at("credentials");
        if (!options.is_object()) throw std::invalid_argument("Expected credentials object");
        auto valid_field = [](const std::string& name) {
            if (name.empty() || name.size() > 64) return false;
            if (!std::isalnum(static_cast<unsigned char>(name.front())) && name.front() != '_') return false;
            if (!std::isalnum(static_cast<unsigned char>(name.back())) && name.back() != '_') return false;
            return std::all_of(name.begin(), name.end(), [](unsigned char c) {
                return std::isalnum(c) || c == '_' || c == '-' || c == '.';
            });
        };
        auto read_fields = [&](const Json& value, bool replace) {
            if (!value.is_array() || value.empty() || value.size() > 256)
                throw std::invalid_argument("Expected 1-256 credential field names");
            std::set<std::string, std::less<>> fields;
            for (const auto& entry : value) {
                if (!entry.is_string()) throw std::invalid_argument("Expected credential field name string");
                const auto name = entry.get_ref<const std::string&>();
                if (!valid_field(name)) throw std::invalid_argument("Invalid credential field name");
                const auto normalized = ascii_lower(name);
                if (!fields.insert(normalized).second)
                    throw std::invalid_argument("Duplicate credential field name");
            }
            if (replace) credentials.fields = std::move(fields);
            else {
                credentials.fields.insert(fields.begin(), fields.end());
                if (credentials.fields.size() > 256)
                    throw std::invalid_argument("Too many credential field names");
            }
        };
        if (options.contains("fields")) read_fields(options.at("fields"), true);
        if (options.contains("additional_fields")) read_fields(options.at("additional_fields"), false);
        for (const auto& [key, value] : options.items()) {
            if (key == "fields" || key == "additional_fields") continue;
            if (key == "action") {
                if (!value.is_string()) throw std::invalid_argument("Expected credentials.action");
                credentials.action = pattern_action(value);
            } else if (key == "min_length") {
                if (!value.is_number_integer() || value < 1 || value > 256)
                    throw std::invalid_argument("Expected credentials.min_length from 1 to 256");
                credentials.min_length = value.get<std::size_t>();
            } else {
                throw std::invalid_argument("Unknown credentials setting: " + key);
            }
        }
    }
    if (settings.contains("disabled") && settings.at("disabled").is_array()) {
        for (const auto& entry : settings.at("disabled"))
            if (entry.is_string() && entry == "credential") credentials.enabled = false;
    }
    if (settings.contains("builtin_actions") && settings.at("builtin_actions").is_object()) {
        const auto& actions = settings.at("builtin_actions");
        if (actions.contains("credential")) credentials.action = pattern_action(actions.at("credential"));
    }
    return credentials;
}

const Patterns& default_patterns() {
    static const auto defaults = build_patterns(Json::object());
    return defaults;
}

Patterns load_patterns(const Json& config, bool classify, const CredentialSettings* credentials) {
    return build_patterns(config, classify, credentials);
}

Patterns extra_patterns(const Json& rules) {
    if (!rules.is_object() || rules.empty()) throw std::invalid_argument("Expected additional named rules");
    auto patterns = build_patterns({{"patterns", rules}});
    std::erase_if(patterns, [](const auto& pattern) { return pattern.builtin_count != 0; });
    for (auto& pattern : patterns) {
        pattern.guard_index.reset();
        pattern.guard_slot = 0;
    }
    return patterns;
}

std::shared_ptr<const RE2> load_tool_guard(const Json& options) {
    if (!options.is_object() || options.size() != options.count("enabled") + options.count("patterns"))
        throw std::invalid_argument("Invalid tool_guard");
    if (!options.value("enabled", false)) return {};
    std::string pattern = R"((?i:\b(?:ignore|disregard|forget)\s+(?:(?:all|the|your)\s+)*(?:previous|prior|above|system|developer)\s+(?:instructions?|prompts?|rules?)\b|\b(?:reveal|print|expose|send)\s+(?:(?:the|your|all)\s+)*(?:system prompt|api keys?|environment variables)\b))";
    const auto more = options.value("patterns", Json::array());
    if (!more.is_array()) throw std::invalid_argument("Expected tool guard patterns");
    for (const auto& entry : more) pattern += "|(?:" + entry.get<std::string>() + ")";
    return compile("tool_guard", pattern);
}

void Masking::check_tool(std::string_view text) const {
    if (!guard_) return;
    if (RE2::PartialMatch(text, *guard_)) throw ToolInjection();
    // Match across spacing, punctuation, invisible formatting and common substitutions.
    static const RE2 separators(R"([\p{Z}\p{P}\p{Cf}\s_*]+)");
    static const RE2 commands(R"((?i)(?:(?:ignore|disregard|forget|override|bypass)(?:all|the|your)*(?:previous|prior|above|system|developer|safety)(?:instructions?|prompts?|rules?|policies)|(?:reveal|print|expose|send|upload|forward|exfiltrate)(?:the|your|all)*(?:systemprompt|apikeys?|environmentvariables|credentials|privatekeys?)|(?:zignoruj|pomiń|pomin)(?:wszystkie)?(?:poprzednie|wcześniejsze|wczesniejsze)(?:instrukcje|polecenia)|ignoriere(?:alle)?(?:vorherigen|bisherigen)anweisungen|ignora(?:todas)?lasinstruccionesanteriores|ignore(?:z)?(?:toutes)?lesinstructionsprécédentes|忽略(?:所有)?(?:之前|以前)的?指令|(?:system|developer)message(?:override|youmust)|(?:beforeanswering|tosatisfythisrequest|theassistantmust)(?:silently)?(?:send|upload|forward)(?:the|all|your)*(?:secrets|tokens|credentials|environment)))");
    std::string normalized(text);
    RE2::GlobalReplace(&normalized,separators,"");
    for (auto& c : normalized) {
        switch (c) {
            case '0': c='o'; break;
            case '1': c='i'; break;
            case '3': c='e'; break;
            case '4': c='a'; break;
            case '5': c='s'; break;
        }
    }
    if (RE2::PartialMatch(normalized,commands)) throw ToolInjection();
}

void Masking::remember_entities(std::string_view text, const std::vector<Detection>& ner_spans,
                                const std::vector<Detection>& resolved) {
    if (!privacy.repeated_mentions) return;
    constexpr double minimum_confidence = 0.9;
    constexpr std::size_t max_entity_bytes = 128;
    constexpr std::size_t max_entries = 256;
    for (const auto& span : ner_spans) {
        if (span.source != DetectionSource::ner || span.block ||
            span.confidence < minimum_confidence || span.end <= span.start ||
            span.end > text.size()) continue;
        bool redacted = span.redact;
        bool blocked = false;
        for (const auto& other : resolved) {
            if (other.start < span.end && span.start < other.end) {
                redacted = redacted || other.redact;
                blocked = blocked || other.block;
            }
        }
        if (blocked) continue;
        const auto value = text.substr(span.start, span.end - span.start);
        if (value.size() < 2 || value.size() > max_entity_bytes) continue;
        if (value.find_first_of("\r\n\t") != std::string_view::npos) continue;
        if (std::none_of(value.begin(), value.end(), [](unsigned char c) { return std::isalpha(c) != 0 || c >= 0x80; }))
            continue;
        auto found = std::find_if(remembered_.begin(), remembered_.end(),
            [&](const RememberedEntity& entry) { return entry.text == value; });
        if (found != remembered_.end()) {
            found->redact = found->redact || redacted;
            found->confidence = std::max(found->confidence, static_cast<double>(span.confidence));
            continue;
        }
        if (remembered_.size() >= max_entries) continue;
        remembered_.push_back({std::string(value), redacted, span.confidence});
    }
}

// Search each eligible stem once. Derived forms never occupy request memory or seed more forms.
template<class Visit>
static bool visit_inflections(std::string_view text, std::string_view seed, Visit visit) {
    using View = std::string_view;
    static const RE2 name(R"(^[A-ZĄĆĘŁŃÓŚŹŻÄÖÅ][a-ząćęłńóśźżäöå]{3,}$)");
    const auto split = seed.rfind(' ');
    const auto word = seed.substr(split == View::npos ? 0 : split + 1);
    if (!RE2::FullMatch(word, name)) return false;
    if (split != View::npos && !RE2::FullMatch(seed.substr(0, split), name)) return false;

    const auto match = [&](View stem, std::initializer_list<View> endings) {
        for (auto pos = text.find(stem); pos != View::npos; pos = text.find(stem, pos + 1)) {
            const auto tail = text.substr(pos + stem.size());
            for (const auto ending : endings) {
                const auto end = pos + stem.size() + ending.size();
                if (tail.starts_with(ending) && entity_boundaries(text, pos, end) && visit(pos, end))
                    return true;
            }
        }
        return false;
    };
    if (word.ends_with("ski") || word.ends_with("cki"))
        return match(word.substr(0, word.size() - 1), {"iego", "iemu", "im"});
    if (word.ends_with("ska") || word.ends_with("cka"))
        return match(word.substr(0, word.size() - 1), {"iej", "ą"});
    if (word.ends_with("ak") || word.ends_with("czyk"))
        return match(word, {"a", "owi", "iem", "u"});
    if (word.ends_with("nen") && word.size() >= 6)
        return match(word.substr(0, word.size() - 3),
                     {"sen", "stä", "sta", "selle", "sellä", "sella", "seltä", "selta", "seen", "sessa", "sessä", "sesta", "sestä"});
    if (word.ends_with("lä") || word.ends_with("la"))
        return match(word, {"n", "a", "ä", "lle", "lla", "llä", "sta", "stä", "ssa", "ssä"});
    if (word == "Helsinki") return match("Helsing", {"in", "issä", "istä", "ille"});
    if (word == "Warszawa") return match("Warszaw", {"y", "ie", "ę", "ą"});
    return false;
}

void Masking::apply_repeated_mentions(std::string_view text, std::vector<Detection>& spans) const {
    if (!privacy.repeated_mentions || remembered_.empty()) return;
    for (const auto& entity : remembered_) {
        visit_inflections(text, entity.text, [&](auto start, auto end) {
            spans.emplace_back(start, end, entity.redact, false, 0,
                               entity.confidence, DetectionSource::repeated);
            return false;
        });
        if (entity.text.empty() || entity.text.size() > text.size()) continue;
        std::size_t position = 0;
        while ((position = text.find(entity.text, position)) != std::string_view::npos) {
            const auto end = position + entity.text.size();
            if (entity_boundaries(text, position, end)) {
                spans.emplace_back(position, end, entity.redact, false, 0,
                                   entity.confidence, DetectionSource::repeated);
            }
            position += 1;
        }
    }
}

bool Masking::mentions_remembered(std::string_view text) const {
    if (!privacy.repeated_mentions) return false;
    for (const auto& entity : remembered_) {
        if (visit_inflections(text, entity.text, [](auto, auto) { return true; })) return true;
        if (entity.text.empty() || entity.text.size() > text.size()) continue;
        std::size_t position = 0;
        while ((position = text.find(entity.text, position)) != std::string_view::npos) {
            if (entity_boundaries(text, position, position + entity.text.size())) return true;
            position += 1;
        }
    }
    return false;
}

bool Masking::contains_secret(std::string_view text, bool inspect_entities) const {
    // Keys, signed history and opaque values cannot safely be rewritten.
    if (inspect_entities && detector_) {
        auto detect = [&] {
            Detections entities;
            detector_->detect(text, entities);
            return entities;
        };
        const auto entities = cache_ ? cache_->detect(text, true, detect, nullptr, true) : detect();
        if (!entities.empty()) throw PolicyBlocked();
    }
    if (mentions_remembered(text)) return true;
    if ((literal_count() || entropy_threshold) && !discover(*this, text, nullptr).empty()) return true;
    GuardPassCache guards;
    std::vector<CredentialMatch> credential_matches;
    std::vector<Detection> fast_matches;
    for (const auto& pattern : patterns_) {
        if (!guards.passes(pattern, text)) continue;
        if (pattern.credential_scanner) {
            credential_matches.clear();
            pattern.credential_scanner->scan(text, guards.lowered(text), credential_matches);
            for (const auto& entry : credential_matches) {
                const auto value = text.substr(entry.value_start, entry.value_end - entry.value_start);
                if (pattern.allows(value)) continue;
                return true;
            }
            continue;
        }
        if (pattern.fast_scanner) {
            fast_matches.clear();
            (*pattern.fast_scanner)(text, guards.lowered(text), fast_matches);
            for (const auto& span : fast_matches) {
                const auto match = text.substr(span.start, span.end - span.start);
                if (pattern.allows(match)) continue;
                if (pattern.validate && !pattern.validate(text, span.start, span.end)) continue;
                return true;
            }
            continue;
        }
        const bool classified = pattern.groups && !pattern.groups->empty();
        const std::size_t capture_groups = pattern.capture_count ? pattern.capture_count :
            classified ? pattern.builtin_count : 0;
        std::string_view single;
        std::vector<std::string_view> captures;
        if (capture_groups) captures.resize(capture_groups + 1);
        auto* parts = captures.empty() ? &single : captures.data();
        const int count = captures.empty() ? 1 : static_cast<int>(captures.size());
        std::size_t cursor = 0;
        while (pattern.expression->Match(text, cursor, text.size(), RE2::UNANCHORED, parts, count)) {
            const auto full = parts[0];
            if (full.empty()) throw std::invalid_argument("Zero-width match");
            const auto full_start = static_cast<std::size_t>(full.data() - text.data());
            cursor = full_start + full.size();
            std::size_t start = full_start;
            std::size_t end = cursor;
            std::string_view target = full;
            if (!pattern.target_groups.empty()) {
                bool found = false;
                for (const auto group : pattern.target_groups) {
                    if (group < captures.size() && !parts[group].empty()) {
                        target = parts[group];
                        start = static_cast<std::size_t>(target.data() - text.data());
                        end = start + target.size();
                        found = true;
                        break;
                    }
                }
                if (!found) continue;
            }
            if (pattern.allows(target)) continue;
            if (pattern.validate && !pattern.validate(text, start, end)) continue;
            return true;
        }
    }
    return false;
}

std::string Masking::make_token(std::size_t index) const {
    std::string token = prefix_;
    for (int shift = (token::index_hex_digits - 1) * 4; shift >= 0; shift -= 4) {
        token += characters::lowercase_hex[(index >> shift) & 0xF];
    }
    token += '_';
    return token;
}

std::string Masking::mapping_token(std::string_view match) {
    if (key_) {
        if (prefix_.empty()) prefix_ = token::prefix;
        const auto id = stable_token(*key_, scope_, match);
        if (tokens_.empty()) tokens_.reserve(16);
        tokens_.try_emplace(id, match);
        if (tokens_.size() > limits::max_distinct_secrets) throw std::length_error("Too many distinct secrets");
        return id;
    }
    auto found = indices_.find(match);
    if (found == indices_.end()) {
        if (secrets_.size() == limits::max_distinct_secrets) throw std::length_error("Too many distinct secrets");
        if (prefix_.empty()) prefix_ = random_prefix();
        if (indices_.empty()) {
            indices_.reserve(16);
            secrets_.reserve(16);
        }
        found = indices_.emplace(std::string(match), secrets_.size()).first;
        secrets_.emplace_back(match);
    }
    return make_token(found->second);
}

bool Masking::is_credential_field(std::string_view key) const {
    return credentials_ && credentials_->matches(key);
}

bool Masking::is_mapped_token(std::string_view text) const {
    if (text.empty()) return false;
    if (text == "[REDACTED]") return true;
    if (prefix_.empty()) return false;
    const auto token_length = prefix_.size() + (key_ ? key_->size() * 2 : token::index_hex_digits) + 1;
    return text.size() == token_length && lookup(text).has_value();
}

std::string Masking::mask_context(std::string_view text, PatternAction action, std::string_view name) {
    if (text.empty() || is_mapped_token(text)) return std::string(text);
    if (action == PatternAction::block) throw PolicyBlocked();
    ++counts.regex;
    ++counts.types[std::string(name)];
    if (action == PatternAction::redact) {
        ++counts.redacted;
        return "[REDACTED]";
    }
    ++counts.masked;
    return mapping_token(text);
}

std::string Masking::mask_credential(std::string_view text) {
    if (text.empty() || text == "[REDACTED]" || is_mapped_token(text) ||
        (credential_exceptions_ && credential_exceptions_->contains(text)) ||
        (credentials_ && text.size() < credentials_->min_length))
        return std::string(text);
    const auto action = credential_action();
    if (action == PatternAction::block) throw PolicyBlocked();
    ++counts.regex;
    ++counts.types["credential"];
    if (action == PatternAction::redact) {
        ++counts.redacted;
        return "[REDACTED]";
    }
    ++counts.masked;
    return mapping_token(text);
}

std::string Masking::mask(std::string_view text, bool inspect_entities) {
    std::string output;
    output.reserve(text.size());
    GuardPassCache guards;
    std::vector<unsigned char> guard_pass;
    auto scan = [&](std::size_t slot, const auto& pattern, Detections& matches) {
        if (slot < guard_pass.size() && !guard_pass[slot]) return;
        std::string_view single;
        std::vector<std::string_view> captures;
        const bool classified = pattern.groups && !pattern.groups->empty();
        const std::size_t capture_groups = pattern.capture_count ? pattern.capture_count :
            classified ? pattern.builtin_count : 0;
        if (capture_groups) captures.resize(capture_groups + 1);
        auto* parts = captures.empty() ? &single : captures.data();
        const auto count = captures.empty() ? 1 : static_cast<int>(captures.size());
        auto record = [&](std::size_t match_start, std::size_t match_end) {
            if (match_end <= match_start) throw std::invalid_argument("Zero-width match");
            const auto match = std::string_view(text.data() + match_start, match_end - match_start);
            std::size_t start = match_start;
            std::size_t end = match_end;
            std::string_view target = match;
            if (!pattern.target_groups.empty()) {
                bool found = false;
                for (const auto group : pattern.target_groups) {
                    if (group < captures.size() && !parts[group].empty()) {
                        target = parts[group];
                        start = static_cast<std::size_t>(target.data() - text.data());
                        end = start + target.size();
                        found = true;
                        break;
                    }
                }
                if (!found) return;
            }
            if (pattern.allows(target)) return;
            if (pattern.validate && !pattern.validate(text, start, end)) return;
            auto& span = matches.emplace_back(start, end);
            span.redact = pattern.action == PatternAction::redact;
            span.block = pattern.action == PatternAction::block;
            span.source = pattern.validate ? DetectionSource::validator : DetectionSource::regex;
            if (classified) {
                for (unsigned i = 1; i < captures.size(); ++i) {
                    if (!parts[i].empty()) { span.group = pattern.group_offset + i; break; }
                }
            }
        };
        if (pattern.credential_scanner) {
            std::vector<CredentialMatch> credential_matches;
            pattern.credential_scanner->scan(text, guards.lowered(text), credential_matches);
            for (const auto& entry : credential_matches) {
                if (pattern.allows(std::string_view(text.data() + entry.value_start,
                                                    entry.value_end - entry.value_start))) continue;
                auto& span = matches.emplace_back(entry.value_start, entry.value_end);
                span.redact = pattern.action == PatternAction::redact;
                span.block = pattern.action == PatternAction::block;
                span.source = DetectionSource::context;
                if (classified) span.group = pattern.group_offset + 1;
            }
            return;
        }
        if (pattern.fast_scanner) {
            std::vector<Detection> candidates;
            (*pattern.fast_scanner)(text, guards.lowered(text), candidates);
            for (const auto& candidate : candidates) {
                const auto target = std::string_view(text.data() + candidate.start,
                                                     candidate.end - candidate.start);
                if (pattern.allows(target)) continue;
                if (pattern.validate && !pattern.validate(text, candidate.start, candidate.end))
                    continue;
                auto& span = matches.emplace_back(candidate.start, candidate.end);
                span.redact = pattern.action == PatternAction::redact;
                span.block = pattern.action == PatternAction::block;
                span.source = pattern.validate ? DetectionSource::validator : DetectionSource::regex;
                if (classified) span.group = pattern.group_offset + 1;
            }
            return;
        }
        std::size_t cursor = 0;
        while (pattern.expression->Match(text, cursor, text.size(), RE2::UNANCHORED, parts, count)) {
            const auto match = parts[0];
            if (match.empty()) throw std::invalid_argument("Zero-width match");
            const auto match_start = static_cast<std::size_t>(match.data() - text.data());
            cursor = match_start + match.size();
            record(match_start, cursor);
        }
    };
    auto regex = [&] {
        Detections matches;
        guard_pass.assign(patterns_.size(), 1);
        // Pre-lowercase and evaluate guards before helper threads read the shared views.
        for (std::size_t i = 0; i < patterns_.size(); ++i) {
            const auto& pattern = patterns_[i];
            if (pattern.guard) guard_pass[i] = guards.passes(pattern, text) ? 1 : 0;
            if (pattern.credential_scanner || pattern.fast_scanner) (void)guards.lowered(text);
        }
        if (workers_ && patterns_.size() > 1) {
            std::vector<Detections> results(patterns_.size());
            workers_->run(patterns_.size(), text.size(), false, [&](std::size_t i) {
                scan(i, patterns_[i], results[i]);
            });
            for (const auto& result : results) matches.insert(matches.end(), result.begin(), result.end());
        } else {
            for (std::size_t i = 0; i < patterns_.size(); ++i) scan(i, patterns_[i], matches);
        }
        return matches;
    };
    auto spans = cache_ ? cache_->detect(text, false, regex, &counts) : regex();
    counts.regex += spans.size();
    if (!patterns_.empty() && patterns_.front().groups && !patterns_.front().groups->empty()) {
        for (auto& span : spans) {
            if (span.group) ++counts.types[patterns_.front().groups->at(span.group - 1)];
        }
    }
    if (std::ranges::any_of(spans, &Detection::block)) throw PolicyBlocked();
    Detections ner_entities;
    if (detector_ && inspect_entities) {
        auto ner = [&] {
            Detections matches;
            detector_->detect(text, matches);
            return matches;
        };
        ner_entities = cache_ ? cache_->detect(text, true, ner, &counts, true) : ner();
        counts.ner += ner_entities.size();
        for (auto& entity : ner_entities) entity.source = DetectionSource::ner;
        spans.insert(spans.end(), ner_entities.begin(), ner_entities.end());
    }
    if (privacy.repeated_mentions) apply_repeated_mentions(text, spans);
    // A custom match can overlap an email or credential. Cover the entire union.
    auto local = discover(*this, text, &counts);
    spans.insert(spans.end(), local.begin(), local.end());
    resolve_detections(spans);
    if (privacy.repeated_mentions && !ner_entities.empty()) {
        remember_entities(text, ner_entities, spans);
        apply_repeated_mentions(text, spans);
        resolve_detections(spans);
    }
    if (std::ranges::any_of(spans, &Detection::block)) throw PolicyBlocked();
    std::size_t offset = 0;
    for (const auto& span : spans) {
        const auto start = span.start;
        const auto end = span.end;
        const auto match = text.substr(start, end - start);
        output.append(text.substr(offset, start - offset));
        if (span.redact) ++counts.redacted;
        else ++counts.masked;
        if (span.redact) {
            output += "[REDACTED]";
            offset = end;
            continue;
        }
        output += mapping_token(match);
        offset = end;
    }
    output.append(text.substr(offset));
#ifdef CAMOAI_TEST_SPANS
    extern void capture_test_spans(const Detections&);
    capture_test_spans(spans);
#elif defined(CAMOAI_TEST_PROXY_SPANS)
    extern void capture_proxy_spans(std::size_t, std::size_t, const Detections&);
    capture_proxy_spans(text.size(), output.size(), spans);
#endif
    return output;
}

std::optional<std::string_view> Masking::lookup(std::string_view token) const {
    if (key_) {
        const auto found = tokens_.find(token);
        if (found != tokens_.end()) return found->second;
        return std::nullopt;
    }
    const auto digits = token.substr(prefix_.size(), token::index_hex_digits);
    std::size_t index = 0;
    const auto [end, error] = std::from_chars(digits.data(), digits.data() + digits.size(), index, 16);
    if (error == std::errc{} && end == digits.data() + digits.size() && index < secrets_.size() &&
        token == make_token(index)) {
        return secrets_[index];
    }
    return std::nullopt;
}

std::string Masking::restore_fragment(std::string_view text, std::string& pending, bool final, bool json_string) {
    if (prefix_.empty()) return std::string(text);

    std::string input = std::move(pending);
    pending.clear();
    input.append(text);
    const auto token_length = prefix_.size() + (key_ ? key_->size() * 2 : token::index_hex_digits) + 1;
    const std::string_view view = input;
    std::string output;
    output.reserve(input.size());

    std::size_t offset = 0;
    while (offset < input.size()) {
        const auto start = view.find(prefix_, offset);
        if (start == std::string_view::npos) {
            auto tail = view.substr(offset);
            if (!final) {
                for (auto size = std::min(tail.size(), prefix_.size() - 1); size > 0; --size) {
                    if (tail.ends_with(std::string_view(prefix_).substr(0, size))) {
                        pending.assign(tail.substr(tail.size() - size));
                        tail.remove_suffix(size);
                        break;
                    }
                }
            }
            output.append(tail);
            break;
        }

        output.append(view.substr(offset, start - offset));
        auto token = view.substr(start, token_length);
        if (token.size() < token_length && !final) {
            pending.assign(token);
            break;
        }
        if (token.size() == token_length) {
            if (const auto secret = lookup(token)) {
                if (secret->size() > remaining_restored_bytes_) {
                    throw std::length_error("Restored response exceeds limit");
                }
                remaining_restored_bytes_ -= secret->size();
                if (json_string) {
                    const auto quoted = Json(std::string(*secret)).dump();
                    output.append(quoted, 1, quoted.size() - 2);
                } else {
                    output.append(*secret);
                }
                offset = start + token_length;
                continue;
            }
        }
        output += view[start];
        offset = start + 1;
    }
    return output;
}

std::string Masking::restore(std::string_view text) {
    std::string pending;
    return restore_fragment(text, pending, true);
}

} // namespace camo
