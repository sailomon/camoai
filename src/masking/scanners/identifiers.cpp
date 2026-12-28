// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "../internal.hpp"
#include "masking/identifiers/context.hpp"
#include "masking/identifiers/shapes.hpp"

#include <cstddef>
#include <memory>
#include <string_view>
#include <vector>

namespace camo::detail {

using namespace id;

namespace {

bool ascii_digit(char c) { return c >= '0' && c <= '9'; }
bool ascii_alpha(char c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}

void emit_digit_length(std::string_view text, std::vector<Detection>& out,
                       std::size_t length) {
    for_each_digit_run(text, [&](std::size_t start, std::size_t end) {
        if (end - start == length && token_bounds(text, start, end))
            out.emplace_back(start, end);
    });
}

void emit_grouped_or_compact(std::string_view text, std::vector<Detection>& out,
                             std::size_t spaces, std::size_t digits) {
    for_each_grouped_digit_run(text, ' ', digits, digits, [&](std::size_t start, std::size_t end) {
        std::size_t count = 0;
        for (auto i = start; i < end; ++i)
            if (text[i] == ' ') ++count;
        if (count == spaces && token_bounds(text, start, end)) out.emplace_back(start, end);
    });
}

} // namespace

std::shared_ptr<const Pattern::FastScanner> fast_scanner_identifier(std::string_view name) {
    if (name == "de_steuer_id")
        return make_fast_scanner([](std::string_view text, std::string_view, std::vector<Detection>& out) {
            emit_digit_length(text, out, 11);
        });
    if (name == "de_ust_idnr")
        return make_fast_scanner([](std::string_view text, std::string_view, std::vector<Detection>& out) {
            for (std::size_t i = 0; i + 11 <= text.size(); ++i) {
                if ((text[i] != 'D' && text[i] != 'd') ||
                    (text[i + 1] != 'E' && text[i + 1] != 'e') ||
                    (i > 0 && word_char(static_cast<unsigned char>(text[i - 1])))) continue;
                if (!id::digits_at(text, i + 2, 9) ||
                    (i + 11 < text.size() && word_char(static_cast<unsigned char>(text[i + 11])))) continue;
                out.emplace_back(i, i + 11);
                i += 10;
            }
        });
    if (name == "fr_nir")
        return make_fast_scanner([](std::string_view text, std::string_view, std::vector<Detection>& out) {
            emit_digit_length(text, out, 15);
            emit_grouped_or_compact(text, out, 6, 15);
        });
    if (name == "fr_siren")
        return make_fast_scanner([](std::string_view text, std::string_view, std::vector<Detection>& out) {
            emit_digit_length(text, out, 9);
        });
    if (name == "fr_siret")
        return make_fast_scanner([](std::string_view text, std::string_view, std::vector<Detection>& out) {
            emit_digit_length(text, out, 14);
            emit_grouped_or_compact(text, out, 3, 14);
            emit_grouped_or_compact(text, out, 4, 14);
        });
    if (name == "es_dni")
        return make_fast_scanner([](std::string_view text, std::string_view, std::vector<Detection>& out) {
            for_each_alnum_run(text, [&](std::size_t start, std::size_t end) {
                if (end - start != 9 || !token_bounds(text, start, end)) return;
                if (!ascii_alpha(text[end - 1])) return;
                const char first = text[start];
                if (ascii_alpha(first)) {
                    if (!ascii_digit(text[start + 1])) return;
                }
                auto before = start;
                while (before > 0 && (text[before - 1] == ' ' || text[before - 1] == '\t')) --before;
                const auto word_end = before;
                while (before > 0 && ascii_alpha(text[before - 1])) --before;
                if (word_end - before == 3) {
                    const char a = static_cast<char>(text[before] | 32);
                    const char b = static_cast<char>(text[before + 1] | 32);
                    const char c = static_cast<char>(text[before + 2] | 32);
                    if (a == 'e' && b == 'i' && c == 'n') return;
                }
                out.emplace_back(start, end);
            });
        });
    if (name == "it_codice_fiscale")
        return make_fast_scanner([](std::string_view text, std::string_view, std::vector<Detection>& out) {
            for_each_alnum_run(text, [&](std::size_t start, std::size_t end) {
                if (end - start == 16 && token_bounds(text, start, end))
                    out.emplace_back(start, end);
            });
        });
    if (name == "it_partita_iva")
        return make_fast_scanner([](std::string_view text, std::string_view, std::vector<Detection>& out) {
            emit_digit_length(text, out, 11);
        });
    if (name == "nl_bsn")
        return make_fast_scanner([](std::string_view text, std::string_view, std::vector<Detection>& out) {
            emit_digit_length(text, out, 9);
        });
    if (name == "pt_nif")
        return make_fast_scanner([](std::string_view text, std::string_view, std::vector<Detection>& out) {
            emit_digit_length(text, out, 9);
        });
    if (name == "sv_personnummer")
        return make_fast_scanner([](std::string_view text, std::string_view, std::vector<Detection>& out) {
            for_each_digit_run(text, [&](std::size_t start, std::size_t end) {
                const auto size = end - start;
                if (size == 10 || size == 12) {
                    if (token_bounds(text, start, end)) out.emplace_back(start, end);
                    return;
                }
                if (size != 6 && size != 8) return;
                if (start > 0 && word_char(static_cast<unsigned char>(text[start - 1]))) return;
                if (end >= text.size() || (text[end] != '-' && text[end] != '+')) return;
                if (!id::digits_at(text, end + 1, 4)) return;
                const auto finish = end + 5;
                if (finish < text.size() && word_char(static_cast<unsigned char>(text[finish]))) return;
                out.emplace_back(start, finish);
            });
        });
    if (name == "sv_organisationsnummer")
        return make_fast_scanner([](std::string_view text, std::string_view, std::vector<Detection>& out) {
            for_each_digit_run(text, [&](std::size_t start, std::size_t end) {
                const auto size = end - start;
                if (size == 10) {
                    if (token_bounds(text, start, end)) out.emplace_back(start, end);
                    return;
                }
                if (size != 6) return;
                if (start > 0 && word_char(static_cast<unsigned char>(text[start - 1]))) return;
                if (end >= text.size() || text[end] != '-' || !id::digits_at(text, end + 1, 4)) return;
                const auto finish = end + 5;
                if (finish < text.size() && word_char(static_cast<unsigned char>(text[finish]))) return;
                out.emplace_back(start, finish);
            });
        });
    if (name == "uk_nino")
        return make_fast_scanner([](std::string_view text, std::string_view, std::vector<Detection>& out) {
            for_each_alnum_run(text, [&](std::size_t start, std::size_t end) {
                const auto size = end - start;
                if (size != 9 || !token_bounds(text, start, end)) return;
                if (!ascii_alpha(text[start]) || !ascii_alpha(text[start + 1])) return;
                for (std::size_t i = 2; i < 8; ++i)
                    if (!ascii_digit(text[start + i])) return;
                if (!ascii_alpha(text[start + 8])) return;
                out.emplace_back(start, end);
            });
        });
    if (name == "uk_nhs")
        return make_fast_scanner([](std::string_view text, std::string_view, std::vector<Detection>& out) {
            for_each_grouped_digit_run(text, ' ', 10, 10, [&](std::size_t start, std::size_t end) {
                if (end - start == 12 && text[start + 3] == ' ' && text[start + 7] == ' ' &&
                    token_bounds(text, start, end))
                    out.emplace_back(start, end);
            });
            for_each_digit_run(text, [&](std::size_t start, std::size_t end) {
                if (end - start != 10 || !token_bounds(text, start, end)) return;
                auto before = start;
                while (before > 0 && (text[before - 1] == ' ' || text[before - 1] == '\t')) --before;
                const auto word_end = before;
                while (before > 0 && ascii_alpha(text[before - 1])) --before;
                if (word_end - before != 3) return;
                const char a = static_cast<char>(text[before] | 32);
                const char b = static_cast<char>(text[before + 1] | 32);
                const char c = static_cast<char>(text[before + 2] | 32);
                if (a == 'n' && b == 'h' && c == 's') out.emplace_back(start, end);
            });
        });
    if (name == "uk_utr")
        return make_fast_scanner([](std::string_view text, std::string_view, std::vector<Detection>& out) {
            emit_digit_length(text, out, 10);
        });
    if (name == "us_ein")
        return make_fast_scanner([](std::string_view text, std::string_view, std::vector<Detection>& out) {
            for_each_digit_run(text, [&](std::size_t start, std::size_t end) {
                if (end - start != 2 || start > 0 && word_char(static_cast<unsigned char>(text[start - 1]))) return;
                if (end >= text.size() || text[end] != '-' || !id::digits_at(text, end + 1, 7)) return;
                const auto finish = end + 8;
                if (finish < text.size() && word_char(static_cast<unsigned char>(text[finish]))) return;
                out.emplace_back(start, finish);
            });
        });
    if (name == "us_itin")
        return make_fast_scanner([](std::string_view text, std::string_view, std::vector<Detection>& out) {
            for_each_digit_run(text, [&](std::size_t start, std::size_t end) {
                const auto size = end - start;
                if (size == 9) {
                    if (token_bounds(text, start, end) &&
                        context_precedes(text, start, id::ContextKind::itin))
                        out.emplace_back(start, end);
                    return;
                }
                if (size != 3) return;
                if (start > 0 && word_char(static_cast<unsigned char>(text[start - 1]))) return;
                if (end >= text.size() || text[end] != '-' || !id::digits_at(text, end + 1, 2)) return;
                if (end + 3 >= text.size() || text[end + 3] != '-' || !id::digits_at(text, end + 4, 4)) return;
                const auto finish = end + 8;
                if (finish < text.size() && word_char(static_cast<unsigned char>(text[finish]))) return;
                out.emplace_back(start, finish);
            });
        });
    if (name == "identity_card" || name == "driving_licence") {
        const auto kind = name == "identity_card" ? id::ContextKind::identity_card
                                                   : id::ContextKind::driving_licence;
        return make_fast_scanner([kind](std::string_view text, std::string_view, std::vector<Detection>& out) {
            for_each_alnum_run(text, [&](std::size_t start, std::size_t end) {
                const auto size = end - start;
                if (size < 5 || size > 20 || !token_bounds(text, start, end)) return;
                bool digit = false;
                for (auto i = start; i < end; ++i)
                    if (text[i] >= '0' && text[i] <= '9') { digit = true; break; }
                if (!digit || !id::context_precedes(text, start, kind)) return;
                out.emplace_back(start, end);
            });
        });
    }
    return nullptr;
}

} // namespace camo::detail