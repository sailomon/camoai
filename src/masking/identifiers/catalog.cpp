// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "masking/identifiers/catalog.hpp"
#include "masking/identifiers/checksums.hpp"
#include "masking/identifiers/context.hpp"
#include "masking/identifiers/shapes.hpp"
#include "masking/masking.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <string>
#include <string_view>

namespace camo::detail::id {

namespace {

constexpr std::array<IbanCountry, 88> iban_countries{{
    {{'A', 'D'}, 24, "4!n4!n12!c"},
    {{'A', 'E'}, 23, "3!n16!n"},
    {{'A', 'L'}, 28, "8!n16!c"},
    {{'A', 'T'}, 20, "5!n11!n"},
    {{'A', 'Z'}, 28, "4!a20!c"},
    {{'B', 'A'}, 20, "3!n3!n8!n2!n"},
    {{'B', 'E'}, 16, "3!n7!n2!n"},
    {{'B', 'G'}, 22, "4!a4!n2!n8!c"},
    {{'B', 'H'}, 22, "4!a14!c"},
    {{'B', 'I'}, 27, "5!n5!n11!n2!n"},
    {{'B', 'R'}, 29, "8!n5!n10!n1!a1!c"},
    {{'B', 'Y'}, 28, "4!c4!n16!c"},
    {{'C', 'H'}, 21, "5!n12!c"},
    {{'C', 'R'}, 22, "4!n14!n"},
    {{'C', 'Y'}, 28, "3!n5!n16!c"},
    {{'C', 'Z'}, 24, "4!n6!n10!n"},
    {{'D', 'E'}, 22, "8!n10!n"},
    {{'D', 'J'}, 27, "5!n5!n11!n2!n"},
    {{'D', 'K'}, 18, "4!n9!n1!n"},
    {{'D', 'O'}, 28, "4!c20!n"},
    {{'E', 'E'}, 20, "2!n2!n11!n1!n"},
    {{'E', 'G'}, 29, "4!n4!n17!n"},
    {{'E', 'S'}, 24, "4!n4!n1!n1!n10!n"},
    {{'F', 'I'}, 18, "3!n11!n"},
    {{'F', 'K'}, 18, "2!a12!n"},
    {{'F', 'O'}, 18, "4!n9!n1!n"},
    {{'F', 'R'}, 27, "5!n5!n11!c2!n"},
    {{'G', 'B'}, 22, "4!a6!n8!n"},
    {{'G', 'E'}, 22, "2!a16!n"},
    {{'G', 'I'}, 23, "4!a15!c"},
    {{'G', 'L'}, 18, "4!n9!n1!n"},
    {{'G', 'R'}, 27, "3!n4!n16!c"},
    {{'G', 'T'}, 28, "4!c20!c"},
    {{'H', 'R'}, 21, "7!n10!n"},
    {{'H', 'U'}, 28, "3!n4!n1!n15!n1!n"},
    {{'I', 'E'}, 22, "4!a6!n8!n"},
    {{'I', 'L'}, 23, "3!n3!n13!n"},
    {{'I', 'Q'}, 23, "4!a3!n12!n"},
    {{'I', 'S'}, 26, "4!n2!n6!n10!n"},
    {{'I', 'T'}, 27, "1!a5!n5!n12!c"},
    {{'J', 'O'}, 30, "4!a4!n18!c"},
    {{'K', 'W'}, 30, "4!a22!c"},
    {{'K', 'Z'}, 20, "3!n13!c"},
    {{'L', 'B'}, 28, "4!n20!c"},
    {{'L', 'C'}, 32, "4!a24!c"},
    {{'L', 'I'}, 21, "5!n12!c"},
    {{'L', 'T'}, 20, "5!n11!n"},
    {{'L', 'U'}, 20, "3!n13!c"},
    {{'L', 'V'}, 21, "4!a13!c"},
    {{'L', 'Y'}, 25, "3!n3!n15!n"},
    {{'M', 'C'}, 27, "5!n5!n11!c2!n"},
    {{'M', 'D'}, 24, "2!c18!c"},
    {{'M', 'E'}, 22, "3!n13!n2!n"},
    {{'M', 'K'}, 19, "3!n10!c2!n"},
    {{'M', 'N'}, 20, "4!n12!n"},
    {{'M', 'R'}, 27, "5!n5!n11!n2!n"},
    {{'M', 'T'}, 31, "4!a5!n18!c"},
    {{'M', 'U'}, 30, "4!a2!n2!n12!n3!n3!a"},
    {{'N', 'I'}, 28, "4!a20!n"},
    {{'N', 'L'}, 18, "4!a10!n"},
    {{'N', 'O'}, 15, "4!n6!n1!n"},
    {{'O', 'M'}, 23, "3!n16!c"},
    {{'P', 'K'}, 24, "4!a16!c"},
    {{'P', 'L'}, 28, "8!n16!n"},
    {{'P', 'S'}, 29, "4!a21!c"},
    {{'P', 'T'}, 25, "4!n4!n11!n2!n"},
    {{'Q', 'A'}, 29, "4!a21!c"},
    {{'R', 'O'}, 24, "4!a16!c"},
    {{'R', 'S'}, 22, "3!n13!n2!n"},
    {{'S', 'A'}, 24, "2!n18!c"},
    {{'S', 'C'}, 31, "4!a2!n2!n16!n3!a"},
    {{'S', 'D'}, 18, "2!n12!n"},
    {{'S', 'E'}, 24, "3!n16!n1!n"},
    {{'S', 'I'}, 19, "5!n8!n2!n"},
    {{'S', 'K'}, 24, "4!n6!n10!n"},
    {{'S', 'M'}, 27, "1!a5!n5!n12!c"},
    {{'S', 'O'}, 23, "4!n3!n12!n"},
    {{'S', 'T'}, 25, "4!n4!n11!n2!n"},
    {{'S', 'V'}, 28, "4!a20!n"},
    {{'T', 'L'}, 23, "3!n14!n2!n"},
    {{'T', 'N'}, 24, "2!n3!n13!n2!n"},
    {{'T', 'R'}, 26, "5!n1!c16!c"},
    {{'U', 'A'}, 29, "6!n19!c"},
    {{'V', 'A'}, 22, "3!n15!n"},
    {{'V', 'G'}, 24, "4!a16!n"},
    {{'X', 'K'}, 20, "4!n10!n2!n"},
    {{'Y', 'E'}, 30, "4!a4!n18!c"},
}};

} // namespace

namespace {

bool is_leap(int year) {
    return year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
}

bool calendar_date(int year, int month, int day) {
    static constexpr int days[12] = {31,28,31,30,31,30,31,31,30,31,30,31};
    if (month < 1 || month > 12 || day < 1) return false;
    int limit = days[month - 1];
    if (month == 2 && is_leap(year)) limit = 29;
    return day <= limit;
}

int two_digits(std::string_view value, std::size_t offset) {
    return (value[offset] - '0') * 10 + (value[offset + 1] - '0');
}

int parse2(std::string_view value, std::size_t offset) {
    return (value[offset] - '0') * 10 + (value[offset + 1] - '0');
}

int parse3(std::string_view value, std::size_t offset) {
    return (value[offset] - '0') * 100 + (value[offset + 1] - '0') * 10 + (value[offset + 2] - '0');
}

int parse4(std::string_view value, std::size_t offset) {
    return (value[offset] - '0') * 1000 + (value[offset + 1] - '0') * 100 +
           (value[offset + 2] - '0') * 10 + (value[offset + 3] - '0');
}

bool spaced_nir(std::string_view raw) {
    if (raw.size() != 21) return false;
    static constexpr std::array<std::size_t, 7> widths{1, 2, 2, 2, 3, 3, 2};
    std::size_t pos = 0;
    for (std::size_t g = 0; g < widths.size(); ++g) {
        if (!all_digits(raw.substr(pos, widths[g]))) return false;
        pos += widths[g];
        if (g + 1 < widths.size()) {
            if (pos >= raw.size() || raw[pos] != ' ') return false;
            ++pos;
        }
    }
    return pos == raw.size();
}

bool spaced_siret(std::string_view raw) {
    // 3+3+3+5 or 3+3+3+3+2: accept standard SIRET grouping only.
    if (raw.size() != 17 && raw.size() != 18) return false;
    static constexpr std::array<std::size_t, 5> widths4{3, 3, 3, 3, 2};
    static constexpr std::array<std::size_t, 4> widths3{3, 3, 3, 5};
    auto matches = [&](const auto& widths) {
        std::size_t pos = 0;
        for (std::size_t g = 0; g < widths.size(); ++g) {
            if (!all_digits(raw.substr(pos, widths[g]))) return false;
            pos += widths[g];
            if (g + 1 < widths.size()) {
                if (pos >= raw.size() || raw[pos] != ' ') return false;
                ++pos;
            }
        }
        return pos == raw.size();
    };
    return raw.size() == 18 ? matches(widths4) : matches(widths3);
}

bool strip_separator(std::string_view raw, std::string& digits, std::string_view allowed) {
    digits.clear();
    digits.reserve(raw.size());
    for (char c : raw) {
        if ((c >= '0' && c <= '9')) {
            digits += c;
        } else if (allowed.find(c) == std::string_view::npos) {
            return false;
        }
    }
    return !digits.empty();
}

bool same_digit(std::string_view digits) {
    return std::all_of(digits.begin(), digits.end(), [&](char c) { return c == digits.front(); });
}

ValidationResult validate_de_steuer(std::string_view raw) {
    if (raw.size() != 11 || !all_digits(raw) || raw[0] == '0') return ValidationResult::reject();
    return de_steuer_id_checksum(raw) ? ValidationResult::accept() : ValidationResult::shape();
}

ValidationResult validate_de_ust(std::string_view raw) {
    if (raw.size() != 11) return ValidationResult::reject();
    if (ascii_upper(raw[0]) != 'D' || ascii_upper(raw[1]) != 'E') return ValidationResult::reject();
    const auto digits = raw.substr(2);
    if (!all_digits(digits) || digits[0] == '0') return ValidationResult::reject();
    return de_ust_idnr_checksum(digits) ? ValidationResult::accept() : ValidationResult::shape();
}

ValidationResult validate_fr_nir(std::string_view raw) {
    std::string digits;
    if (!strip_separator(raw, digits, " ")) return ValidationResult::reject();
    if (digits.size() != 15 || (raw.size() != digits.size() && raw.size() != 21))
        return ValidationResult::reject();
    if (raw.size() == 21 && !spaced_nir(raw)) return ValidationResult::reject();
    const char first = digits[0];
    if (first != '1' && first != '2' && first != '7' && first != '8') return ValidationResult::reject();
    const int month = two_digits(digits, 3);
    if (month < 1 || month > 12) return ValidationResult::reject();
    if (digits[5] == '0' && digits[6] == '0') return ValidationResult::reject();
    return fr_nir_checksum(digits) ? ValidationResult::accept() : ValidationResult::shape();
}

ValidationResult validate_fr_siren(std::string_view raw) {
    if (raw.size() != 9 || !all_digits(raw) || same_digit(raw)) return ValidationResult::reject();
    return siren_checksum(raw) ? ValidationResult::accept() : ValidationResult::shape();
}

ValidationResult validate_fr_siret(std::string_view raw) {
    if (raw.size() != 14 || !all_digits(raw)) {
        std::string digits;
        if (!strip_separator(raw, digits, " ") || digits.size() != 14) return ValidationResult::reject();
        if (!spaced_siret(raw)) return ValidationResult::reject();
        return siret_checksum(digits) ? ValidationResult::accept() : ValidationResult::shape();
    }
    if (same_digit(raw)) return ValidationResult::reject();
    return siret_checksum(raw) ? ValidationResult::accept() : ValidationResult::shape();
}

ValidationResult validate_es_dni(std::string_view raw) {
    auto upper = [](char c) { return ascii_upper(c); };
    if (raw.size() != 9) return ValidationResult::reject();
    const char last = upper(raw[8]);
    if (last < 'A' || last > 'Z') return ValidationResult::reject();
    const char first = upper(raw[0]);
    if (first == 'X' || first == 'Y' || first == 'Z') {
        const auto digits = raw.substr(1, 7);
        if (!all_digits(digits)) return ValidationResult::reject();
        return es_nie_letter(first, digits, last) ? ValidationResult::accept() : ValidationResult::shape();
    }
    const auto digits = raw.substr(0, 8);
    if (!all_digits(digits)) return ValidationResult::reject();
    return es_mod23_letter(digits, last) ? ValidationResult::accept() : ValidationResult::shape();
}

ValidationResult validate_it_codice_fiscale(std::string_view raw) {
    if (raw.size() != 16) return ValidationResult::reject();
    auto letter = [](char c) { return ascii_upper(c) >= 'A' && ascii_upper(c) <= 'Z'; };
    auto digit = [](char c) { return c >= '0' && c <= '9'; };
    for (std::size_t i = 0; i < 6; ++i) if (!letter(raw[i])) return ValidationResult::reject();
    for (std::size_t i = 6; i < 8; ++i) if (!digit(raw[i])) return ValidationResult::reject();
    if (!letter(raw[8])) return ValidationResult::reject();
    if (!digit(raw[9]) || !digit(raw[10])) return ValidationResult::reject();
    if (!letter(raw[11])) return ValidationResult::reject();
    for (std::size_t i = 12; i < 15; ++i) if (!digit(raw[i])) return ValidationResult::reject();
    if (!letter(raw[15])) return ValidationResult::reject();
    return it_codice_fiscale_checksum(raw) ? ValidationResult::accept() : ValidationResult::shape();
}

ValidationResult validate_it_partita_iva(std::string_view raw) {
    if (raw.size() != 11 || !all_digits(raw) || same_digit(raw)) return ValidationResult::reject();
    return it_partita_iva_checksum(raw) ? ValidationResult::accept() : ValidationResult::shape();
}

ValidationResult validate_nl_bsn(std::string_view raw) {
    if (raw.size() != 9 || !all_digits(raw)) return ValidationResult::reject();
    return nl_bsn_checksum(raw) ? ValidationResult::accept() : ValidationResult::shape();
}

ValidationResult validate_pt_nif(std::string_view raw) {
    if (raw.size() != 9 || !all_digits(raw)) return ValidationResult::reject();
    const char first = raw[0];
    if (first == '0' || first == '4') return ValidationResult::reject();
    return pt_nif_checksum(raw) ? ValidationResult::accept() : ValidationResult::shape();
}

ValidationResult validate_sv_personnummer(std::string_view raw) {
    std::string digits;
    if (!strip_separator(raw, digits, "-+")) return ValidationResult::reject();
    if (digits.size() != 10 && digits.size() != 12) return ValidationResult::reject();
    if (raw.size() == digits.size() + 1) {
        const auto pos = raw.size() - 5;
        if (raw[pos] != '-' && raw[pos] != '+') return ValidationResult::reject();
    } else if (raw.size() != digits.size()) {
        return ValidationResult::reject();
    }
    const std::size_t offset = digits.size() - 10;
    const int month = two_digits(digits, offset + 2);
    int day = two_digits(digits, offset + 4);
    if (day >= 61 && day <= 91) day -= 60;
    if (month < 1 || month > 12 || day < 1 || day > 31) return ValidationResult::reject();
    return sv_luhn_checksum(digits) ? ValidationResult::accept() : ValidationResult::shape();
}

ValidationResult validate_sv_organisationsnummer(std::string_view raw) {
    std::string digits;
    if (!strip_separator(raw, digits, "-")) return ValidationResult::reject();
    if (digits.size() != 10) return ValidationResult::reject();
    if (raw.size() == 11 && raw[6] != '-') return ValidationResult::reject();
    if (raw.size() != 10 && raw.size() != 11) return ValidationResult::reject();
    if (digits[0] == '0' || same_digit(digits)) return ValidationResult::reject();
    return luhn(digits) ? ValidationResult::accept() : ValidationResult::shape();
}

ValidationResult validate_uk_nino(std::string_view raw) {
    if (raw.size() != 9) return ValidationResult::reject();
    const char a = ascii_upper(raw[0]);
    const char b = ascii_upper(raw[1]);
    auto letter = [](char c) { return c >= 'A' && c <= 'Z'; };
    if (!letter(a) || !letter(b)) return ValidationResult::reject();
    for (std::size_t i = 2; i < 8; ++i) if (raw[i] < '0' || raw[i] > '9') return ValidationResult::reject();
    const char suffix = ascii_upper(raw[8]);
    if (suffix < 'A' || suffix > 'D') return ValidationResult::reject();
    static constexpr std::string_view forbidden_letters = "DFIQUV";
    if (forbidden_letters.find(a) != std::string_view::npos ||
        forbidden_letters.find(b) != std::string_view::npos) return ValidationResult::reject();
    const char pair[2] = {a, b};
    static constexpr std::array<std::string_view, 7> forbidden_pairs{
        "BG", "GB", "NK", "KN", "TN", "NT", "ZZ"};
    for (auto prefix : forbidden_pairs)
        if (prefix[0] == pair[0] && prefix[1] == pair[1]) return ValidationResult::reject();
    return ValidationResult::accept();
}

ValidationResult validate_uk_nhs(std::string_view raw) {
    std::string digits;
    for (char c : raw) {
        if (c == ' ') continue;
        if (c < '0' || c > '9') return ValidationResult::reject();
        digits += c;
    }
    if (digits.size() != 10) return ValidationResult::reject();
    if (raw.size() != 10 && raw.size() != 12) return ValidationResult::reject();
    if (raw.size() == 12 && (raw[3] != ' ' || raw[7] != ' ')) return ValidationResult::reject();
    return uk_nhs_checksum(digits) ? ValidationResult::accept() : ValidationResult::shape();
}

ValidationResult validate_uk_utr(std::string_view raw) {
    if (raw.size() != 10 || !all_digits(raw)) return ValidationResult::reject();
    return uk_utr_checksum(raw) ? ValidationResult::accept() : ValidationResult::shape();
}

ValidationResult validate_us_ssn(std::string_view raw) {
    std::string digits;
    if (!strip_separator(raw, digits, "-")) return ValidationResult::reject();
    if (digits.size() != 9) return ValidationResult::reject();
    if (raw.size() == 11 && (raw[3] != '-' || raw[6] != '-')) return ValidationResult::reject();
    if (raw.size() != 9 && raw.size() != 11) return ValidationResult::reject();
    const int area = parse3(digits, 0);
    const int group = parse2(digits, 3);
    const int serial = parse4(digits, 5);
    if (area == 0 || area == 666 || area >= 900 || group == 0 || serial == 0)
        return ValidationResult::reject();
    return ValidationResult::accept();
}

ValidationResult validate_us_ein(std::string_view raw) {
    std::string digits;
    if (!strip_separator(raw, digits, "-")) return ValidationResult::reject();
    if (digits.size() != 9) return ValidationResult::reject();
    if (raw.size() != 9 && raw.size() != 10) return ValidationResult::reject();
    if (raw.size() == 10 && raw[2] != '-') return ValidationResult::reject();
    return ValidationResult::accept();
}

ValidationResult validate_us_itin(std::string_view text, std::size_t start, std::size_t end) {
    const auto raw = text.substr(start, end - start);
    std::string digits;
    if (!strip_separator(raw, digits, "-")) return ValidationResult::reject();
    if (digits.size() != 9) return ValidationResult::reject();
    if (raw.size() == 11 && (raw[3] != '-' || raw[6] != '-')) return ValidationResult::reject();
    if (raw.size() != 9 && raw.size() != 11) return ValidationResult::reject();
    if (raw.size() == 9 && !context_precedes(text, start, ContextKind::itin))
        return ValidationResult::reject();
    if (digits[0] != '9' || digits[1] == '3' || digits[2] == '3') return ValidationResult::reject();
    if (digits[3] != '7' && digits[3] != '8') return ValidationResult::reject();
    return ValidationResult::accept();
}

ValidationResult validate_context_id(std::string_view text, std::size_t start, std::size_t end,
                                     ContextKind kind) {
    if (!context_precedes(text, start, kind)) return ValidationResult::reject();
    const auto raw = text.substr(start, end - start);
    if (raw.size() < 5 || raw.size() > 20) return ValidationResult::reject();
    bool has_digit = false;
    for (char c : raw) {
        if (c >= '0' && c <= '9') { has_digit = true; continue; }
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'))) return ValidationResult::reject();
    }
    return has_digit ? ValidationResult::accept() : ValidationResult::reject();
}

} // namespace

const IbanCountry* find_iban_country(std::string_view code) {
    if (code.size() != 2) return nullptr;
    const auto it = std::lower_bound(iban_countries.begin(), iban_countries.end(), code,
        [](const IbanCountry& entry, std::string_view value) {
            return std::string_view(entry.code, 2) < value;
        });
    if (it == iban_countries.end() || std::string_view(it->code, 2) != code) return nullptr;
    return &*it;
}

bool iban_bban_matches(std::string_view bban, std::string_view format) {
    std::size_t position = 0;
    std::size_t index = 0;
    while (index < format.size()) {
        std::size_t count = 0;
        while (index < format.size() && format[index] >= '0' && format[index] <= '9') {
            count = count * 10 + static_cast<std::size_t>(format[index] - '0');
            ++index;
        }
        if (count == 0) return false;
        if (index < format.size() && format[index] == '!') ++index;
        if (index >= format.size()) return false;
        const char kind = format[index++];
        if (position + count > bban.size()) return false;
        for (std::size_t i = 0; i < count; ++i) {
            const char c = bban[position + i];
            const bool digit = c >= '0' && c <= '9';
            const bool upper = c >= 'A' && c <= 'Z';
            if (kind == 'n' && !digit) return false;
            if (kind == 'a' && !upper) return false;
            if (kind == 'c' && !(digit || upper)) return false;
        }
        position += count;
    }
    return position == bban.size();
}

namespace {
ValidationResult validate_named(std::string_view name, std::string_view text,
                                std::size_t start, std::size_t end) {
    if (!token_bounds(text, start, end)) return ValidationResult::reject();
    const auto raw = text.substr(start, end - start);
    if (name == "de_steuer_id") return validate_de_steuer(raw);
    if (name == "de_ust_idnr") return validate_de_ust(raw);
    if (name == "fr_nir") return validate_fr_nir(raw);
    if (name == "fr_siren") return validate_fr_siren(raw);
    if (name == "fr_siret") return validate_fr_siret(raw);
    if (name == "es_dni") return validate_es_dni(raw);
    if (name == "it_codice_fiscale") return validate_it_codice_fiscale(raw);
    if (name == "it_partita_iva") return validate_it_partita_iva(raw);
    if (name == "nl_bsn") return validate_nl_bsn(raw);
    if (name == "pt_nif") return validate_pt_nif(raw);
    if (name == "sv_personnummer") return validate_sv_personnummer(raw);
    if (name == "sv_organisationsnummer") return validate_sv_organisationsnummer(raw);
    if (name == "uk_nino") return validate_uk_nino(raw);
    if (name == "uk_nhs") return validate_uk_nhs(raw);
    if (name == "uk_utr") return validate_uk_utr(raw);
    if (name == "us_ssn") return validate_us_ssn(raw);
    if (name == "us_ein") return validate_us_ein(raw);
    if (name == "us_itin") return validate_us_itin(text, start, end);
    if (name == "identity_card")
        return validate_context_id(text, start, end, ContextKind::identity_card);
    if (name == "driving_licence")
        return validate_context_id(text, start, end, ContextKind::driving_licence);
    return ValidationResult::reject();
}
} // namespace

ValidationResult validate_identifier(std::string_view name, std::string_view text,
                                     std::size_t start, std::size_t end) {
    return validate_named(name, text, start, end);
}

bool is_national_identifier(std::string_view name) {
    return name == "de_steuer_id" || name == "de_ust_idnr" || name == "fr_nir" ||
           name == "fr_siren" || name == "fr_siret" || name == "es_dni" ||
           name == "it_codice_fiscale" || name == "it_partita_iva" || name == "nl_bsn" ||
           name == "pt_nif" || name == "sv_personnummer" || name == "sv_organisationsnummer" ||
           name == "uk_nino" || name == "uk_nhs" || name == "uk_utr" || name == "us_ssn" ||
           name == "us_ein" || name == "us_itin" || name == "identity_card" ||
           name == "driving_licence";
}

} // namespace camo::detail::id
