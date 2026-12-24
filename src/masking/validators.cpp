// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "internal.hpp"

#include <arpa/inet.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <chrono>
#include <cstring>
#include <map>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace camo::detail {

namespace {

bool token_boundaries(std::string_view text, std::size_t start, std::size_t end) {
    if (start && (std::isalnum(static_cast<unsigned char>(text[start - 1])) || text[start - 1] == '_')) return false;
    if (end < text.size() && (std::isalnum(static_cast<unsigned char>(text[end])) || text[end] == '_')) return false;
    return true;
}

bool iso_country_code(std::string_view code) {
    static constexpr std::string_view codes =
        "ADAEAFAGAIALAMAOAQARASATAUAWAXAZBABBBDBEBFBGBHBIBJBLBMBNBOBQBRBSBTBVBWBYBZCA"
        "CCCDCFCGCHCICKCLCMCNCOCRCUCVCWCXCYCZDEDJDKDMDODZECEEEGEHERESETFIFJFKFMFOFRGA"
        "GBGDGEGFGGGHGIGLGMGNGPGQGRGSGTGUGWGYHKHMHNHRHTHUIDIEILIMINIOIQIRISITJEJMJOJP"
        "KEKGKHKIKMKNKPKRKWKYKZLALBLCLILKLRLSLTLULVLYMAMCMDMEMFMGMHMKMLMMMNMOMPMQMRMS"
        "MTMUMVMWMXMYMZNANCNENFNGNINLNONPNRNUNZOMPAPEPFPGPHPKPLPMPNPRPSPTPWPYQARERORS"
        "RURWSASBSCSDSESGSHSISJSKSLSMSNSOSRSSSTSVSXSYSZTCTDTFTGTHTJTKTLTMTNTOTRTTTVTW"
        "TZUAUGUMUSUYUZVAVCVEVGVIVNVUWFWSYEYTZAZMZW";
    for (std::size_t i = 0; i + 2 <= codes.size(); i += 2)
        if (codes.substr(i, 2) == code) return true;
    return false;
}

bool common_bic_word(std::string_view word) {
    // Common English words that can accidentally satisfy BIC syntax once the
    // country and location characters line up (for example ORDI-NA-RY).
    static const std::set<std::string_view> words{
        "actually", "activity", "adequate", "apparent", "argument", "arranged", "arrivals", "associated",
        "athletes", "attached", "bacteria", "barriers", "baseball", "bathroom", "benefits", "bulletin",
        "business", "campaign", "capacity", "channels", "colonial", "combined", "commerce", "compared",
        "concerns", "concrete", "conflict", "confused", "congress", "consider", "contains", "continue",
        "convince", "customer", "database", "declared", "definite", "delivery", "designer", "detailed",
        "diameter", "disagree", "disaster", "distinct", "division", "document", "dominant", "earliest",
        "economic", "educated", "electric", "elevator", "emerging", "emphasis", "enormous", "entirely",
        "equality", "estimate", "evaluate", "exercise", "facility", "families", "feedback", "finished",
        "football", "forecast", "formerly", "fragment", "glossary", "gradient", "graduate", "handling",
        "hospital", "hundreds", "illusion", "incident", "indicate", "indirect", "industry", "integral",
        "intimate", "involved", "language", "learning", "managers", "medicine", "messages", "movement",
        "notebook", "numerous", "occasion", "official", "operated", "operator", "opposite", "ordinary",
        "organize", "original", "outlined", "overcome", "overview", "patterns", "persuade", "platform",
        "prepared", "preserve", "proceeds", "progress", "projects", "properly", "property", "prospect",
        "provided", "provides", "provider", "province", "recovery", "released", "relevant", "removing",
        "required", "requires", "research", "revision", "softball", "somebody", "strength", "subjects",
        "supplier", "template", "training", "transact", "triangle", "ultimate", "universe", "weakness",
        "workshop", "yourself"
    };
    return words.contains(word);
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

} // namespace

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

bool all_digits(std::string_view value) {
    return !value.empty() && std::all_of(value.begin(), value.end(), [](unsigned char c) { return std::isdigit(c); });
}

bool validate_bearer_token(std::string_view text, std::size_t start, std::size_t end) {
    const auto token = text.substr(start, end - start);
    if (token.size() < 12) return false;
    if (token.size() >= 20) return true;
    return std::any_of(token.begin(), token.end(), [](unsigned char c) {
        return std::isdigit(c) || c == '.' || c == '_' || c == '~' || c == '+' ||
               c == '/' || c == '=' || c == '-';
    });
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

bool validate_mac_address(std::string_view text, std::size_t start, std::size_t end) {
    if (!token_boundaries(text, start, end)) return false;
    const auto raw = text.substr(start, end - start);
    char separator = 0;
    std::size_t width = 0;
    if (raw.size() == 17 && (raw[2] == ':' || raw[2] == '-')) {
        separator = raw[2];
        width = 2;
    } else if (raw.size() == 14 && raw[4] == '.') {
        separator = '.';
        width = 4;
    } else {
        return false;
    }
    for (std::size_t i = 0; i < raw.size(); ++i) {
        if ((i + 1) % (width + 1) == 0) {
            if (raw[i] != separator) return false;
        } else if (std::isxdigit(static_cast<unsigned char>(raw[i])) == 0) {
            return false;
        }
    }
    auto is_separator = [](char c) { return c == ':' || c == '-' || c == '.'; };
    auto is_hex = [](char c) { return std::isxdigit(static_cast<unsigned char>(c)) != 0; };
    auto is_word = [](char c) {
        return std::isalnum(static_cast<unsigned char>(c)) != 0 || c == '_';
    };
    // Reject a MAC-shaped slice embedded in a longer separated hex run,
    // including IPv6-style "::" and groups of any hex width.
    if (start && is_separator(text[start - 1])) {
        std::size_t pos = start;
        char previous = 0;
        while (pos > 0 && is_separator(text[pos - 1])) {
            const char current = text[pos - 1];
            if (previous == ':' && current == ':') return false;
            previous = current;
            --pos;
        }
        auto hex_start = pos;
        while (hex_start > 0 && is_hex(text[hex_start - 1])) --hex_start;
        if (hex_start < pos && (hex_start == 0 || !is_word(text[hex_start - 1]))) return false;
    }
    if (end < text.size() && is_separator(text[end])) {
        std::size_t pos = end;
        char previous = 0;
        while (pos < text.size() && is_separator(text[pos])) {
            const char current = text[pos];
            if (previous == ':' && current == ':') return false;
            previous = current;
            ++pos;
        }
        auto hex_end = pos;
        while (hex_end < text.size() && is_hex(text[hex_end])) ++hex_end;
        if (hex_end > pos && (hex_end == text.size() || !is_word(text[hex_end]))) return false;
    }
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

bool validate_bic_swift(std::string_view text, std::size_t start, std::size_t end) {
    if (!token_boundaries(text, start, end)) return false;
    const auto raw = text.substr(start, end - start);
    if (raw.size() != 8 && raw.size() != 11) return false;
    for (std::size_t i = 0; i < 6; ++i)
        if (!std::isalpha(static_cast<unsigned char>(raw[i]))) return false;
    for (std::size_t i = 6; i < raw.size(); ++i)
        if (!std::isalnum(static_cast<unsigned char>(raw[i]))) return false;
    char country[2] = {
        static_cast<char>(std::toupper(static_cast<unsigned char>(raw[4]))),
        static_cast<char>(std::toupper(static_cast<unsigned char>(raw[5])))
    };
    // Location and branch codes are alphanumeric; keep them permissive so
    // real-world codes with digits (for example HSBCGB2L) are accepted.
    if (!iso_country_code(std::string_view(country, 2))) return false;
    std::string lowered;
    lowered.reserve(raw.size());
    for (auto c : raw) lowered += static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return !common_bic_word(lowered);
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

} // namespace camo::detail
