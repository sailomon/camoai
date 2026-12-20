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

} // namespace camo::detail
