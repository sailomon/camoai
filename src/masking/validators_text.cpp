// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "internal.hpp"

#include <algorithm>
#include <cctype>
#include <cstddef>
#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace camo::detail {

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
        // A numbered clause or record can precede a locality in legal text.
        static const std::set<std::string, std::less<>> references{
            "article", "art", "section", "paragraph", "chapter", "case", "invoice",
            "order", "version", "wersja", "numer", "punkt", "paragraf", "ustęp", "artykuł"
        };
        if (references.contains(lowercase(raw.substr(0, raw.find_first_of(" \t"))))) return false;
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
        // Unprefixed Polish calendar streets also start with a number. A year
        // after the month signals a date even if a postal locality follows.
        if (words.size() == 2 && words.back().size() == 4 && all_digits(words.back())) {
            const auto year = parse_digits(words.back());
            if (year >= 1800 && year <= 2100) return false;
        }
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
    // RE2's ASCII word boundary skips the initial letter of Żurawia. Match
    // named components directly and stop before trailing sentence text.
    const std::string name = R"REG((?-i:[A-ZĄĆĘŁŃÓŚŹŻÅÄÖ])[A-ZĄĆĘŁŃÓŚŹŻÅÄÖ'-]*)REG";
    const std::string separator = R"REG([ \t]*(?:,|\r?\n)[ \t]*)REG";
    // A leading day belongs to the street only when followed by a Polish month.
    const std::string calendar_street =
        R"REG(\b(?:[1-9]|[12]\d|3[01])[ \t]+(?:Stycznia|Lutego|Marca|Kwietnia|Maja|Czerwca|Lipca|Sierpnia|Września|Października|Listopada|Grudnia))REG";
    const std::string polish =
        R"REG((?:(?:ul\.|ulica|al\.|aleja|os\.|plac|pl\.)[ \t]*)?)REG"
        "(?:" + calendar_street + "|" + name + "(?:[ \\t]+" + name + "){0,3})" +
        R"REG([ \t]+\d{1,4}[A-Z]?(?:[/\\]\d{1,4}[A-Z]?|(?:[ \t]+|[ \t]*(?:,|\r?\n)[ \t]*)(?:m\.|lok\.?)[ \t]*\d{1,4}[A-Z]?)?)REG" +
        separator + R"REG((?:PL-)?\d{2}-\d{3}[ \t]+)REG" + name + "(?:[ \\t]+" + name + "){0,2}";
    const std::string finnish =
        R"REG([A-ZÅÄÖ][A-ZÅÄÖ'.-]*(?:katu|tie|kuja|polku|ranta|kaari|väylä|raitti|tori|puisto|aukio|gatan|vägen)[ \t]+\d{1,4}(?:-\d{1,4})?(?:[ \t]*[A-Z](?:[ \t]*\d{1,4})?)?)REG" +
        separator + R"REG((?:FI-)?\d{5}[ \t]+)REG" + name;
    // Require a street designator as well as a house number and postal locality.
    // Keep proper names capitalized inside the case-insensitive outer expression.
    const std::string proper = R"REG((?-i:\p{Lu})[\p{L}'’-]*)REG";
    const std::string connector = R"REG((?:(?:de|del|la|las|los|di|della|dei|am|an|der|im)[ \t]+)*)REG";
    const std::string locality = proper + "(?:[ \\t]+" + connector + proper + "){0,2}";
    const std::string german = proper + R"REG([ \t]*(?:straße|strasse|str\.|weg|platz|allee|gasse|ring))REG";
    const std::string spanish_italian =
        R"REG(\b(?:Calle|Avenida|Plaza|Paseo|Via|Viale|Piazza|Corso)[ \t]+)REG" + connector + locality;
    const std::string european = "(?:" + german + "|" + spanish_italian + ")" +
        R"REG(,?[ \t]+\d{1,4}[A-Z]?)REG" + separator + R"REG((?:(?:DE|ES|IT)-)?\d{5}[ \t]+)REG" + locality;
    return "(?i:(?:" + english + "|" + polish + "|" + finnish + "|" + european + "))";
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
