// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "internal.hpp"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

namespace camo::detail {

bool validate_calendar_date(std::string_view text, std::size_t start, std::size_t end) {
    auto word = [](unsigned char c) { return std::isalnum(c) != 0 || c == '_'; };
    if (start > 0 && word(static_cast<unsigned char>(text[start - 1]))) return false;
    if (end < text.size()) {
        const auto next = static_cast<unsigned char>(text[end]);
        if (next == '_' || std::isdigit(next) != 0) return false;
        if (std::isalpha(next) != 0 &&
            !((next == 'r' || next == 'R') && end + 1 < text.size() && text[end + 1] == '.'))
            return false;
    }
    const auto today = std::chrono::year_month_day{
        std::chrono::floor<std::chrono::days>(std::chrono::system_clock::now())};
    const int this_year = static_cast<int>(today.year());
    const int this_month = static_cast<int>(static_cast<unsigned>(today.month()));
    const int this_day = static_cast<int>(static_cast<unsigned>(today.day()));
    const auto raw = text.substr(start, end - start);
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
    int year = -1, month = -1, day = -1;
    if (parts[0].size() == 4 && parts[1].size() <= 2 && parts[2].size() <= 2) {
        year = parse_digits(parts[0]);
        month = parse_digits(parts[1]);
        day = parse_digits(parts[2]);
    } else if ((parts[0].size() == 1 || parts[0].size() == 2) &&
               (parts[1].size() == 1 || parts[1].size() == 2) &&
               (parts[2].size() >= 2 && parts[2].size() <= 4)) {
        const int first = parse_digits(parts[0]);
        const int second = parse_digits(parts[1]);
        year = parse_digits(parts[2]);
        if (parts[2].size() == 2) year += (2000 + year <= this_year ? 2000 : 1900);
        if (valid_calendar_date(year, second, first)) {
            day = first; month = second;
        } else if (valid_calendar_date(year, first, second)) {
            day = second; month = first;
        } else return false;
    } else return false;
    if (year < 1900 || year > this_year || !valid_calendar_date(year, month, day)) return false;
    if (year == this_year && (month > this_month || (month == this_month && day > this_day))) return false;
    return true;
}

bool validate_azure_ad_secret(std::string_view text, std::size_t start, std::size_t end) {
    auto token = [](unsigned char c) {
        return std::isalnum(c) != 0 || c == '_' || c == '~' || c == '.' || c == '-';
    };
    if (start > 0 && token(static_cast<unsigned char>(text[start - 1]))) return false;
    if (end == text.size()) return true;
    const auto next = static_cast<unsigned char>(text[end]);
    if (!token(next)) return true;
    // Sentence punctuation may follow a maximum-length secret, but only when it
    // is not the start of a longer token continuation (for example ".extra").
    if (next == '.') {
        if (end + 1 == text.size()) return true;
        const auto after = static_cast<unsigned char>(text[end + 1]);
        return std::isspace(after) != 0 || after == '"' || after == '\'' ||
               after == ')' || after == ']' || after == '}';
    }
    return false;
}

bool validate_docker_token(std::string_view text, std::size_t start, std::size_t end) {
    auto token = [](unsigned char c) {
        return std::isalnum(c) != 0 || c == '_' || c == '-';
    };
    return (start == 0 || !token(static_cast<unsigned char>(text[start - 1]))) &&
           (end == text.size() || !token(static_cast<unsigned char>(text[end])));
}

std::string calendar_date_expression() {
    return R"(\b(?i:(?:\d{4}[-/.]\d{1,2}[-/.]\d{1,2}|\d{1,2}[-/.]\d{1,2}[-/.]\d{2,4})))";
}

} // namespace camo::detail
