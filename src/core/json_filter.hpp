// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include "core/json.hpp"

#include <charconv>
#include <cmath>
#include <cstdlib>
#include <map>
#include <string>
#include <string_view>
#include <vector>

namespace camo::json_filter {

inline const camo::Json* lookup(const camo::Json& value, std::string_view path) {
    const camo::Json* current = &value;
    std::size_t offset = 0;
    while (offset <= path.size()) {
        const auto dot = path.find('.', offset);
        const auto length = dot == std::string_view::npos ? path.size() - offset : dot - offset;
        if (length == 0 || !current->is_object()) return nullptr;
        const auto it = current->find(std::string(path.substr(offset, length)));
        if (it == current->end()) return nullptr;
        current = &*it;
        if (dot == std::string_view::npos) break;
        offset = dot + 1;
    }
    return current;
}

inline bool matches_value(const camo::Json& value, std::string_view expected) {
    if (value.is_null()) return expected == "null";
    if (value.is_string()) return value.get_ref<const std::string&>() == expected;
    if (value.is_boolean()) return expected == (value.get<bool>() ? "true" : "false");
    if (value.is_number_unsigned()) {
        std::uint64_t parsed{};
        const auto* begin = expected.data();
        const auto* end = begin + expected.size();
        const auto result = std::from_chars(begin, end, parsed);
        return result.ec == std::errc{} && result.ptr == end && parsed == value.get<std::uint64_t>();
    }
    if (value.is_number_integer()) {
        std::int64_t parsed{};
        const auto* begin = expected.data();
        const auto* end = begin + expected.size();
        const auto result = std::from_chars(begin, end, parsed);
        return result.ec == std::errc{} && result.ptr == end && parsed == value.get<std::int64_t>();
    }
    if (value.is_number_float()) {
        std::string text(expected);
        char* end = nullptr;
        const double parsed = std::strtod(text.c_str(), &end);
        return end && *end == '\0' && std::isfinite(parsed) && parsed == value.get<double>();
    }
    if (value.is_array()) {
        for (const auto& element : value)
            if (matches_value(element, expected)) return true;
    }
    return false;
}

inline bool matches(const camo::Json& value,
                    const std::map<std::string, std::vector<std::string>>& filters) {
    for (const auto& [field, values] : filters) {
        const auto* selected = lookup(value, field);
        if (!selected) return false;
        bool matched = false;
        for (const auto& expected : values) {
            if (matches_value(*selected, expected)) {
                matched = true;
                break;
            }
        }
        if (!matched) return false;
    }
    return true;
}

} // namespace camo::json_filter
