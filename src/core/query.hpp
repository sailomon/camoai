// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cstddef>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace camo {

inline int query_hex_digit(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

inline std::string decode_query(std::string_view value) {
    std::string decoded;
    decoded.reserve(value.size());
    for (std::size_t i = 0; i < value.size(); ++i) {
        if (value[i] != '%') {
            decoded.push_back(value[i]);
            continue;
        }
        if (i + 2 >= value.size()) throw std::invalid_argument("Invalid filter");
        const int high = query_hex_digit(value[i + 1]);
        const int low = query_hex_digit(value[i + 2]);
        if (high < 0 || low < 0) throw std::invalid_argument("Invalid filter");
        decoded.push_back(static_cast<char>((high << 4) | low));
        i += 2;
    }
    return decoded;
}

inline bool valid_filter_field(std::string_view key) {
    if (key.empty() || key.size() > 64) return false;
    auto alnum = [](char c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'); };
    if (!((key[0] >= 'a' && key[0] <= 'z') || (key[0] >= 'A' && key[0] <= 'Z') || key[0] == '_')) return false;
    for (char c : key)
        if (!alnum(c) && c != '_' && c != '.' && c != '-') return false;
    return true;
}

inline void add_facet(nlohmann::json& facets, const std::string& field, const std::string& value) {
    if (value.empty() || value.size() > 160) return;
    auto& list = facets[field];
    if (!list.is_array()) list = nlohmann::json::array();
    constexpr std::size_t max_values = 100;
    for (const auto& existing : list)
        if (existing.is_string() && existing.get_ref<const std::string&>() == value) return;
    if (list.size() < max_values) list.push_back(value);
}

inline void collect_facets(const nlohmann::json& value, nlohmann::json& facets,
                           std::string_view prefix = {}, unsigned depth = 0) {
    if (value.is_object()) {
        if (depth >= 3 || facets.size() >= 200) return;
        for (auto it = value.begin(); it != value.end(); ++it) {
            std::string field = prefix.empty() ? it.key() : std::string(prefix) + "." + it.key();
            collect_facets(*it, facets, field, depth + 1);
        }
        return;
    }
    if (prefix.empty()) return;
    if (value.is_array()) {
        for (const auto& element : value)
            if (element.is_primitive()) collect_facets(element, facets, prefix, depth);
        return;
    }
    if (value.is_string()) add_facet(facets, std::string(prefix), value.get_ref<const std::string&>());
    else if (value.is_boolean()) add_facet(facets, std::string(prefix), value.get<bool>() ? "true" : "false");
    else if (value.is_number()) add_facet(facets, std::string(prefix), value.dump());
}

} // namespace camo
