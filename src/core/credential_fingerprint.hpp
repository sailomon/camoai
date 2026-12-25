// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include "core/pseudonyms.hpp"

#include <array>
#include <optional>
#include <random>
#include <string>
#include <string_view>

namespace camo {

namespace detail {

inline const PseudonymKey& ephemeral_gateway_key() {
    static const PseudonymKey key = [] {
        PseudonymKey generated{};
        std::random_device random;
        for (auto& byte : generated) byte = static_cast<unsigned char>(random());
        return generated;
    }();
    return key;
}

} // namespace detail

inline std::string gateway_credential_fingerprint(std::string_view value,
                                                  const std::optional<PseudonymKey>& key = std::nullopt) {
    if (value.empty()) return {};
    std::string data = "CamoAI/gateway-credential/v1/";
    data.append(value);
    const auto digest = keyed_digest(key ? *key : detail::ephemeral_gateway_key(), data);
    static constexpr char hex[] = "0123456789abcdef";
    std::string result;
    result.reserve(digest.size() * 2);
    for (const auto byte : digest) {
        result.push_back(hex[byte >> 4]);
        result.push_back(hex[byte & 15]);
    }
    return result;
}

} // namespace camo
