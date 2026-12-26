// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "core/pseudonyms.hpp"
#include "core/constants.hpp"

#include <charconv>
#include <stdexcept>

#ifdef __APPLE__
#include <CommonCrypto/CommonHMAC.h>
#else
#include <openssl/hmac.h>
#endif

namespace camo {

PseudonymKey parse_pseudonym_key(std::string_view hex) {
    PseudonymKey key{};
    if (hex.size() != key.size() * 2) throw std::invalid_argument("Expected a 64-digit hex pseudonym key");
    for (auto& byte : key) {
        const auto end = hex.data() + 2;
        const auto result = std::from_chars(hex.data(), end, byte, 16);
        if (result.ec != std::errc{} || result.ptr != end) throw std::invalid_argument("Invalid hex pseudonym key");
        hex.remove_prefix(2);
    }
    return key;
}

PseudonymKey keyed_digest(const PseudonymKey& key, std::string_view data) {
    std::array<unsigned char, 32> digest{};
#ifdef __APPLE__
    CCHmac(kCCHmacAlgSHA256, key.data(), key.size(), data.data(), data.size(), digest.data());
#else
    if (!HMAC(EVP_sha256(), key.data(), key.size(), reinterpret_cast<const unsigned char*>(data.data()),
              data.size(), digest.data(), nullptr)) throw std::runtime_error("HMAC failed");
#endif
    return digest;
}

std::string stable_token(const PseudonymKey& key, std::string_view scope, std::string_view value) {
    static_assert(token::stable_hex_digits % 2 == 0);
    // Bump the domain version whenever the derivation format changes.
    std::string data = "CamoAI/v3/";
    data.append(std::to_string(scope.size()));
    data.push_back(':');
    data.append(scope);
    data.append(value);
    const auto digest = keyed_digest(key, data);
    static_assert(token::stable_hex_digits <= sizeof(digest) * 2);
    std::string result = token::prefix;
    for (std::size_t i = 0; i < token::stable_hex_digits / 2; ++i) {
        const auto byte = digest[i];
        result += characters::lowercase_hex[byte >> 4];
        result += characters::lowercase_hex[byte & 15];
    }
    return result + "_";
}

} // namespace camo
