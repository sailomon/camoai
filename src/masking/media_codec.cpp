// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "masking/media_internal.hpp"

#include <cctype>
#include <cstdint>
#include <string>
#include <string_view>

namespace camo::media::detail {

constexpr std::string_view b64_alphabet =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

std::string lower(std::string_view input) {
    std::string out(input);
    for (auto& c : out) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return out;
}

std::string_view base_mime(std::string_view mime) {
    return mime.substr(0, mime.find(';'));
}

bool is_space(unsigned char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f';
}

bool is_plain(unsigned char c) {
    return (c >= 0x20 && c <= 0x7e) || c == '\t' || c == '\r' || c == '\n';
}

std::string decode_base64(std::string_view input, bool& ok) {
    ok = false;
    if (input.size() > max_media_bytes * 2) return {};
    std::string out;
    out.reserve(input.size() * 3 / 4);
    unsigned accumulator = 0, bits = 0;
    std::size_t chars = 0, padding = 0;
    bool padded = false;
    for (char ch : input) {
        const unsigned char c = static_cast<unsigned char>(ch);
        if (is_space(c)) continue;
        if (c == '=') {
            padded = true;
            if (++padding > 2) return {};
            continue;
        }
        if (padded) return {};
        const auto n = b64_alphabet.find(c == '-' ? '+' : c == '_' ? '/' : c);
        if (n == std::string_view::npos) return {};
        ++chars;
        accumulator = ((accumulator << 6) | static_cast<unsigned>(n)) & 0xffffu;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(static_cast<char>((accumulator >> bits) & 0xffu));
            if (out.size() > max_media_bytes) return {};
        }
    }
    if (chars % 4 == 1) return {};
    const unsigned trailing_mask = bits ? (1u << bits) - 1u : 0u;
    if ((accumulator & trailing_mask) != 0) return {};
    if (padded) {
        if ((chars + padding) % 4 != 0) return {};
        const std::size_t expected = bits == 4 ? 2 : bits == 2 ? 1 : bits == 0 ? 0 : 3;
        if (padding != expected) return {};
    }
    ok = true;
    return out;
}

std::string encode_base64(std::string_view input) {
    std::string out;
    out.reserve((input.size() + 2) / 3 * 4);
    unsigned accumulator = 0, bits = 0;
    for (unsigned char c : input) {
        accumulator = (accumulator << 8) | c;
        bits += 8;
        while (bits >= 6) {
            bits -= 6;
            out.push_back(b64_alphabet[(accumulator >> bits) & 63]);
        }
    }
    if (bits) out.push_back(b64_alphabet[(accumulator << (6 - bits)) & 63]);
    while (out.size() % 4) out.push_back('=');
    return out;
}

std::string percent_decode(std::string_view input) {
    std::string out;
    out.reserve(input.size());
    auto hex = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (std::size_t i = 0; i < input.size(); ++i) {
        if (input[i] == '%' && i + 2 < input.size()) {
            const int hi = hex(input[i + 1]), lo = hex(input[i + 2]);
            if (hi >= 0 && lo >= 0) {
                out.push_back(static_cast<char>((hi << 4) | lo));
                i += 2;
                continue;
            }
        }
        out.push_back(input[i]);
    }
    return out;
}

bool is_text_mime(std::string_view mime) {
    const auto base = lower(base_mime(mime));
    return base.starts_with("text/") || base == "image/svg+xml" ||
        base == "application/xml" || base.ends_with("+xml") ||
        base == "application/json" || base.ends_with("+json") ||
        base == "application/javascript" || base == "application/x-javascript" ||
        base == "application/yaml" || base == "application/x-yaml" ||
        base == "application/toml" || base == "application/x-toml" ||
        base == "application/csv" || base == "application/sql" ||
        base == "application/x-ndjson" || base == "application/ld+json";
}

bool is_zip_mime(std::string_view mime) {
    const auto base = lower(base_mime(mime));
    return base == "application/zip" || base == "application/x-zip-compressed" ||
        base == "application/vnd.openxmlformats-officedocument.wordprocessingml.document" ||
        base == "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet" ||
        base == "application/vnd.openxmlformats-officedocument.presentationml.presentation" ||
        base == "application/epub+zip" || base == "application/odt" ||
        base == "application/vnd.oasis.opendocument.text" ||
        base == "application/vnd.oasis.opendocument.spreadsheet" ||
        base == "application/vnd.oasis.opendocument.presentation";
}

bool has_raster_magic(std::string_view bytes) {
    return bytes.starts_with("\x89PNG\r\n\x1a\n") || bytes.starts_with("\xff\xd8\xff") ||
        bytes.starts_with("GIF87a") || bytes.starts_with("GIF89a") ||
        (bytes.size() >= 12 && bytes.substr(0, 4) == "RIFF" && bytes.substr(8, 4) == "WEBP") ||
        (bytes.size() >= 2 && bytes.substr(0, 2) == "BM") ||
        bytes.starts_with("II*\0") || bytes.starts_with("MM\0*");
}

bool looks_utf8_text(std::string_view bytes) {
    if (bytes.empty()) return true;
    std::size_t plain = 0;
    std::size_t high = 0;
    for (std::size_t i = 0; i < bytes.size();) {
        const unsigned char c = static_cast<unsigned char>(bytes[i]);
        if (c == 0) return false;
        if (is_plain(c)) {
            ++plain;
            ++i;
            continue;
        }
        if (c == '\b') {
            ++i;
            continue;
        }
        if (c < 0x80) return false;
        std::size_t length = 0;
        std::uint32_t codepoint = 0;
        if (c >= 0xc2 && c <= 0xdf) {
            length = 2;
            codepoint = c & 0x1fu;
        } else if (c >= 0xe0 && c <= 0xef) {
            length = 3;
            codepoint = c & 0x0fu;
        } else if (c >= 0xf0 && c <= 0xf4) {
            length = 4;
            codepoint = c & 0x07u;
        } else {
            return false;
        }
        if (bytes.size() - i < length) return false;
        bool valid = true;
        for (std::size_t k = 1; k < length; ++k) {
            const unsigned char next = static_cast<unsigned char>(bytes[i + k]);
            if ((next & 0xc0u) != 0x80u) {
                valid = false;
                break;
            }
            codepoint = (codepoint << 6) | (next & 0x3fu);
        }
        if (!valid) return false;
        if ((length == 3 && codepoint < 0x800u) ||
            (length == 4 && (codepoint < 0x10000u || codepoint > 0x10ffffu)) ||
            (codepoint >= 0xd800u && codepoint <= 0xdfffu))
            return false;
        high += length;
        i += length;
    }
    return (plain + high) * 100 >= bytes.size() * 90;
}

} // namespace camo::media::detail
