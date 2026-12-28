// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "record_id_recovery.hpp"

#include <re2/re2.h>

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <utility>

namespace camo::detail {
namespace {

std::pair<std::uint32_t, std::size_t> decode_utf8(std::string_view text, std::size_t position) {
    const auto first = static_cast<unsigned char>(text[position]);
    if (first < 0x80) return {first, 1};
    std::size_t length = 2;
    std::uint32_t cp = first & 0x1F;
    if (first >= 0xF0) {
        length = 4;
        cp = first & 0x07;
    } else if (first >= 0xE0) {
        length = 3;
        cp = first & 0x0F;
    }
    length = std::min(length, text.size() - position);
    for (std::size_t i = 1; i < length; ++i) {
        const auto next = static_cast<unsigned char>(text[position + i]);
        if ((next & 0xC0) != 0x80) {
            return {first, 1};
        }
        cp = (cp << 6) | (next & 0x3F);
    }
    return {cp, length};
}

std::size_t previous_char_start(std::string_view text, std::size_t position) {
    auto start = position;
    while (start > 0 && (static_cast<unsigned char>(text[start - 1]) & 0xC0) == 0x80) --start;
    if (start > 0) --start;
    return start;
}

bool is_word_char(std::uint32_t cp) {
    if (cp < 0x80) return std::isalnum(static_cast<unsigned char>(cp)) != 0 || cp == '_';
    if (cp >= 0x2000 && cp <= 0x2BFF) return false;
    if (cp >= 0x3000 && cp <= 0x303F) return false;
    if (cp >= 0xFF01 && cp <= 0xFF0F) return false;
    if (cp >= 0xFF1A && cp <= 0xFF20) return false;
    if (cp >= 0xFF3B && cp <= 0xFF40) return false;
    if (cp >= 0xFF5B && cp <= 0xFF65) return false;
    return true;
}

bool is_known_technical_code(std::string_view prefix) {
    static const std::set<std::string_view> technical{
        "AES", "ANSI", "ASCII", "CVE", "CWE", "DES", "DNS", "DSS", "FIPS",
        "GDPR", "GTX", "HDMI", "HIPAA", "HTTP", "HTTPS", "IEC", "IEEE",
        "ISO", "NIST", "PCI", "RFC", "RSA", "RTX", "SHA", "SMTP", "SOC",
        "SSH", "SSL", "TCP", "TLS", "UDP", "USB", "UTF", "W3C", "WCAG"};
    return technical.contains(prefix);
}

} // namespace

void recover_record_ids(std::string_view text, const RecordIdRecoveryOptions& options,
                        std::vector<Detection>& spans) {
    // Uppercase prefix plus hyphen-separated alphanumeric groups, ending in a
    // digit and carrying at least three digits in total. Widening an existing
    // span accepts numeric IDs such as POL-90421 and CASE-2026-778, while
    // standalone recovery also requires a mixed alphanumeric group and at
    // least four digits; technical acronyms and ordinary versions stay out.
    static const RE2 pattern(R"((?-i:[A-Z]{2,10}(?:-[A-Z0-9]{1,8}){1,4}))");
    std::size_t position = 0;
    while (position < text.size()) {
        std::string_view part;
        if (!pattern.Match(text, position, text.size(), RE2::UNANCHORED, &part, 1)) break;
        const auto start = static_cast<std::size_t>(part.data() - text.data());
        const auto end = start + part.size();
        const auto next = start + 1;
        const bool left_boundary = start == 0 ||
            !is_word_char(decode_utf8(text, previous_char_start(text, start)).first);
        const bool right_boundary = end >= text.size() ||
            !is_word_char(decode_utf8(text, end).first);
        std::size_t digits = 0;
        for (char c : part) digits += std::isdigit(static_cast<unsigned char>(c)) != 0;
        const auto hyphen = part.find('-');
        const auto prefix = part.substr(0, hyphen);
        bool mixed_group = false;
        for (auto i = hyphen + 1; i < part.size();) {
            const auto separator = part.find('-', i);
            const auto group = part.substr(i, separator == std::string_view::npos
                                                   ? std::string_view::npos
                                                   : separator - i);
            mixed_group = mixed_group ||
                std::any_of(group.begin(), group.end(), [](char c) {
                    return std::isalpha(static_cast<unsigned char>(c)) != 0;
                });
            if (separator == std::string_view::npos) break;
            i = separator + 1;
        }
        // A lone numeric serial is too ambiguous to invent from surrounding
        // prose; standalone recovery is reserved for mixed alphanumeric IDs.
        // Numeric IDs already recognized by the model can still be widened.
        const bool strong_standalone = digits >= 4 && mixed_group;
        const bool exception = options.exceptions && options.exceptions->contains(part);
        if (left_boundary && right_boundary && !exception &&
            std::isdigit(static_cast<unsigned char>(part.back())) != 0 &&
            part.size() >= 3 && part.size() <= 64 && digits >= 3 &&
            !is_known_technical_code(prefix)) {
            const auto carried = static_cast<float>(options.confidence);
            bool widened = false;
            for (auto& span : spans) {
                if (start < span.end && end > span.start) {
                    span.start = std::min(span.start, start);
                    span.end = std::max(span.end, end);
                    span.redact = span.redact || options.redact;
                    span.block = span.block || options.block;
                    span.confidence = std::max(span.confidence, carried);
                    widened = true;
                    break;
                }
            }
            if (!widened && !strong_standalone) {
                position = next;
                continue;
            }
            if (!widened) {
                spans.push_back({start, end, options.redact, options.block, 0, carried,
                                 DetectionSource::ner});
                spans.back().label = "record_id";
            }
            position = end;
        } else {
            position = next;
        }
    }
}

} // namespace camo::detail
