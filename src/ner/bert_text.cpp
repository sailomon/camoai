// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#ifdef CAMOAI_WITH_ONNX
#include "bert_detector.hpp"

#include <cctype>
#include <cstddef>
#include <string_view>

namespace camo::detail {

bool BertDetector::is_word_char(uint32_t cp) {
    if (cp < 0x80) return std::isalnum(static_cast<unsigned char>(cp)) != 0;
    if (is_unicode_space(cp) || is_combining_mark(cp)) return !is_unicode_space(cp);
    if ((cp >= 0x80 && cp <= 0xBF) || cp == 0xD7 || cp == 0xF7) return false;
    if (cp >= 0x2000 && cp <= 0x2BFF) return false;
    if (cp >= 0x3000 && cp <= 0x303F) return false;
    if (cp >= 0xFF01 && cp <= 0xFF0F) return false;
    if (cp >= 0xFF1A && cp <= 0xFF20) return false;
    if (cp >= 0xFF3B && cp <= 0xFF40) return false;
    if (cp >= 0xFF5B && cp <= 0xFF65) return false;
    return true;
}

std::size_t BertDetector::previous_char_start(std::string_view text, std::size_t position) {
    auto start = position;
    while (start > 0 && (static_cast<unsigned char>(text[start - 1]) & 0xC0) == 0x80) --start;
    if (start > 0) --start;
    return start;
}

void BertDetector::extend_span(std::string_view text, Detection& span) {
    while (span.end < text.size()) {
        const auto [cp, length] = decode_utf8(text, span.end);
        if (cp < 0x300 || cp == 0x200D || (cp >= 0x1F3FB && cp <= 0x1F3FF) ||
            !is_combining_mark(cp)) break;
        span.end += length;
    }
    auto count_chars = [](std::string_view value, std::size_t begin, std::size_t end) {
        std::size_t count = 0;
        while (begin < end) {
            ++count;
            begin += decode_utf8(value, begin).second;
        }
        return count;
    };
    if (span.start > 0 && span.start < text.size()) {
        const auto previous = previous_char_start(text, span.start);
        if (is_word_char(decode_utf8(text, previous).first) &&
            is_word_char(decode_utf8(text, span.start).first)) {
            auto candidate = span.start;
            while (candidate > 0) {
                const auto start = previous_char_start(text, candidate);
                if (!is_word_char(decode_utf8(text, start).first)) break;
                candidate = start;
            }
            if (count_chars(text, candidate, span.start) <= 64) span.start = candidate;
        }
    }
    if (span.end > 0 && span.end < text.size()) {
        const auto previous = previous_char_start(text, span.end);
        if (is_word_char(decode_utf8(text, previous).first) &&
            is_word_char(decode_utf8(text, span.end).first)) {
            auto candidate = span.end;
            while (candidate < text.size()) {
                const auto [cp, length] = decode_utf8(text, candidate);
                if (!is_word_char(cp)) break;
                candidate += length;
            }
            if (count_chars(text, span.end, candidate) <= 64) span.end = candidate;
        }
    }
}

} // namespace camo::detail
#endif
