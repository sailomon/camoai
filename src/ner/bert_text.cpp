// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "detail.hpp"

#include <cctype>
#include <cstddef>
#include <string_view>

#ifdef CAMOAI_WITH_ONNX
#include "bert_detector.hpp"
#endif

namespace camo::detail {

namespace {

enum class WordClass { other, mark, digit, letter };

WordClass word_class(uint32_t cp) {
    if (!is_word_char(cp)) return WordClass::other;
    if (is_combining_mark(cp)) return WordClass::mark;
    if (cp >= '0' && cp <= '9') return WordClass::digit;
    return WordClass::letter;
}

bool same_word_class(WordClass left, WordClass right) {
    if (left == WordClass::other || right == WordClass::other) return false;
    if (left == WordClass::mark || right == WordClass::mark) return true;
    return left == right;
}

WordClass extension_class(WordClass boundary, WordClass inside) {
    return boundary == WordClass::mark ? inside : boundary;
}

} // namespace

bool is_word_char(uint32_t cp) {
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

std::size_t previous_char_start(std::string_view text, std::size_t position) {
    auto start = position;
    while (start > 0 && (static_cast<unsigned char>(text[start - 1]) & 0xC0) == 0x80) --start;
    if (start > 0) --start;
    return start;
}

void extend_span(std::string_view text, Detection& span) {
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
        const auto previous_cp = decode_utf8(text, previous).first;
        const auto first_cp = decode_utf8(text, span.start).first;
        const auto previous_class = word_class(previous_cp);
        const auto first_class = word_class(first_cp);
        if (same_word_class(previous_class, first_class)) {
            auto target_class = extension_class(previous_class, first_class);
            auto candidate = span.start;
            while (candidate > 0) {
                const auto start = previous_char_start(text, candidate);
                const auto cls = word_class(decode_utf8(text, start).first);
                if (cls == WordClass::other) break;
                if (cls != WordClass::mark) {
                    if (target_class == WordClass::mark) target_class = cls;
                    else if (cls != target_class) break;
                }
                candidate = start;
            }
            if (count_chars(text, candidate, span.start) <= 64) span.start = candidate;
        }
    }
    if (span.end > 0 && span.end < text.size()) {
        const auto previous = previous_char_start(text, span.end);
        const auto previous_cp = decode_utf8(text, previous).first;
        const auto next_cp = decode_utf8(text, span.end).first;
        const auto previous_class = word_class(previous_cp);
        const auto next_class = word_class(next_cp);
        if (same_word_class(previous_class, next_class)) {
            const auto target_class = extension_class(next_class, previous_class);
            auto candidate = span.end;
            while (candidate < text.size()) {
                const auto [cp, length] = decode_utf8(text, candidate);
                const auto cls = word_class(cp);
                if (cls == WordClass::other ||
                    (cls != WordClass::mark && cls != target_class)) break;
                candidate += length;
            }
            if (count_chars(text, span.end, candidate) <= 64) span.end = candidate;
        }
    }
}

#ifdef CAMOAI_WITH_ONNX
bool BertDetector::is_word_char(uint32_t cp) { return camo::detail::is_word_char(cp); }
std::size_t BertDetector::previous_char_start(std::string_view text, std::size_t position) {
    return camo::detail::previous_char_start(text, position);
}
void BertDetector::extend_span(std::string_view text, Detection& span) {
    camo::detail::extend_span(text, span);
}
#endif

} // namespace camo::detail
