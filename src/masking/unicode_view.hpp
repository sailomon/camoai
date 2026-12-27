// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include "masking/byte_kernels.hpp"
#include "ner/ner.hpp"

#include <unicode/normalizer2.h>
#include <unicode/utf8.h>
#include <algorithm>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace camo::detail {

struct UnicodeView {
    struct Range { uint32_t start, end; };
    std::string text;
    std::vector<Range> bytes;

    // Join only substantial digit runs with a single horizontal space between groups.
    bool compact() {
        std::size_t out = 0;
        auto digit = [](char c) { return c >= '0' && c <= '9'; };
        for (std::size_t i = 0; i < text.size();) {
            auto end = i;
            std::size_t digits = 0;
            while (end < text.size() && digit(text[end])) {
                ++digits;
                ++end;
                if (end + 1 < text.size() && text[end] == ' ' && digit(text[end + 1])) ++end;
            }
            if (end == i) ++end;
            for (; i < end; ++i) {
                if (digits >= 8 && digits <= 34 && text[i] == ' ') continue;
                text[out] = text[i];
                bytes[out++] = bytes[i];
            }
        }
        if (out == text.size()) return false;
        text.resize(out);
        bytes.resize(out);
        return true;
    }
};

inline UnicodeView unicode_view(std::string_view input) {
    constexpr std::size_t max_view_bytes = 8 * 1024 * 1024;
    const std::size_t expansion_limit =
        input.size() > (max_view_bytes - 1024) / 24 ? max_view_bytes
                                                    : std::min(max_view_bytes, input.size() * 24 + 1024);
    bool ascii = true, split = false;
    if (input.size() >= simd::kMinBytes) {
        const auto flags = simd::unicode_view_flags(input);
        ascii = !flags.has_non_ascii;
        split = flags.split_digit_run;
    } else {
        for (std::size_t i = 0; i < input.size(); ++i) {
            if (static_cast<unsigned char>(input[i]) >= 128) { ascii = false; break; }
            if (input[i] == ' ' && i && i + 1 < input.size() &&
                input[i-1] >= '0' && input[i-1] <= '9' && input[i+1] >= '0' && input[i+1] <= '9') split = true;
        }
    }
    if (ascii && !split) return {};
    if (ascii && input.size() > max_view_bytes) throw PolicyBlocked{};
    UnicodeView view;
    const auto reserve = std::min(input.size(), max_view_bytes);
    view.bytes.reserve(reserve);
    view.text.reserve(reserve);
    if (ascii) {
        view.text = input;
        for (uint32_t i = 0; i < input.size(); ++i) view.bytes.push_back({i, i + 1});
        return view;
    }
    UErrorCode status = U_ZERO_ERROR;
    const auto* form = icu::Normalizer2::getNFKCInstance(status);
    if (U_FAILURE(status)) throw PolicyBlocked{};
    icu::UnicodeString cluster, normalized;
    UnicodeView::Range range{};
    auto flush = [&] {
        if (cluster.isEmpty()) return true;
        form->normalize(cluster, normalized, status);
        if (U_FAILURE(status)) return false;
        for (int32_t j = 0; j < normalized.length();) {
            auto c = normalized.char32At(j);
            j += U16_LENGTH(c);
            if (u_isdigit(c)) c = '0' + u_charDigitValue(c);
            else if (u_charType(c) == U_SPACE_SEPARATOR) c = ' ';
            else if (u_hasBinaryProperty(c, UCHAR_DASH)) c = '-';
            char buffer[4];
            int n = 0;
            U8_APPEND_UNSAFE(buffer, n, c);
            if (view.text.size() + n > expansion_limit) throw PolicyBlocked{};
            view.text.append(buffer, n);
            view.bytes.insert(view.bytes.end(), n, range);
        }
        cluster.remove();
        return true;
    };
    // ICU boundaries keep combining marks and Hangul compositions together. Any
    // match within an expansion covers the whole original normalization unit.
    for (uint32_t i = 0; i < input.size();) {
        const auto start = i;
        UChar32 c;
        U8_NEXT(input.data(), i, input.size(), c);
        if (c < 0) {
            if (i == start) ++i;
            continue;
        }
        if (u_hasBinaryProperty(c, UCHAR_DEFAULT_IGNORABLE_CODE_POINT)) continue;
        if (form->hasBoundaryBefore(c) && !flush()) throw PolicyBlocked{};
        if (cluster.length() >= 64 && !flush()) throw PolicyBlocked{};
        if (cluster.isEmpty()) range.start = start;
        range.end = i;
        cluster.append(c);
    }
    if (!flush()) throw PolicyBlocked{};
    return view;
}

} // namespace camo::detail
