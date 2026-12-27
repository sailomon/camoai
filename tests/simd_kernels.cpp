// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "masking/byte_kernels.hpp"

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

namespace {

bool is_digit(unsigned char c) { return c >= '0' && c <= '9'; }
bool is_alpha(unsigned char c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'); }
bool is_hex(unsigned char c) {
    return is_digit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}
bool is_alnum(unsigned char c) { return is_alpha(c) || is_digit(c); }
bool is_person_char(unsigned char c) {
    return c >= 0x80 || is_alpha(c) || c == ' ' || c == '\'' || c == '-' || c == '.' ||
           c == '`';
}

bool has_ref(std::string_view text, bool (*pred)(unsigned char)) {
    return std::any_of(text.begin(), text.end(),
                       [pred](char ch) { return pred(static_cast<unsigned char>(ch)); });
}

std::size_t count_ref(std::string_view text, bool (*pred)(unsigned char)) {
    return static_cast<std::size_t>(
        std::count_if(text.begin(), text.end(),
                      [pred](char ch) { return pred(static_cast<unsigned char>(ch)); }));
}

std::size_t find_ref(std::string_view text, std::size_t from,
                     bool (*pred)(unsigned char)) {
    for (std::size_t i = from; i < text.size(); ++i)
        if (pred(static_cast<unsigned char>(text[i]))) return i;
    return std::string_view::npos;
}

bool run_ref(std::string_view text, std::size_t minimum,
             bool (*pred)(unsigned char)) {
    if (minimum == 0) return has_ref(text, pred);
    std::size_t run = 0;
    for (char ch : text) {
        if (pred(static_cast<unsigned char>(ch))) {
            if (++run >= minimum) return true;
        } else {
            run = 0;
        }
    }
    return false;
}

std::size_t find_any_ref(std::string_view text, std::size_t from,
                         std::string_view bytes) {
    for (std::size_t i = from; i < text.size(); ++i)
        if (bytes.find(text[i]) != std::string_view::npos) return i;
    return std::string_view::npos;
}

bool valid_person_ref(std::string_view text) {
    return std::all_of(text.begin(), text.end(), [](char ch) {
        return is_person_char(static_cast<unsigned char>(ch));
    });
}

bool lower_ref(std::string& data) {
    bool non_ascii = false;
    for (char& ch : data) {
        const auto c = static_cast<unsigned char>(ch);
        if (c >= 0x80)
            non_ascii = true;
        else if (c >= 'A' && c <= 'Z')
            ch = static_cast<char>(c - 'A' + 'a');
    }
    return non_ascii;
}

std::vector<std::string> sample_prefixes() {
    const std::vector<std::string> samples = {
        "",
        "a",
        "0",
        "abcXYZ019fFgG-_ .`~\x7f",
        "0123456789",
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ",
        "x1234567890123456789012345678901234567890123456789012345678901234567890",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "0123456789 0123456789 0123456789 0123456789 0123456789 0123456789",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa12345678901234567890bbbbbbbbbbbbbbbb",
        "Zz0909 -_.`Zz0909 -_.`Zz0909 -_.`Zz0909 -_.`Zz0909 -_.`Zz0909 -_.`",
        "caf\xC3\xA9 \xFF\x80 abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    };
    std::vector<std::string> generated;
    for (std::string_view unit : {std::string_view{"0123456789"},
                                  std::string_view{"abcdefghijklmnopqrstuvwxyz"},
                                  std::string_view{"ABCDEFGHIJKLMNOPQRSTUVWXYZ"},
                                  std::string_view{"a1B2"},
                                  std::string_view{"-_. "}}) {
        std::string text;
        while (text.size() < 200) text.append(unit);
        generated.push_back(std::move(text));
    }
    generated.push_back(std::string(200, 'a'));
    generated.push_back(std::string(70, 'a') + "\x80" + std::string(20, 'b'));
    std::vector<std::string> result;
    for (const auto& sample : samples) {
        const auto limit = std::min<std::size_t>(sample.size(), 160);
        for (std::size_t n = 0; n <= limit; ++n) result.push_back(sample.substr(0, n));
    }
    for (const auto& sample : generated) {
        for (std::size_t n = 0; n <= sample.size(); ++n) result.push_back(sample.substr(0, n));
    }
    return result;
}

} // namespace

BOOST_AUTO_TEST_CASE(simd_byte_kernels_parity) {
    const auto prefixes = sample_prefixes();
    for (const auto& text : prefixes) {
        const std::string_view view(text);
        BOOST_CHECK_EQUAL(camo::detail::simd::has_ascii_digit(view), has_ref(view, is_digit));
        BOOST_CHECK_EQUAL(camo::detail::simd::has_ascii_alpha(view), has_ref(view, is_alpha));
        BOOST_CHECK_EQUAL(camo::detail::simd::has_ascii_hex(view), has_ref(view, is_hex));
        BOOST_CHECK_EQUAL(camo::detail::simd::has_alpha_or_non_ascii(view),
                          has_ref(view, [](unsigned char c) { return is_alpha(c) || c >= 0x80; }));
        BOOST_CHECK_EQUAL(camo::detail::simd::count_ascii_digits(view),
                          count_ref(view, is_digit));
        BOOST_CHECK_EQUAL(camo::detail::simd::valid_person_value_chars(view),
                          valid_person_ref(view));

        for (std::size_t minimum : {std::size_t{0}, std::size_t{1}, std::size_t{2},
                                    std::size_t{3}, std::size_t{5}, std::size_t{17},
                                    std::size_t{31}, std::size_t{32}, std::size_t{33},
                                    std::size_t{64}, std::size_t{65}, std::size_t{100},
                                    std::size_t{256}}) {
            BOOST_CHECK_EQUAL(camo::detail::simd::has_digit_run(view, minimum),
                              run_ref(view, minimum, is_digit));
            BOOST_CHECK_EQUAL(camo::detail::simd::has_ascii_alpha_run(view, minimum),
                              run_ref(view, minimum, is_alpha));
            BOOST_CHECK_EQUAL(camo::detail::simd::has_ascii_alnum_run(view, minimum),
                              run_ref(view, minimum, is_alnum));
        }

        for (std::size_t from : {std::size_t{0}, std::size_t{1}, std::size_t{5},
                                 std::size_t{31}, std::size_t{32}, std::size_t{63},
                                 std::size_t{64}, view.size(), view.size() + 1}) {
            BOOST_CHECK_EQUAL(camo::detail::simd::find_ascii_digit(view, from),
                              find_ref(view, from, is_digit));
            BOOST_CHECK_EQUAL(camo::detail::simd::find_ascii_hex(view, from),
                              find_ref(view, from, is_hex));
            for (std::string_view bytes : {std::string_view{""}, std::string_view{"0a"},
                                           std::string_view{"xyz"}, std::string_view{" X"}}) {
                BOOST_CHECK_EQUAL(camo::detail::simd::find_ascii_any(view, from, bytes),
                                  find_any_ref(view, from, bytes));
            }
        }

        std::string lowered = text;
        const bool non_ascii = lower_ref(lowered);
        std::string kernel_lowered = text;
        BOOST_CHECK_EQUAL(camo::detail::simd::ascii_lower_inplace(kernel_lowered.data(),
                                                                 kernel_lowered.size()),
                          non_ascii);
        BOOST_CHECK_EQUAL(kernel_lowered, lowered);
    }

    std::string with_nul = std::string(40, 'a') + std::string("\0", 1) + std::string(40, 'b');
    BOOST_CHECK_EQUAL(camo::detail::simd::find_ascii_any(with_nul, 0, std::string_view("\0", 1)),
                      40u);
    BOOST_CHECK_EQUAL(camo::detail::simd::find_ascii_any(with_nul, 41, std::string_view("\0", 1)),
                      std::string_view::npos);

    std::string odd_size(63, 'A');
    odd_size += "zz";
    BOOST_CHECK(camo::detail::simd::ascii_lower_inplace(odd_size.data(), odd_size.size()) == false);
    BOOST_CHECK_EQUAL(odd_size, std::string(63, 'a') + "zz");
    std::string odd_non_ascii(63, 'b');
    odd_non_ascii += "\x80";
    BOOST_CHECK(camo::detail::simd::ascii_lower_inplace(odd_non_ascii.data(),
                                                         odd_non_ascii.size()));
}

BOOST_AUTO_TEST_CASE(simd_unicode_view_flags) {
    using camo::detail::simd::unicode_view_flags;
    {
        const auto flags = unicode_view_flags("");
        BOOST_CHECK(!flags.has_non_ascii);
        BOOST_CHECK(!flags.split_digit_run);
    }
    {
        const auto flags = unicode_view_flags(std::string(80, 'a'));
        BOOST_CHECK(!flags.has_non_ascii);
        BOOST_CHECK(!flags.split_digit_run);
    }
    {
        const auto flags = unicode_view_flags("\x80" + std::string(80, 'a'));
        BOOST_CHECK(flags.has_non_ascii);
        BOOST_CHECK(!flags.split_digit_run);
    }
    {
        const std::string text = std::string(40, 'a') + "\x80" + std::string(40, 'b');
        const auto flags = unicode_view_flags(text);
        BOOST_CHECK(flags.has_non_ascii);
        BOOST_CHECK(!flags.split_digit_run);
    }
    {
        const std::string text = std::string(70, 'a') + "\x80" + std::string(10, 'b');
        const auto flags = unicode_view_flags(text);
        BOOST_CHECK(flags.has_non_ascii);
        BOOST_CHECK(!flags.split_digit_run);
    }
    {
        const std::string text = std::string(40, 'a') + "1 2" + std::string(40, 'b');
        const auto flags = unicode_view_flags(text);
        BOOST_CHECK(!flags.has_non_ascii);
        BOOST_CHECK(flags.split_digit_run);
    }
    {
        const std::string text = std::string(80, 'a') + "1 2";
        const auto flags = unicode_view_flags(text);
        BOOST_CHECK(!flags.has_non_ascii);
        BOOST_CHECK(flags.split_digit_run);
    }
    {
        const std::string text = std::string(80, 'a') + "1 b";
        const auto flags = unicode_view_flags(text);
        BOOST_CHECK(!flags.has_non_ascii);
        BOOST_CHECK(!flags.split_digit_run);
    }
}
