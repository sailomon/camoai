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

namespace simd = camo::detail::simd;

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

simd::UnicodeViewFlags unicode_flags_ref(std::string_view text) {
    simd::UnicodeViewFlags flags;
    for (std::size_t i = 0; i < text.size(); ++i) {
        const auto c = static_cast<unsigned char>(text[i]);
        if (c >= 0x80) flags.has_non_ascii = true;
        if (c == ' ' && i > 0 && i + 1 < text.size()) {
            const auto prev = static_cast<unsigned char>(text[i - 1]);
            const auto next = static_cast<unsigned char>(text[i + 1]);
            if (is_digit(prev) && is_digit(next)) flags.split_digit_run = true;
        }
    }
    return flags;
}

void check_unicode_flags(std::string_view view) {
    const auto flags = simd::unicode_view_flags(view);
    const auto expected = unicode_flags_ref(view);
    BOOST_CHECK_EQUAL(flags.has_non_ascii, expected.has_non_ascii);
    BOOST_CHECK_EQUAL(flags.split_digit_run, expected.split_digit_run);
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

void check_byte_kernels_parity(std::string_view view) {
    BOOST_CHECK_EQUAL(simd::has_ascii_digit(view), has_ref(view, is_digit));
    BOOST_CHECK_EQUAL(simd::has_ascii_alpha(view), has_ref(view, is_alpha));
    BOOST_CHECK_EQUAL(simd::has_ascii_hex(view), has_ref(view, is_hex));
    BOOST_CHECK_EQUAL(simd::has_alpha_or_non_ascii(view),
                      has_ref(view, [](unsigned char c) { return is_alpha(c) || c >= 0x80; }));
    BOOST_CHECK_EQUAL(simd::count_ascii_digits(view), count_ref(view, is_digit));
    BOOST_CHECK_EQUAL(simd::valid_person_value_chars(view), valid_person_ref(view));
    check_unicode_flags(view);

    static constexpr std::size_t minimums[] = {
        0, 1, 2, 3, 5, 16, 17, 31, 32, 33, 63, 64, 65, 100, 256,
    };
    for (std::size_t minimum : minimums) {
        BOOST_CHECK_EQUAL(simd::has_digit_run(view, minimum),
                          run_ref(view, minimum, is_digit));
        BOOST_CHECK_EQUAL(simd::has_ascii_alpha_run(view, minimum),
                          run_ref(view, minimum, is_alpha));
        BOOST_CHECK_EQUAL(simd::has_ascii_alnum_run(view, minimum),
                          run_ref(view, minimum, is_alnum));
    }

    const std::size_t from_values[] = {0, 1, 5, 15, 16, 17, 31, 32, 33, 63,
                                       64, 65, view.size(), view.size() + 1};
    for (std::size_t from : from_values) {
        BOOST_CHECK_EQUAL(simd::find_ascii_digit(view, from),
                          find_ref(view, from, is_digit));
        BOOST_CHECK_EQUAL(simd::find_ascii_hex(view, from),
                          find_ref(view, from, is_hex));
        for (std::string_view bytes : {std::string_view{""}, std::string_view{"0a"},
                                       std::string_view{"xyz"}, std::string_view{" X"},
                                       std::string_view{"\0", 1}, std::string_view{"0\0a", 3},
                                       std::string_view{"\x80\xff", 2}}) {
            BOOST_CHECK_EQUAL(simd::find_ascii_any(view, from, bytes),
                              find_any_ref(view, from, bytes));
        }
    }

    std::string lowered(view);
    const bool non_ascii = lower_ref(lowered);
    std::string kernel_lowered(view);
    BOOST_CHECK_EQUAL(simd::ascii_lower_inplace(kernel_lowered.data(),
                                                kernel_lowered.size()),
                      non_ascii);
    BOOST_CHECK_EQUAL(kernel_lowered, lowered);
}

} // namespace

BOOST_AUTO_TEST_CASE(simd_byte_kernels_parity) {
    for (const auto& text : sample_prefixes()) {
        check_byte_kernels_parity(text);
    }

    std::string with_nul = std::string(40, 'a') + std::string("\0", 1) + std::string(40, 'b');
    BOOST_CHECK_EQUAL(camo::detail::simd::find_ascii_any(with_nul, 0, std::string_view("\0", 1)),
                      40u);
    BOOST_CHECK_EQUAL(camo::detail::simd::find_ascii_any(with_nul, 41, std::string_view("\0", 1)),
                      std::string_view::npos);
    check_byte_kernels_parity(with_nul);

    static constexpr std::size_t lengths[] = {
        0, 1, 2, 15, 16, 17, 31, 32, 33, 63, 64, 65, 95, 96, 97, 127, 128, 129, 256,
    };
    for (std::size_t length : lengths) {
        std::string base(length, 'a');
        check_byte_kernels_parity(base);
        if (length == 0) continue;
        const std::size_t positions[] = {0, length / 2, length - 1};
        for (std::size_t pos : positions) {
            std::string text = base;
            text[pos] = '\0';
            check_byte_kernels_parity(text);
        }
    }
    for (std::string_view text : {std::string_view{"1\0 2", 4}, std::string_view{"1 \0 2", 5},
                                  std::string_view{"123\0 456", 8},
                                  std::string_view{"123 \0 456", 9}}) {
        check_byte_kernels_parity(text);
    }

    for (unsigned int value = 0x80; value <= 0xFF; ++value) {
        const char byte = static_cast<char>(value);
        for (std::size_t length : {std::size_t{1}, std::size_t{16}, std::size_t{33},
                                   std::size_t{65}}) {
            const std::string base(length, 'a');
            for (std::size_t pos = 0; pos < length; ++pos) {
                std::string text = base;
                text[pos] = byte;
                check_byte_kernels_parity(text);
            }
        }
        for (std::size_t length : {std::size_t{15}, std::size_t{17}, std::size_t{31},
                                   std::size_t{32}, std::size_t{63}, std::size_t{64}}) {
            const std::string base(length, 'a');
            for (std::size_t pos : {std::size_t{0}, length / 2, length - 1}) {
                std::string text = base;
                text[pos] = byte;
                check_byte_kernels_parity(text);
            }
        }
    }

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

    for (std::size_t length = 0; length <= 129; ++length) {
        const std::string base(length, 'a');
        check_unicode_flags(base);
        for (std::size_t pos = 0; pos < length; ++pos) {
            std::string text = base;
            text[pos] = '\x80';
            check_unicode_flags(text);
            text[pos] = ' ';
            check_unicode_flags(text);
            text[pos] = '0';
            check_unicode_flags(text);
            text[pos] = '\0';
            check_unicode_flags(text);
            if (pos + 2 < length) {
                std::string split = base;
                split[pos] = '1';
                split[pos + 1] = ' ';
                split[pos + 2] = '2';
                check_unicode_flags(split);
                if (pos + 3 < length) {
                    split[pos + 3] = '\x80';
                    check_unicode_flags(split);
                }
            }
        }
        if (length >= 4) {
            std::string leading_non_ascii = base;
            leading_non_ascii[0] = '\x80';
            leading_non_ascii[length - 3] = '1';
            leading_non_ascii[length - 2] = ' ';
            leading_non_ascii[length - 1] = '2';
            check_unicode_flags(leading_non_ascii);

            std::string same_chunk = base;
            same_chunk[0] = '1';
            same_chunk[1] = ' ';
            same_chunk[2] = '2';
            same_chunk[3] = '\x80';
            check_unicode_flags(same_chunk);
        }
    }

    for (unsigned int value = 0x80; value <= 0xFF; ++value) {
        const char byte = static_cast<char>(value);
        for (std::size_t length : {std::size_t{1}, std::size_t{15}, std::size_t{16},
                                   std::size_t{17}, std::size_t{31}, std::size_t{32},
                                   std::size_t{33}, std::size_t{63}, std::size_t{64},
                                   std::size_t{65}}) {
            const std::string base(length, 'a');
            for (std::size_t pos = 0; pos < length; ++pos) {
                std::string text = base;
                text[pos] = byte;
                check_unicode_flags(text);
            }
        }
        std::string combined = "1 2" + std::string(65, 'a');
        combined[3] = byte;
        check_unicode_flags(combined);
    }
}
