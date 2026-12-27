// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <cstddef>
#include <string_view>

namespace camo::detail::simd {

// Short inputs stay on the inline scalar paths in internal.hpp/unicode_view.hpp.
#ifdef CAMOAI_BENCH_FORCE_SCALAR
inline constexpr std::size_t kMinBytes = static_cast<std::size_t>(-1);
#else
inline constexpr std::size_t kMinBytes = 32;
#endif

struct UnicodeViewFlags {
    bool has_non_ascii = false;
    bool split_digit_run = false;
};

// These entry points keep Highway out of public/internal headers; the
// implementations select the best target at runtime in byte_kernels.cpp.
bool has_ascii_digit(std::string_view text);
bool has_ascii_alpha(std::string_view text);
bool has_ascii_hex(std::string_view text);
bool has_alpha_or_non_ascii(std::string_view text);
std::size_t count_ascii_digits(std::string_view text);
bool has_digit_run(std::string_view text, std::size_t minimum);
bool has_ascii_alpha_run(std::string_view text, std::size_t minimum);
bool has_ascii_alnum_run(std::string_view text, std::size_t minimum);
std::size_t find_ascii_digit(std::string_view text, std::size_t from);
std::size_t find_ascii_hex(std::string_view text, std::size_t from);
std::size_t find_ascii_any(std::string_view text, std::size_t from,
                           std::string_view bytes);
bool valid_person_value_chars(std::string_view text);
// Lowercases ASCII A-Z in place and returns true when any byte >= 0x80 exists.
bool ascii_lower_inplace(char* data, std::size_t size);
UnicodeViewFlags unicode_view_flags(std::string_view text);

} // namespace camo::detail::simd
