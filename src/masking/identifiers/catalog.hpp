// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include "masking/masking.hpp"

#include <cstddef>
#include <string_view>

namespace camo::detail::id {

struct IbanCountry {
    char code[2];
    unsigned char length;
    const char* bban_format;
};

const IbanCountry* find_iban_country(std::string_view code);
bool iban_bban_matches(std::string_view bban, std::string_view format);
ValidationResult validate_identifier(std::string_view name, std::string_view text,
                                     std::size_t start, std::size_t end);
bool is_national_identifier(std::string_view name);

} // namespace camo::detail::id
