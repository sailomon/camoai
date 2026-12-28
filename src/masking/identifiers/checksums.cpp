// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "masking/identifiers/checksums.hpp"

#include <cstdint>
#include <string>

namespace camo::detail::id {

bool all_digits(std::string_view value) {
    if (value.empty()) return false;
    for (char c : value)
        if (c < '0' || c > '9') return false;
    return true;
}

char ascii_upper(char value) {
    return value >= 'a' && value <= 'z' ? static_cast<char>(value - 'a' + 'A') : value;
}

std::string_view upper_code(std::string_view value, char (&buffer)[2]) {
    if (value.size() < 2) return {};
    buffer[0] = ascii_upper(value[0]);
    buffer[1] = ascii_upper(value[1]);
    return {buffer, 2};
}

bool luhn(std::string_view digits) {
    int sum = 0;
    bool double_digit = false;
    for (std::size_t i = digits.size(); i > 0; --i) {
        const char c = digits[i - 1];
        if (c < '0' || c > '9') return false;
        int value = c - '0';
        if (double_digit) {
            value *= 2;
            if (value > 9) value -= 9;
        }
        sum += value;
        double_digit = !double_digit;
    }
    return sum % 10 == 0;
}

bool iban_mod97(std::string_view compact_upper) {
    unsigned remainder = 0;
    auto feed = [&](unsigned value) { remainder = (remainder * 10 + value) % 97; };
    for (std::size_t i = 4; i < compact_upper.size(); ++i) {
        const char c = compact_upper[i];
        if (c >= '0' && c <= '9') feed(static_cast<unsigned>(c - '0'));
        else if (c >= 'A' && c <= 'Z') {
            const unsigned value = static_cast<unsigned>(c - 'A' + 10);
            feed(value / 10);
            feed(value % 10);
        } else return false;
    }
    for (std::size_t i = 0; i < 4; ++i) {
        const char c = compact_upper[i];
        if (c >= '0' && c <= '9') feed(static_cast<unsigned>(c - '0'));
        else if (c >= 'A' && c <= 'Z') {
            const unsigned value = static_cast<unsigned>(c - 'A' + 10);
            feed(value / 10);
            feed(value % 10);
        } else return false;
    }
    return remainder == 1;
}

bool pesel_checksum(std::string_view digits) {
    if (digits.size() != 11 || !all_digits(digits)) return false;
    static constexpr int weights[10] = {1, 3, 7, 9, 1, 3, 7, 9, 1, 3};
    int sum = 0;
    for (int i = 0; i < 10; ++i) sum += (digits[static_cast<std::size_t>(i)] - '0') * weights[i];
    return (10 - sum % 10) % 10 == digits[10] - '0';
}

bool nip_checksum(std::string_view digits) {
    if (digits.size() != 10 || !all_digits(digits)) return false;
    static constexpr int weights[9] = {6, 5, 7, 2, 3, 4, 5, 6, 7};
    int sum = 0;
    for (int i = 0; i < 9; ++i) sum += (digits[static_cast<std::size_t>(i)] - '0') * weights[i];
    const int control = sum % 11;
    return control != 10 && control == digits[9] - '0';
}

bool regon9_checksum(std::string_view digits) {
    if (digits.size() != 9 || !all_digits(digits)) return false;
    static constexpr int weights[8] = {8, 9, 2, 3, 4, 5, 6, 7};
    int sum = 0;
    for (int i = 0; i < 8; ++i) sum += (digits[static_cast<std::size_t>(i)] - '0') * weights[i];
    int control = sum % 11;
    if (control == 10) control = 0;
    return control == digits[8] - '0';
}

bool regon14_checksum(std::string_view digits) {
    if (digits.size() != 14 || !all_digits(digits)) return false;
    if (!regon9_checksum(digits.substr(0, 9))) return false;
    static constexpr int weights[13] = {2, 4, 8, 5, 0, 9, 7, 3, 6, 1, 2, 4, 8};
    int sum = 0;
    for (int i = 0; i < 13; ++i) sum += (digits[static_cast<std::size_t>(i)] - '0') * weights[i];
    int control = sum % 11;
    if (control == 10) control = 0;
    return control == digits[13] - '0';
}

namespace {
bool iso7064_mod11_10(std::string_view digits) {
    if (!all_digits(digits)) return false;
    int product = 10;
    for (std::size_t i = 0; i + 1 < digits.size(); ++i) {
        int sum = (product + (digits[i] - '0')) % 10;
        if (sum == 0) sum = 10;
        product = (sum * 2) % 11;
    }
    int check = 11 - product;
    if (check == 10) check = 0;
    return check == digits.back() - '0';
}
} // namespace

bool de_steuer_id_checksum(std::string_view digits) {
    if (digits.size() != 11 || digits[0] == '0') return false;
    return iso7064_mod11_10(digits);
}

bool de_ust_idnr_checksum(std::string_view digits) {
    if (digits.size() != 9 || digits[0] == '0') return false;
    return iso7064_mod11_10(digits);
}

bool fr_nir_checksum(std::string_view digits) {
    if (digits.size() != 15 || !all_digits(digits)) return false;
    unsigned remainder = 0;
    for (std::size_t i = 0; i < 13; ++i) remainder = (remainder * 10 + static_cast<unsigned>(digits[i] - '0')) % 97;
    const unsigned key = (97 - remainder) % 97;
    const unsigned actual = static_cast<unsigned>((digits[13] - '0') * 10 + (digits[14] - '0'));
    return key == actual;
}

bool es_mod23_letter(std::string_view digits, char letter) {
    static constexpr std::string_view table = "TRWAGMYFPDXBNJZSQVHLCKE";
    if (digits.empty() || !all_digits(digits)) return false;
    unsigned remainder = 0;
    for (char c : digits) remainder = (remainder * 10 + static_cast<unsigned>(c - '0')) % 23;
    return ascii_upper(letter) == table[remainder];
}

bool it_codice_fiscale_checksum(std::string_view code) {
    if (code.size() != 16) return false;
    static constexpr int odd_values[36] = {
        1, 0, 5, 7, 9, 13, 15, 17, 19, 21, // digits
        1, 0, 5, 7, 9, 13, 15, 17, 19, 21, 2, 4, 18, 20, 11, 3, 6, 8, 12, 14, 16, 10, 22, 25, 24, 23
    };
    int sum = 0;
    for (std::size_t i = 0; i < 15; ++i) {
        char c = ascii_upper(code[i]);
        int index = -1;
        if (c >= '0' && c <= '9') index = c - '0';
        else if (c >= 'A' && c <= 'Z') index = 10 + (c - 'A');
        if (index < 0) return false;
        if (i % 2 == 0) sum += odd_values[index];
        else sum += index < 10 ? index : index - 10;
    }
    const char expected = static_cast<char>('A' + sum % 26);
    return ascii_upper(code[15]) == expected;
}

bool pt_nif_checksum(std::string_view digits) {
    if (digits.size() != 9 || !all_digits(digits)) return false;
    const char first = digits[0];
    if (first == '0' || first == '4') return false;
    int sum = 0;
    for (std::size_t i = 0; i < 8; ++i)
        sum += (digits[i] - '0') * static_cast<int>(9 - i);
    int check = 11 - (sum % 11);
    if (check >= 10) check = 0;
    return check == digits[8] - '0';
}

bool nl_bsn_checksum(std::string_view digits) {
    if (digits.size() != 9 || !all_digits(digits)) return false;
    if (digits[0] == '0' && digits[1] == '0' && digits[2] == '0') return false;
    int sum = 0;
    for (std::size_t i = 0; i < 8; ++i)
        sum += (digits[i] - '0') * static_cast<int>(9 - i);
    sum -= digits[8] - '0';
    return sum % 11 == 0;
}

bool uk_nhs_checksum(std::string_view digits) {
    if (digits.size() != 10 || !all_digits(digits)) return false;
    int sum = 0;
    for (std::size_t i = 0; i < 9; ++i)
        sum += (digits[i] - '0') * static_cast<int>(10 - i);
    int check = 11 - (sum % 11);
    if (check == 11) check = 0;
    else if (check == 10) return false;
    return check == digits[9] - '0';
}

bool uk_utr_checksum(std::string_view digits) {
    if (digits.size() != 10 || !all_digits(digits)) return false;
    static constexpr int weights[9] = {6, 7, 8, 9, 10, 5, 4, 3, 2};
    int sum = 0;
    for (std::size_t i = 0; i < 9; ++i)
        sum += (digits[i] - '0') * weights[i];
    int check = (11 - (sum % 11)) % 11;
    if (check == 10) return false;
    return check == digits[9] - '0';
}

bool siren_checksum(std::string_view digits) {
    return digits.size() == 9 && luhn(digits);
}

bool siret_checksum(std::string_view digits) {
    return digits.size() == 14 && luhn(digits);
}

bool it_partita_iva_checksum(std::string_view digits) {
    return digits.size() == 11 && luhn(digits);
}

bool sv_luhn_checksum(std::string_view digits) {
    if (digits.size() < 10 || !all_digits(digits)) return false;
    return luhn(digits.substr(digits.size() - 10));
}

bool es_nie_letter(char prefix, std::string_view digits, char letter) {
    prefix = ascii_upper(prefix);
    if (digits.size() != 7 || !all_digits(digits)) return false;
    const char replacement = prefix == 'X' ? '0' : prefix == 'Y' ? '1' : prefix == 'Z' ? '2' : '\0';
    if (!replacement) return false;
    std::string value;
    value.reserve(8);
    value += replacement;
    value.append(digits);
    return es_mod23_letter(value, letter);
}

} // namespace camo::detail::id
