// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <cstddef>
#include <string_view>

namespace camo::detail::id {

bool all_digits(std::string_view value);
char ascii_upper(char value);
std::string_view upper_code(std::string_view value, char (&buffer)[2]);

// Generic Luhn (mod 10) over ASCII digits.
bool luhn(std::string_view digits);

// ISO 13616 IBAN mod 97 over a compact upper-case country+check+BBAN value.
bool iban_mod97(std::string_view compact_upper);

bool pesel_checksum(std::string_view digits);
bool nip_checksum(std::string_view digits);
bool regon9_checksum(std::string_view digits);
bool regon14_checksum(std::string_view digits);
bool de_steuer_id_checksum(std::string_view digits);
bool de_ust_idnr_checksum(std::string_view digits);
bool fr_nir_checksum(std::string_view digits);
bool es_mod23_letter(std::string_view digits, char letter);
bool it_codice_fiscale_checksum(std::string_view code);
bool pt_nif_checksum(std::string_view digits);
bool nl_bsn_checksum(std::string_view digits);
bool uk_nhs_checksum(std::string_view digits);
bool uk_utr_checksum(std::string_view digits);
bool siren_checksum(std::string_view digits);
bool siret_checksum(std::string_view digits);
bool it_partita_iva_checksum(std::string_view digits);
bool sv_luhn_checksum(std::string_view digits);
bool es_nie_letter(char prefix, std::string_view digits, char letter);

} // namespace camo::detail::id
