// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#define BOOST_TEST_MODULE CamoAI_IdentifierCatalog
#include "masking/identifiers/catalog.hpp"
#include "masking/masking.hpp"

#include <boost/test/unit_test.hpp>
#include <string>
#include <string_view>

namespace {

using camo::ValidationResult;
using camo::detail::id::validate_identifier;

ValidationResult validate(std::string_view name, std::string_view raw) {
    return validate_identifier(name, raw, 0, raw.size());
}

ValidationResult validate_prefixed(std::string_view name, std::string_view prefix,
                                   std::string_view value) {
    std::string text(prefix);
    text += value;
    return validate_identifier(name, text, prefix.size(), text.size());
}

void expect_accept(const ValidationResult& result, std::string_view label) {
    BOOST_CHECK_MESSAGE(result.valid && !result.shape_only, label);
}

void expect_shape(const ValidationResult& result, std::string_view label) {
    BOOST_CHECK_MESSAGE(!result.valid && result.shape_only, label);
}

void expect_reject(const ValidationResult& result, std::string_view label) {
    BOOST_CHECK_MESSAGE(!result.valid && !result.shape_only, label);
}

} // namespace

BOOST_AUTO_TEST_CASE(catalog_german_french_identifier_edges) {
    expect_accept(validate("de_ust_idnr", "DE100000008"), "valid de_ust_idnr");
    expect_shape(validate("de_ust_idnr", "DE100000009"), "checksum de_ust_idnr");
    expect_reject(validate("de_ust_idnr", "DE10000000"), "short de_ust_idnr");
    expect_reject(validate("de_ust_idnr", "DX100000008"), "prefix de_ust_idnr");
    expect_reject(validate("de_ust_idnr", "DE000000008"), "leading zero de_ust_idnr");
    expect_reject(validate("de_ust_idnr", "DE10000000A"), "digits de_ust_idnr");

    expect_accept(validate("fr_nir", "1 85 07 75 123 456 08"), "spaced fr_nir");
    expect_shape(validate("fr_nir", "1 85 07 75 123 456 00"), "spaced checksum fr_nir");
    expect_reject(validate("fr_nir", "185 077 512 345 608  "), "bad spacing fr_nir");
    expect_reject(validate("fr_nir", "185077512345608-"), "bad separator fr_nir");
    expect_reject(validate("fr_nir", "185077512345608 "), "trailing space fr_nir");
    expect_reject(validate("fr_nir", "385077512345608"), "first digit fr_nir");
    expect_reject(validate("fr_nir", "185137512345608"), "month fr_nir");
    expect_reject(validate("fr_nir", "185070012345608"), "day fr_nir");

    expect_accept(validate("fr_siret", "443 061 841 00013"), "spaced fr_siret");
    expect_shape(validate("fr_siret", "443 061 841 00014"), "spaced checksum fr_siret");
    expect_accept(validate("fr_siret", "443 061 841 000 13"), "grouped fr_siret");
    expect_reject(validate("fr_siret", "4430618 41 00 013"), "bad spaced fr_siret");
}

BOOST_AUTO_TEST_CASE(catalog_spanish_italian_swedish_identifier_edges) {
    expect_accept(validate("es_dni", "12345678Z"), "valid es_dni");
    expect_shape(validate("es_dni", "12345678A"), "checksum es_dni");
    expect_accept(validate("es_dni", "X1234567L"), "valid es_nie");
    expect_shape(validate("es_dni", "X1234567A"), "checksum es_nie");
    expect_reject(validate("es_dni", "X123456AL"), "digits es_nie");

    expect_accept(validate("it_codice_fiscale", "RSSMRA80A01H501U"), "valid codice fiscale");
    expect_shape(validate("it_codice_fiscale", "RSSMRA80A01H501A"), "checksum codice fiscale");
    expect_reject(validate("it_codice_fiscale", "RSSMRA80A01H501"), "short codice fiscale");
    expect_reject(validate("it_codice_fiscale", "RSSMR180A01H501U"), "letter prefix");
    expect_reject(validate("it_codice_fiscale", "RSSMRA8XA01H501U"), "year digits");
    expect_reject(validate("it_codice_fiscale", "RSSMRA80101H501U"), "month letter");
    expect_reject(validate("it_codice_fiscale", "RSSMRA80AA1H501U"), "day digits");
    expect_reject(validate("it_codice_fiscale", "RSSMRA80A011501U"), "place letter");
    expect_reject(validate("it_codice_fiscale", "RSSMRA80A01H50AU"), "checksum digits");
    expect_reject(validate("it_codice_fiscale", "RSSMRA80A01H5011"), "check letter");

    expect_accept(validate("sv_personnummer", "19811218-9876"), "spaced sv_personnummer");
    expect_shape(validate("sv_personnummer", "19811218-9870"), "spaced checksum sv_personnummer");
    expect_reject(validate("sv_personnummer", "1981-12189876"), "misplaced separator");
    expect_reject(validate("sv_personnummer", "19811218--9876"), "double separator");
}

BOOST_AUTO_TEST_CASE(catalog_british_identifier_edges) {
    expect_accept(validate("uk_nino", "AB123456C"), "valid uk_nino");
    expect_reject(validate("uk_nino", "AB123456"), "short uk_nino");
    expect_reject(validate("uk_nino", "1B123456C"), "first letter uk_nino");
    expect_reject(validate("uk_nino", "AB1234X6C"), "digits uk_nino");
    expect_reject(validate("uk_nino", "AB123456E"), "suffix uk_nino");
    expect_reject(validate("uk_nino", "DB123456C"), "forbidden letter uk_nino");
    expect_reject(validate("uk_nino", "BG123456C"), "forbidden pair uk_nino");

    expect_accept(validate("uk_nhs", "943 476 5919"), "valid uk_nhs");
    expect_shape(validate("uk_nhs", "943 476 5910"), "checksum uk_nhs");
    expect_reject(validate("uk_nhs", "943-476-5919"), "separator uk_nhs");
    expect_reject(validate("uk_nhs", "123456789"), "short uk_nhs");
    expect_reject(validate("uk_nhs", "943 4765919"), "length uk_nhs");
    expect_reject(validate("uk_nhs", "94347 659 19"), "spacing uk_nhs");
    expect_reject(validate("uk_nhs", "943 476 591X"), "character uk_nhs");
}

BOOST_AUTO_TEST_CASE(catalog_us_and_context_identifier_edges) {
    expect_accept(validate("us_itin", "912-78-1234"), "dashed us_itin");
    expect_reject(validate("us_itin", "912781234"), "unqualified us_itin");
    expect_accept(validate_prefixed("us_itin", "ITIN ", "900700000"), "qualified us_itin");
    expect_reject(validate_prefixed("us_itin", "ITIN ", "912121234"), "middle digit us_itin");
    expect_reject(validate_prefixed("us_itin", "ITIN ", "930700000"), "prefix digit us_itin");
    expect_reject(validate("us_ssn", "123-45-678X"), "bad character us_ssn");

    expect_accept(validate_prefixed("identity_card", "identity card: ", "AB1234567"),
                  "identity card");
    expect_accept(validate_prefixed("driving_licence", "driving licence: ", "D1234567"),
                  "driving licence");
    expect_reject(validate("identity_card", "AB1234567"), "identity card without context");
    expect_reject(validate_prefixed("identity_card", "identity card: ", "A1"),
                  "short identity card");
    expect_reject(validate_prefixed("identity_card", "identity card: ", "AB-1234567"),
                  "punctuation identity card");
    expect_reject(validate_prefixed("identity_card", "identity card: ", "ABCDEF"),
                  "letters identity card");
    expect_reject(validate("unknown_identifier", "12345"), "unknown identifier");
}
