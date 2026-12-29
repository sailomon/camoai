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

BOOST_AUTO_TEST_CASE(catalog_unknown_identifier_edges) {
    expect_reject(validate("us_ssn", "123-45-678X"), "bad character us_ssn");
    expect_reject(validate("unknown_identifier", "12345"), "unknown identifier");
}

BOOST_AUTO_TEST_CASE(catalog_identifier_span_boundaries) {
    const std::string text = "prefix DE100000008 suffix";
    const auto start = text.find("DE100000008");
    const auto end = start + std::string_view("DE100000008").size();
    expect_accept(validate_identifier("de_ust_idnr", text, start, end),
                  "offset de_ust_idnr");
    expect_reject(validate_identifier("de_ust_idnr", text, start, start),
                  "empty range de_ust_idnr");
    expect_reject(validate_identifier("de_ust_idnr", "", 0, 0),
                  "empty text de_ust_idnr");
    expect_reject(validate_identifier("de_ust_idnr", text, end, start),
                  "reversed range de_ust_idnr");
    expect_reject(validate_identifier("de_ust_idnr", text, start, text.size() + 1),
                  "past-end range de_ust_idnr");
    expect_reject(validate_identifier("de_ust_idnr", text, text.size() + 1, text.size() + 2),
                  "out-of-range start de_ust_idnr");
    expect_reject(validate_identifier("de_ust_idnr", text, text.size(), text.size()),
                  "empty end range de_ust_idnr");

    const std::string invalid_text = "xx DE100000009 yy";
    const auto invalid_start = invalid_text.find("DE100000009");
    expect_shape(validate_identifier("de_ust_idnr", invalid_text, invalid_start,
                                     invalid_start + std::string_view("DE100000009").size()),
                 "offset checksum de_ust_idnr");

    const std::string wrapped = "(DE100000008)";
    expect_accept(validate_identifier("de_ust_idnr", wrapped, 1, wrapped.size() - 1),
                  "punctuation boundaries de_ust_idnr");
    const std::string glued_before = "xDE100000008";
    expect_reject(validate_identifier("de_ust_idnr", glued_before, 1, glued_before.size()),
                  "word boundary before de_ust_idnr");
    const std::string glued_after = "DE100000008x";
    expect_reject(validate_identifier("de_ust_idnr", glued_after, 0, glued_after.size() - 1),
                  "word boundary after de_ust_idnr");

    const std::string two_tokens = "DE100000008x DE100000008";
    const auto second = two_tokens.rfind("DE100000008");
    expect_accept(validate_identifier("de_ust_idnr", two_tokens, second,
                                      second + std::string_view("DE100000008").size()),
                  "second token offset de_ust_idnr");
    expect_reject(validate_identifier("de_ust_idnr", two_tokens, 0, two_tokens.size()),
                  "full line range de_ust_idnr");
}

BOOST_AUTO_TEST_CASE(catalog_us_ssn_rules) {
    expect_accept(validate("us_ssn", "123-45-6789"), "formatted us_ssn");
    expect_accept(validate("us_ssn", "123456789"), "compact us_ssn");
    expect_accept(validate("us_ssn", "001-45-6789"), "minimum area us_ssn");
    expect_accept(validate("us_ssn", "665-45-6789"), "area before 666 us_ssn");
    expect_accept(validate("us_ssn", "899-45-6789"), "maximum area us_ssn");
    expect_reject(validate("us_ssn", "123 45 6789"), "spaces us_ssn");
    expect_reject(validate("us_ssn", "123-45 6789"), "mixed separator us_ssn");
    expect_reject(validate("us_ssn", "123--45-6789"), "duplicate separator us_ssn");
    expect_reject(validate("us_ssn", "123-456-789"), "misplaced separator us_ssn");
    expect_reject(validate("us_ssn", " 123-45-6789"), "leading space us_ssn");
    expect_reject(validate("us_ssn", "123-45-6789 "), "trailing space us_ssn");
    expect_reject(validate("us_ssn", "000-45-6789"), "zero area us_ssn");
    expect_reject(validate("us_ssn", "666-45-6789"), "666 area us_ssn");
    expect_reject(validate("us_ssn", "900-45-6789"), "900 area us_ssn");
    expect_reject(validate("us_ssn", "123-00-6789"), "zero group us_ssn");
    expect_reject(validate("us_ssn", "123-45-0000"), "zero serial us_ssn");
    expect_reject(validate("us_ssn", "123-45-678"), "short us_ssn");
    expect_reject(validate("us_ssn", "12345678X"), "compact bad character us_ssn");
}

BOOST_AUTO_TEST_CASE(catalog_remaining_family_identifiers) {
    expect_accept(validate("de_steuer_id", "12345678903"), "valid de_steuer_id");
    expect_shape(validate("de_steuer_id", "12345678901"), "checksum de_steuer_id");
    expect_reject(validate("de_steuer_id", "01234567890"), "leading zero de_steuer_id");
    expect_reject(validate("de_steuer_id", "1234567890"), "short de_steuer_id");

    expect_accept(validate("fr_siren", "100000017"), "valid fr_siren");
    expect_shape(validate("fr_siren", "443061842"), "checksum fr_siren");
    expect_reject(validate("fr_siren", "111111111"), "repeated digits fr_siren");
    expect_reject(validate("fr_siren", "10000001"), "short fr_siren");

    expect_accept(validate("it_partita_iva", "10000000009"), "valid it_partita_iva");
    expect_shape(validate("it_partita_iva", "10000000001"), "checksum it_partita_iva");
    expect_reject(validate("it_partita_iva", "11111111111"), "repeated digits it_partita_iva");
    expect_reject(validate("it_partita_iva", "1000000000"), "short it_partita_iva");

    expect_accept(validate("nl_bsn", "100000022"), "valid nl_bsn");
    expect_shape(validate("nl_bsn", "100000021"), "checksum nl_bsn");
    expect_reject(validate("nl_bsn", "10000002"), "short nl_bsn");
    expect_reject(validate("nl_bsn", "10000002X"), "character nl_bsn");

    expect_accept(validate("pt_nif", "100000002"), "valid pt_nif");
    expect_shape(validate("pt_nif", "100000003"), "checksum pt_nif");
    expect_reject(validate("pt_nif", "000000002"), "zero prefix pt_nif");
    expect_reject(validate("pt_nif", "400000002"), "forbidden prefix pt_nif");

    expect_accept(validate("sv_organisationsnummer", "1000000008"),
                  "compact sv_organisationsnummer");
    expect_accept(validate("sv_organisationsnummer", "100000-0008"),
                  "hyphenated sv_organisationsnummer");
    expect_shape(validate("sv_organisationsnummer", "1000000009"),
                 "checksum sv_organisationsnummer");
    expect_reject(validate("sv_organisationsnummer", "0100000008"),
                  "leading zero sv_organisationsnummer");
    expect_reject(validate("sv_organisationsnummer", "10000-00008"),
                  "misplaced separator sv_organisationsnummer");
    expect_reject(validate("sv_organisationsnummer", "1111111111"),
                  "repeated digits sv_organisationsnummer");

    expect_accept(validate("uk_utr", "1234567808"), "valid uk_utr");
    expect_shape(validate("uk_utr", "1234567800"), "checksum uk_utr");
    expect_reject(validate("uk_utr", "123456780"), "short uk_utr");
    expect_reject(validate("uk_utr", "123456780X"), "character uk_utr");
}
