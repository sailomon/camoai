// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "core/json.hpp"
#include "masking/identifiers/context.hpp"
#include "masking/masking.hpp"

#include <boost/test/unit_test.hpp>
#include <string>
#include <string_view>
#include <vector>

using camo::Json;

namespace {

camo::Masking make_masking(bool relax, const Json& extra_config = Json::object()) {
    Json config = extra_config.is_object() ? extra_config : Json::object();
    camo::DetectionPolicy policy;
    policy.patterns = camo::load_patterns(config, true);
    policy.privacy.relax_strict_detection = relax;
    return camo::Masking(policy);
}

void check_checksum_identifiers() {
    struct Fixture {
        const char* valid;
        const char* invalid;
        const char* type;
    };
    const std::vector<Fixture> fixtures{
        {"12345678903", "12345678901", "de_steuer_id"},
        {"DE100000008", "DE100000009", "de_ust_idnr"},
        {"185077512345608", "185077512345600", "fr_nir"},
        {"100000017", "443061842", "fr_siren"},
        {"44306184100013", "44306184100014", "fr_siret"},
        {"12345678Z", "12345678A", "es_dni"},
        {"RSSMRA80A01H501U", "RSSMRA80A01H501A", "it_codice_fiscale"},
        {"10000000009", "10000000001", "it_partita_iva"},
        {"100000022", "100000021", "nl_bsn"},
        {"100000002", "100000003", "pt_nif"},
        {"198112189876", "198112189870", "sv_personnummer"},
        {"1000000008", "1000000009", "sv_organisationsnummer"},
        {"AB123456C", "", "uk_nino"},
        {"943 476 5919", "943 476 5910", "uk_nhs"},
        {"1234567808", "1234567800", "uk_utr"},
    };
    auto strict = make_masking(false);
    auto relaxed = make_masking(true);
    for (const auto& [valid, invalid, type] : fixtures) {
        const auto valid_text = std::string("value ") + valid + " end";
        const auto masked_valid = strict.mask(valid_text);
        BOOST_CHECK_MESSAGE(masked_valid != valid_text, "not masked: " << valid);
        BOOST_CHECK_MESSAGE(!masked_valid.contains(valid), "not removed: " << valid);
        BOOST_CHECK_MESSAGE(strict.counts.types.contains(type),
                            "wrong detector for " << valid << ": expected " << type);
        if (*invalid == '\0') continue;
        BOOST_CHECK_MESSAGE(strict.mask(invalid) == invalid, "invalid masked: " << invalid);
        const auto flagged_before = strict.counts.flagged;
        BOOST_CHECK_EQUAL(strict.mask(invalid), invalid);
        BOOST_CHECK_MESSAGE(strict.counts.flagged > flagged_before,
                            "invalid not flagged: " << invalid);
        const auto relaxed_out = relaxed.mask(invalid);
        BOOST_CHECK_MESSAGE(relaxed_out.contains("CAMO_"), "relaxed not masked: " << invalid);
    }
}

bool context_precedes_value(std::string_view prefix, camo::detail::id::ContextKind kind) {
    std::string text(prefix);
    text += "12345";
    return camo::detail::id::context_precedes(text, prefix.size(), kind);
}

} // namespace

BOOST_AUTO_TEST_CASE(identifier_checksum_and_shape_only_policy) {
    check_checksum_identifiers();
}

BOOST_AUTO_TEST_CASE(identifier_actions_disabled_and_allowlist) {
    auto flagged = make_masking(false, Json::parse(R"({
        "builtin_actions": {"fr_siren": "flag"}
    })"));
    const auto flagged_before = flagged.counts.flagged;
    BOOST_CHECK_EQUAL(flagged.mask("company 100000017"), "company 100000017");
    BOOST_CHECK_EQUAL(flagged.counts.flagged, flagged_before + 1);
    BOOST_CHECK_EQUAL(flagged.counts.masked, 0u);
    BOOST_CHECK(flagged.counts.types.contains("fr_siren"));

    auto explicit_flag = make_masking(false, Json::parse(R"({
        "patterns": {"marker": {"literal": "SECRET-MARK", "action": "flag"}}
    })"));
    const auto custom_before = explicit_flag.counts.flagged;
    BOOST_CHECK_EQUAL(explicit_flag.mask("x SECRET-MARK y"), "x SECRET-MARK y");
    BOOST_CHECK_EQUAL(explicit_flag.counts.flagged, custom_before + 1);

    auto redacted = make_masking(false, Json::parse(R"({
        "builtin_actions": {"fr_nir": "redact"}
    })"));
    BOOST_CHECK_EQUAL(redacted.mask("nir 185077512345608"), "nir [REDACTED]");

    auto disabled = make_masking(false, Json::parse(R"({
        "disabled": ["fr_nir"]
    })"));
    BOOST_CHECK_EQUAL(disabled.mask("nir 185077512345608"), "nir 185077512345608");
    BOOST_CHECK_EQUAL(disabled.counts.flagged, 0u);
    BOOST_CHECK_EQUAL(disabled.counts.masked, 0u);
    BOOST_CHECK_EQUAL(disabled.counts.redacted, 0u);

    auto allowlisted = make_masking(false, Json::parse(R"({
        "allowlist": {"builtin": {"fr_nir": ["185077512345608"]}}
    })"));
    BOOST_CHECK_EQUAL(allowlisted.mask("nir 185077512345608"), "nir 185077512345608");
    BOOST_CHECK_EQUAL(allowlisted.counts.masked, 0u);
    const auto other = allowlisted.mask("nir 285077512345655");
    BOOST_CHECK(other.contains("CAMO_"));
    BOOST_CHECK(!other.contains("285077512345655"));
}

BOOST_AUTO_TEST_CASE(identifier_iban_catalog) {
    auto masking = make_masking(false);
    for (const auto* iban : {"DE89370400440532013000", "GB29NWBK60161331926819",
                             "PL61109010140000071219812874", "FR1420041010050500013M02606",
                             "NL91ABNA0417164300", "ES9121000418450200051332",
                             "IT60X0542811101000000123456", "SE4550000000058398257466"}) {
        const auto out = masking.mask(iban);
        BOOST_CHECK_MESSAGE(out.starts_with("CAMO_"), iban);
    }
    for (const auto* iban : {"DE893704004405320130", "NL91ABNA041716430"}) {
        BOOST_CHECK_EQUAL(masking.mask(iban), iban);
    }
    const auto flagged_before = masking.counts.flagged;
    BOOST_CHECK_EQUAL(masking.mask("DE89370400440532013001"), "DE89370400440532013001");
    BOOST_CHECK(masking.counts.flagged > flagged_before);
    BOOST_CHECK_EQUAL(masking.mask("PL61109010140000071219812875"),
                      "PL61109010140000071219812875");
    auto relaxed = make_masking(true);
    BOOST_CHECK(relaxed.mask("DE89370400440532013001").starts_with("CAMO_"));
    BOOST_CHECK(relaxed.contains_secret("DE89370400440532013001", true));
    BOOST_CHECK(!relaxed.contains_secret("DE893704004405320130", true));
    auto strict_check = make_masking(false);
    BOOST_CHECK(!strict_check.contains_secret("DE89370400440532013001", true));
}

BOOST_AUTO_TEST_CASE(identifier_context_only_detectors) {
    auto masking = make_masking(false);
    for (const auto* with_context : {"identity card: AB1234567",
                                     "driving licence: D1234567"}) {
        const auto out = masking.mask(with_context);
        BOOST_CHECK(out.contains("CAMO_"));
        BOOST_CHECK(!out.contains("AB1234567"));
        BOOST_CHECK(!out.contains("D1234567"));
    }
    BOOST_CHECK(masking.counts.types.contains("identity_card"));
    BOOST_CHECK(masking.counts.types.contains("driving_licence"));
    BOOST_CHECK_EQUAL(masking.mask("AB1234567"), "AB1234567");
    BOOST_CHECK_EQUAL(masking.mask("D1234567"), "D1234567");

    const auto dashed = masking.mask("912-78-1234");
    BOOST_CHECK(dashed.contains("CAMO_"));
    BOOST_CHECK(!dashed.contains("912-78-1234"));
    BOOST_CHECK(masking.counts.types.contains("us_itin"));
    const auto qualified = masking.mask("ITIN 900700000");
    BOOST_CHECK(qualified.contains("CAMO_"));
    BOOST_CHECK(!qualified.contains("900700000"));
    BOOST_CHECK_EQUAL(masking.mask("900700000"), "900700000");
    BOOST_CHECK_EQUAL(masking.mask("912-12-1234"), "912-12-1234");
    BOOST_CHECK_EQUAL(masking.mask("patented 12345"), "patented 12345");
    const auto repeated_label = masking.mask("patented patente 12345");
    BOOST_CHECK(repeated_label.contains("CAMO_"));
    BOOST_CHECK(!repeated_label.contains("12345"));
    BOOST_CHECK_EQUAL(masking.mask("waiting 12345"), "waiting 12345");
    BOOST_CHECK_EQUAL(masking.mask("AB123456"), "AB123456");
    BOOST_CHECK_EQUAL(masking.mask("AB123456E"), "AB123456E");
}

BOOST_AUTO_TEST_CASE(identifier_context_lookup_edges) {
    using camo::detail::id::ContextKind;
    using camo::detail::id::context_kind_name;
    using camo::detail::id::context_precedes;

    BOOST_CHECK_EQUAL(std::string_view(context_kind_name(ContextKind::identity_card)),
                      "identity_card");
    BOOST_CHECK_EQUAL(std::string_view(context_kind_name(ContextKind::driving_licence)),
                      "driving_licence");
    BOOST_CHECK_EQUAL(std::string_view(context_kind_name(ContextKind::itin)), "itin");
    BOOST_CHECK_EQUAL(std::string_view(context_kind_name(static_cast<ContextKind>(255))), "");

    BOOST_CHECK(!context_precedes("identity card: 12345", 0, ContextKind::identity_card));
    BOOST_CHECK(context_precedes_value("identity card: ", ContextKind::identity_card));
    BOOST_CHECK(!context_precedes_value("identity card: ", ContextKind::driving_licence));
    BOOST_CHECK(context_precedes_value("DRIVING LICENCE: ", ContextKind::driving_licence));
    BOOST_CHECK(context_precedes_value("tax number: ", ContextKind::itin));

    // Boundary failures on both sides of a label, plus a valid later occurrence.
    BOOST_CHECK(!context_precedes_value("valid card ", ContextKind::identity_card));
    BOOST_CHECK(!context_precedes_value("identity cards ", ContextKind::identity_card));
    BOOST_CHECK(!context_precedes_value("patented ", ContextKind::driving_licence));
    BOOST_CHECK(!context_precedes_value("waiting ", ContextKind::itin));
    BOOST_CHECK(context_precedes_value("patented patente ", ContextKind::driving_licence));

    // Context must not span line breaks.
    BOOST_CHECK(!context_precedes_value("identity card\n", ContextKind::identity_card));
    BOOST_CHECK(!context_precedes_value("identity card\r", ContextKind::identity_card));

    // A label outside the 80-character same-line window is ignored; one inside
    // the window still matches even when the value starts well into the text.
    const std::string far_prefix = "identity card " + std::string(70, 'x');
    BOOST_CHECK(!context_precedes_value(far_prefix, ContextKind::identity_card));
    const std::string long_prefix = std::string(100, 'a') + " identity card ";
    BOOST_CHECK(context_precedes_value(long_prefix, ContextKind::identity_card));
}
