// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "api/protocol.hpp"
#include "core/credential_fingerprint.hpp"

#include <boost/test/unit_test.hpp>
#include <algorithm>
#include <fstream>
#include <stdexcept>
#include <string>
#include <tuple>
#include <vector>

using camo::Json;

BOOST_AUTO_TEST_CASE(secret_format_fixture) {
    std::ifstream input(std::string(CAMOAI_TEST_FIXTURES_DIR) + "/secret_formats.json");
    BOOST_REQUIRE(input.good());
    const auto fixture = Json::parse(input);
    for (const auto& sample : fixture.at("cases")) {
        const auto text = sample.at("text").get<std::string>();
        BOOST_TEST_CONTEXT(sample.at("id").get<std::string>()) {
            camo::Masking masking;
            const auto masked = masking.mask(text);
            if (sample.at("expected").get<bool>()) {
                const auto secret = sample.at("secret").get<std::string>();
                BOOST_CHECK(!masked.contains(secret));
                BOOST_CHECK(masked.contains("[REDACTED]"));
                BOOST_CHECK(masking.restore(masked) == masked);
            } else {
                BOOST_CHECK_EQUAL(masked, text);
                BOOST_CHECK_EQUAL(masking.restore(masked), text);
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(new_vendor_secret_builtins) {
    auto repeat = [](char c, std::size_t n) { return std::string(n, c); };
    const std::string azure = "abc1Q~" + repeat('A', 32);
    const std::vector<std::string> secrets = {
        "ATATT3" + repeat('A', 180),
        azure,
        "https://contoso.webhook.office.com/webhookb2/11111111-1111-1111-1111-111111111111@22222222-2222-2222-2222-222222222222/incomingwebhook/33333333333333333333333333333333/44444444-4444-4444-4444-444444444444",
        "SG." + repeat('A', 66),
        "shpat_" + repeat('a', 32),
        "dop_v1_" + repeat('a', 64),
        "ntn_12345678901" + repeat('A', 35),
        "lin_api_" + repeat('A', 40),
        "hvs." + repeat('A', 90),
        "PMAK-" + repeat('a', 24) + "-" + repeat('b', 34),
        "sq0atp-" + repeat('A', 22),
        "dapi" + repeat('a', 32),
        "glsa_" + repeat('A', 32) + "_" + repeat('a', 8),
        "dckr_pat_" + repeat('A', 27),
        "dp.pt." + repeat('A', 43),
        "ops_eyJ" + repeat('A', 250),
        repeat('a', 32) + "-us1",
        "gsk_" + repeat('A', 52),
        "pplx-" + repeat('A', 48),
        "pk." + repeat('A', 60) + "." + repeat('B', 22),
    };
    const std::vector<std::string> lookalikes = {
        "gsk_short",
        "ATATT3" + repeat('A', 100),
        "SG." + repeat('A', 60),
        "shpat_" + repeat('a', 31),
        "dop_v1_" + repeat('a', 63),
        "ntn_1234567890" + repeat('A', 35),
        "lin_api_" + repeat('A', 39),
        "hvs." + repeat('A', 89),
        "PMAK-" + repeat('a', 24) + "-" + repeat('b', 33),
        "sq0atp-" + repeat('A', 21),
        "dapi" + repeat('a', 31),
        "glsa_" + repeat('A', 32) + "_" + repeat('a', 7),
        "dckr_pat_" + repeat('A', 26),
        "dp.pt." + repeat('A', 42),
        "ops_eyJ" + repeat('A', 200),
        repeat('a', 32),
        "pplx-" + repeat('A', 47),
        "pk." + repeat('A', 59) + "." + repeat('B', 21),
        "x" + azure,
    };
    for (const auto& secret : secrets) {
        camo::Masking masking;
        const auto text = "Key " + secret + " is active.";
        const auto masked = masking.mask(text);
        BOOST_TEST_CONTEXT(secret.substr(0, 24)) {
            BOOST_CHECK(!masked.contains(secret));
            BOOST_CHECK(masked.contains("[REDACTED]"));
            BOOST_CHECK_EQUAL(masking.restore(masked), masked);
        }
    }
    for (const auto& text : lookalikes)
        BOOST_CHECK_EQUAL(camo::Masking().mask(text), text);
}

BOOST_AUTO_TEST_CASE(prose_pii_fixture) {
    std::ifstream input(std::string(CAMOAI_TEST_FIXTURES_DIR) + "/prose_pii.json");
    BOOST_REQUIRE(input.good());
    const auto fixture = Json::parse(input);
    for (const auto& sample : fixture.at("cases")) {
        const auto text = sample.at("text").get<std::string>();
        BOOST_TEST_CONTEXT(sample.at("id").get<std::string>()) {
            camo::Masking masking;
            const auto masked = masking.mask(text);
            if (sample.at("gold").empty()) {
                BOOST_CHECK_EQUAL(masked, text);
                BOOST_CHECK_EQUAL(masking.restore(masked), text);
            } else {
                for (const auto& value : sample.at("gold"))
                    BOOST_CHECK(!masked.contains(value.get<std::string>()));
                BOOST_CHECK(masked.contains("CAMO_"));
                BOOST_CHECK(masking.restore(masked) == text);
            }
            for (const auto& value : sample.at("unrelated"))
                BOOST_CHECK(masked.contains(value.get<std::string>()));
        }
    }
}

BOOST_AUTO_TEST_CASE(multilingual_local_pii_fixture) {
    std::ifstream input(std::string(CAMOAI_TEST_FIXTURES_DIR) + "/multilingual_local_pii.json");
    BOOST_REQUIRE(input.good());
    const auto fixture = Json::parse(input);
    for (const auto& sample : fixture.at("cases")) {
        const auto text = sample.at("text").get<std::string>();
        BOOST_TEST_CONTEXT(sample.at("id").get<std::string>()) {
            camo::Masking masking;
            const auto masked = masking.mask(text);
            for (const auto& value : sample.at("gold"))
                BOOST_CHECK(!masked.contains(value.get<std::string>()));
            for (const auto& value : sample.at("unrelated"))
                BOOST_CHECK(masked.contains(value.get<std::string>()));
            BOOST_CHECK_EQUAL(masking.restore(masked), text);
        }
    }
}

BOOST_AUTO_TEST_CASE(deterministic_pii_detection) {
    camo::Masking masking;
    const std::vector<std::string> valid = {
        "+1-415-555-0134", "+44 20 7946 0958", "+48 22 123 45 67",
        "(415) 555-0134", "415-555-0134", "415.555.0134",
        "22-123-45-67", "22 123 45 67", "123-4567",
        "+1-415-555-0134 x123", "001 44 20 7946 0958",
        "+48 22 123 45 67 ext. 12",
        "203.0.113.10", "10.1.2.3", "2001:db8::1", "fe80::1ff:fe23:4567:890a",
        "4111 1111 1111 1111", "4111-1111-1111-1111",
        "DE89370400440532013000", "DE89 3704 0044 0532 0130 00",
        "GB29NWBK60161331926819", "PL61109010140000071219812874",
        "44051401359", "5260250995", "526-025-09-95", "123456785",
        "12345678512347", "536-90-4399"
    };
    for (const auto& value : valid) {
        const auto masked = masking.mask(value);
        BOOST_TEST_CONTEXT(value) {
            BOOST_CHECK(masked != value);
            BOOST_CHECK(!masked.contains(value));
            BOOST_CHECK_EQUAL(masking.restore(masked), value);
        }
    }
    const std::vector<std::string> invalid = {
        "+12", "+0123456789", "+1234567890123456", "256.1.1.1", "1.2.3",
        "01.2.3.4", "version 1.2.3.4", "v1.2.3.4", "127.0.0.1", "0.0.0.0",
        "2001:db8:::1", "12:30:45", "::1", "::", "4111111111111112",
        "1234567890123456", "DE89370400440532013001", "PL61109010140000071219812875",
        "44051401358", "44051401359x", "5260250996", "123456786", "000-12-3456",
        "666-12-3456", "123-00-3456", "123-45-0000", "order-id=1234567850",
        "version 2024-13-01", "(111) 111-1111", "111-111-1111", "+1111111"
    };
    for (const auto& value : invalid) {
        BOOST_TEST_CONTEXT(value) BOOST_CHECK_EQUAL(masking.mask(value), value);
    }
    const auto redact = camo::load_patterns(Json::parse(
        R"({"builtin_actions":{"phone":"redact","ipv4":"redact"}})"));
    camo::Masking chosen(redact);
    BOOST_CHECK_EQUAL(chosen.mask("call +1-415-555-0134 from 203.0.113.10"),
                      "call [REDACTED] from [REDACTED]");
    const auto disabled = camo::load_patterns(Json::parse(R"({"disabled":["phone","ipv4"]})"));
    camo::Masking disabled_masking(disabled);
    BOOST_CHECK_EQUAL(disabled_masking.mask("call +1-415-555-0134 from 203.0.113.10"),
                      "call +1-415-555-0134 from 203.0.113.10");
}

BOOST_AUTO_TEST_CASE(gateway_credential_fingerprint_is_keyed) {
    const auto key = camo::parse_pseudonym_key(std::string(64, 'a'));
    const auto rotated = camo::parse_pseudonym_key(std::string(64, 'b'));
    const auto open = camo::gateway_credential_fingerprint("open", key);
    BOOST_REQUIRE_EQUAL(open.size(), 64u);
    BOOST_CHECK(open.find_first_not_of("0123456789abcdef") == std::string::npos);
    BOOST_CHECK_EQUAL(open, "28ed04c44cdd8356b893a99f5009e743fbf218a8135615b92a3b5ab978677ced");
    BOOST_CHECK_EQUAL(open, camo::gateway_credential_fingerprint("open", key));
    BOOST_CHECK(open != camo::gateway_credential_fingerprint("scoped", key));
    BOOST_CHECK(open != camo::gateway_credential_fingerprint("open", rotated));
    BOOST_CHECK(open != camo::gateway_credential_fingerprint("open"));
    BOOST_CHECK(camo::gateway_credential_fingerprint("", key).empty());
    const auto ephemeral = camo::gateway_credential_fingerprint("open");
    BOOST_CHECK_EQUAL(ephemeral, camo::gateway_credential_fingerprint("open"));
    BOOST_CHECK(ephemeral != open);
}
