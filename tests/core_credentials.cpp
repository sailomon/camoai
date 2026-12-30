// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "api/mcp.hpp"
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

BOOST_AUTO_TEST_CASE(credential_context_detection) {
    camo::Masking masking;
    const auto smtp = "AbCdEfGhIjKlMn";
    const auto presented = "presented-value-1234567890";
    const auto text = std::string(
        "presented_key=") + presented + " smtp_secret=" + smtp +
        " password_policy=strong token_count=42 public_key=visible "
        "\"smtp_secret\": \"quoted-secret\"";
    const auto masked = masking.mask(text);
    BOOST_CHECK(!masked.contains(smtp));
    BOOST_CHECK(!masked.contains(presented));
    BOOST_CHECK(!masked.contains("quoted-secret"));
    BOOST_CHECK(masked.contains("password_policy=strong"));
    BOOST_CHECK(masked.contains("token_count=42"));
    BOOST_CHECK(masked.contains("public_key=visible"));
    BOOST_CHECK(masked.contains("presented_key=[REDACTED]"));
    BOOST_CHECK(masked.contains("smtp_secret=[REDACTED]"));
    BOOST_CHECK(masked.contains("\"smtp_secret\": \"[REDACTED]\""));
    BOOST_CHECK(masking.restore(masked) == masked);

    const auto credentials = std::make_shared<camo::CredentialSettings>(camo::load_credentials(Json{
        {"credentials", {{"fields", Json::array({"smtp_secret", "custom_token"})}, {"min_length", 6}}}
    }));
    const auto patterns = camo::load_patterns(Json::object(), false, credentials.get());
    camo::DetectionPolicy policy;
    policy.patterns = patterns;
    policy.credentials = credentials;
    camo::Masking configured(policy);
    BOOST_CHECK(configured.mask("custom_token=abcdef") == "custom_token=[REDACTED]");
    BOOST_CHECK(configured.mask("custom_token=abc") == "custom_token=abc");
    BOOST_CHECK(configured.mask("api_key=abcdef") == "api_key=abcdef");

    Json native = Json::parse(R"({
        "model":"mock",
        "messages":[{"role":"user","content":"hello"}],
        "tools":[{"type":"function","function":{"name":"read"}}]
    })");
    camo::Masking default_masking;
    camo::mask_request(native, default_masking);
    Json call = Json::parse(R"({"model":"mock","input":[{"type":"function_call","arguments":"{\"smtp_secret\":\"AbCdEfGhIjKlMn\",\"safe\":\"ok\"}"}]})");
    BOOST_CHECK(!camo::mask_native(call, default_masking, camo::Api::responses));
    const auto outbound = call.dump();
    BOOST_CHECK(!outbound.contains(smtp));
    BOOST_CHECK(outbound.contains("smtp_secret"));
    BOOST_CHECK(outbound.contains("safe"));
    const auto args = Json::parse(call["input"][0]["arguments"].get<std::string>());
    BOOST_CHECK(args["smtp_secret"] == "[REDACTED]");
    BOOST_CHECK(args["safe"] == "ok");
    camo::restore_native(call, default_masking);
    const auto restored = Json::parse(call["input"][0]["arguments"].get<std::string>());
    BOOST_CHECK(restored["smtp_secret"] == "[REDACTED]");
}

BOOST_AUTO_TEST_CASE(credentials_redacted_by_default_with_explicit_overrides) {
    camo::Masking defaults;
    const std::string smtp = "AbCdEfGhIjKlMn";
    const std::string presented = "presented-value-1234567890";
    const std::string db_password = "SyntheticDbPass123";
    const std::string text = "presented_key=" + presented + " smtp_secret=" + smtp +
        " dsn=postgresql://bench:" + db_password + "@db.example.invalid:5432/app "
        "AKIA0000000000000000";
    const auto masked = defaults.mask(text);
    for (const auto* secret_value : {presented.c_str(), smtp.c_str(), db_password.c_str(),
             "AKIA0000000000000000"})
        BOOST_CHECK(!masked.contains(secret_value));
    BOOST_CHECK(masked.contains("[REDACTED]"));
    BOOST_CHECK(masked.contains("presented_key=[REDACTED]"));
    BOOST_CHECK(masked.contains("smtp_secret=[REDACTED]"));
    BOOST_CHECK(masked.find("CAMO_") == std::string::npos);
    BOOST_CHECK(defaults.restore(masked) == masked);
    const auto mail_token = defaults.mask("alice@example.org");
    BOOST_CHECK(mail_token.starts_with("CAMO_"));
    BOOST_CHECK(defaults.restore(mail_token) == "alice@example.org");

    Json tool_body = Json::parse(R"({
        "model": "mock",
        "messages": [
            {"role": "user", "content": "save"},
            {"role": "assistant", "content": null, "tool_calls": [{"id": "call_1", "type": "function",
             "function": {"name": "save", "arguments": "{\"presented_key\":\"presented-value-1234567890\",\"smtp_secret\":\"AbCdEfGhIjKlMn\",\"safe\":\"ok\"}"}}]},
            {"role": "tool", "tool_call_id": "call_1", "content": "{\"dsn\":\"postgresql://bench:SyntheticDbPass123@db.example.invalid:5432/app\",\"safe\":\"ok\"}"}
        ]
    })");
    camo::Masking tool_masking;
    camo::mask_request(tool_body, tool_masking);
    const auto outbound = tool_body.dump();
    for (const auto* secret_value : {presented.c_str(), smtp.c_str(), db_password.c_str()})
        BOOST_CHECK(!outbound.contains(secret_value));
    BOOST_CHECK(outbound.contains("[REDACTED]"));
    const auto arguments = Json::parse(tool_body["messages"][1]["tool_calls"][0]["function"]["arguments"].get<std::string>());
    BOOST_CHECK(arguments.at("presented_key") == "[REDACTED]");
    BOOST_CHECK(arguments.at("smtp_secret") == "[REDACTED]");
    BOOST_CHECK(arguments.at("safe") == "ok");
    const auto tool_result = Json::parse(tool_body["messages"][2]["content"].get<std::string>());
    BOOST_CHECK(tool_result.at("dsn") == "[REDACTED]");
    BOOST_CHECK(tool_result.at("safe") == "ok");
    BOOST_CHECK(tool_masking.restore(outbound) == outbound);

    const auto credentials = std::make_shared<camo::CredentialSettings>(camo::load_credentials(Json::parse(R"({
        "credentials": {"action": "mask"}
    })")));
    const auto pattern_config = Json::parse(R"({
        "builtin_actions": {"connection_string": "mask", "credential": "mask", "aws": "mask"}
    })");
    camo::DetectionPolicy policy;
    policy.patterns = camo::load_patterns(pattern_config, false, credentials.get());
    policy.credentials = credentials;
    camo::Masking reversible(policy);
    const auto restored = reversible.mask(text);
    BOOST_CHECK(restored.contains("CAMO_"));
    BOOST_CHECK(!restored.contains(presented));
    BOOST_CHECK(!restored.contains(smtp));
    BOOST_CHECK(!restored.contains(db_password));
    BOOST_CHECK(reversible.restore(restored) == text);
}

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
            camo::Masking masking(
                camo::load_patterns(Json::parse(R"({"enabled":["calendar_date"]})")));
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

BOOST_AUTO_TEST_CASE(default_disabled_calendar_date_can_be_enabled) {
    const std::string text = "Date of birth: 1990-01-01";
    camo::Masking defaults;
    BOOST_CHECK_EQUAL(defaults.mask(text), text);

    camo::Masking enabled(
        camo::load_patterns(Json::parse(R"({"enabled":["calendar_date"]})")));
    const auto masked = enabled.mask(text);
    BOOST_CHECK(masked != text);
    BOOST_CHECK(!masked.contains("1990-01-01"));
    BOOST_CHECK_EQUAL(enabled.restore(masked), text);

    camo::Masking disabled(
        camo::load_patterns(Json::parse(R"({"disabled":["calendar_date"],"enabled":["calendar_date"]})")));
    BOOST_CHECK_EQUAL(disabled.mask(text), text);
}

BOOST_AUTO_TEST_CASE(multilingual_local_pii_fixture) {
    std::ifstream input(std::string(CAMOAI_TEST_FIXTURES_DIR) + "/multilingual_local_pii.json");
    BOOST_REQUIRE(input.good());
    const auto fixture = Json::parse(input);
    for (const auto& sample : fixture.at("cases")) {
        const auto text = sample.at("text").get<std::string>();
        BOOST_TEST_CONTEXT(sample.at("id").get<std::string>()) {
            camo::Masking masking(
                camo::load_patterns(Json::parse(R"({"enabled":["nl_bsn","regon"]})")));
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
    camo::Masking masking(
        camo::load_patterns(Json::parse(R"({"enabled":["nl_bsn","regon"]})")));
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

BOOST_AUTO_TEST_CASE(vendor_secret_boundary_regressions) {
    auto repeat = [](char c, std::size_t n) { return std::string(n, c); };

    const std::string docker = "dckr_pat_" + repeat('A', 26) + "-";
    const std::string azure = "abc1Q~" + repeat('A', 34);
    camo::Masking masking;
    BOOST_CHECK_EQUAL(masking.mask(docker), "[REDACTED]");
    BOOST_CHECK_EQUAL(masking.mask(docker + " tail"), "[REDACTED] tail");
    BOOST_CHECK_EQUAL(masking.mask("\"" + docker + "\""), "\"[REDACTED]\"");
    BOOST_CHECK_EQUAL(masking.mask(docker + "Z"), docker + "Z");

    BOOST_CHECK_EQUAL(masking.mask(azure), "[REDACTED]");
    BOOST_CHECK_EQUAL(masking.mask(azure + "."), "[REDACTED].");
    BOOST_CHECK_EQUAL(masking.mask(azure + ". tail"), "[REDACTED]. tail");
    BOOST_CHECK_EQUAL(masking.mask(azure + ".extra"), azure + ".extra");
    BOOST_CHECK_EQUAL(masking.mask("x" + azure), "x" + azure);
}

BOOST_AUTO_TEST_CASE(phone_pair_split_matches_individual_masks) {
    const auto key = camo::parse_pseudonym_key(std::string(64, 'a'));
    camo::Masking masking(camo::default_patterns(), {}, key, "phone-pair");
    const std::string first = "+14155552671";
    const std::string second = "00442071234567";
    const auto masked_first = masking.mask(first);
    const auto masked_second = masking.mask(second);
    BOOST_CHECK(masked_first.starts_with("CAMO_"));
    BOOST_CHECK(masked_second.starts_with("CAMO_"));
    BOOST_CHECK_NE(masked_first, masked_second);
    BOOST_CHECK_EQUAL(masking.mask(first + " " + second), masked_first + " " + masked_second);
    BOOST_CHECK_EQUAL(masking.mask(first + " 90210"), masked_first + " 90210");
}

BOOST_AUTO_TEST_CASE(credential_context_keeps_stronger_content_actions) {
    const auto credentials = std::make_shared<camo::CredentialSettings>(camo::load_credentials(Json{
        {"credentials", {{"action", "mask"}}}
    }));
    const auto pattern_config = Json::parse(R"({
        "patterns": {"restricted": {"literal": "Project [A]+", "action": "block"}}
    })");
    camo::DetectionPolicy policy;
    policy.patterns = camo::load_patterns(pattern_config, false, credentials.get());
    policy.credentials = credentials;
    camo::Masking masking(policy);
    for (const auto* arguments : {
             R"({"note":"Project [A]+"})",
             R"({"password":"Project [A]+"})",
             R"({"password":["safe","Project [A]+"]})"}) {
        Json request = Json{{"model", "mock"}, {"input", Json::array({
            {{"type", "function_call"}, {"arguments", std::string(arguments)}}})}};
        BOOST_CHECK_THROW(camo::mask_native(request, masking, camo::Api::responses), camo::PolicyBlocked);
    }
    Json mcp = Json::parse(R"({
        "jsonrpc":"2.0","id":1,"method":"tools/call",
        "params":{"name":"save","arguments":{"password":["safe","Project [A]+"]}}
    })");
    BOOST_CHECK_THROW(camo::prepare_mcp(mcp, masking), camo::PolicyBlocked);

    const std::string aws = "AKIA0000000000000000";
    Json native = Json{{"model", "mock"}, {"input", Json::array({
        {{"type", "function_call"}, {"arguments", Json{{"password", aws}}.dump()}}})}};
    camo::Masking native_masking(policy);
    camo::mask_native(native, native_masking, camo::Api::responses);
    const auto native_args = Json::parse(native["input"][0]["arguments"].get<std::string>());
    BOOST_CHECK_EQUAL(native_args.at("password"), "[REDACTED]");
    BOOST_CHECK_EQUAL(native_masking.counts.redacted, 1u);
    BOOST_CHECK_EQUAL(native_masking.counts.masked, 0u);

    Json array = Json{{"model", "mock"}, {"input", Json::array({
        {{"type", "function_call"}, {"arguments", Json{{"password", Json::array({aws, "abcdef"})}}.dump()}}})}};
    camo::Masking array_masking(policy);
    camo::mask_native(array, array_masking, camo::Api::responses);
    const auto array_args = Json::parse(array["input"][0]["arguments"].get<std::string>());
    BOOST_CHECK_EQUAL(array_args.at("password")[0], "[REDACTED]");
    BOOST_CHECK_NE(array_args.at("password")[1], "abcdef");
    BOOST_CHECK_EQUAL(array_masking.counts.redacted, 1u);
    BOOST_CHECK_EQUAL(array_masking.counts.masked, 1u);

    Json mcp_redact = Json::parse(R"({
        "jsonrpc":"2.0","id":1,"method":"tools/call",
        "params":{"name":"save","arguments":{"password":"AKIA0000000000000000"}}
    })");
    camo::Masking mcp_masking(policy);
    camo::prepare_mcp(mcp_redact, mcp_masking);
    BOOST_CHECK_EQUAL(mcp_redact["params"]["arguments"]["password"], "[REDACTED]");
    BOOST_CHECK_EQUAL(mcp_masking.counts.redacted, 1u);
    BOOST_CHECK_EQUAL(mcp_masking.counts.masked, 0u);
}

BOOST_AUTO_TEST_CASE(credential_field_validation_matches_schema) {
    BOOST_CHECK_THROW(camo::load_credentials(Json{{"credentials", {
        {"fields", Json::array({"abc", "ABC"})}}}}), std::invalid_argument);
    BOOST_CHECK_THROW(camo::load_credentials(Json{{"credentials", {
        {"fields", Json::array({"password"})},
        {"additional_fields", Json::array({"PASSWORD"})}}}}), std::invalid_argument);
    Json max_additional = Json::array();
    for (int i = 0; i < 182; ++i) max_additional.push_back("extra" + std::to_string(i));
    const auto loaded = camo::load_credentials(Json{{"credentials", {
        {"additional_fields", max_additional}}}});
    BOOST_CHECK_EQUAL(loaded.fields.size(), 256u);
    max_additional.push_back("extra182");
    BOOST_CHECK_THROW(camo::load_credentials(Json{{"credentials", {
        {"additional_fields", max_additional}}}}), std::invalid_argument);
    Json fields = Json::array();
    for (int i = 0; i < 200; ++i) fields.push_back("field" + std::to_string(i));
    Json additional = Json::array();
    for (int i = 0; i < 56; ++i) additional.push_back("extra" + std::to_string(i));
    BOOST_CHECK_EQUAL(camo::load_credentials(Json{{"credentials", {
        {"fields", fields}, {"additional_fields", additional}}}}).fields.size(), 256u);
    additional.push_back("extra56");
    BOOST_CHECK_THROW(camo::load_credentials(Json{{"credentials", {
        {"fields", fields}, {"additional_fields", additional}}}}), std::invalid_argument);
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
