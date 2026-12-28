// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "api/protocol.hpp"
#include "api/mcp.hpp"
#include "core/credential_fingerprint.hpp"

#include <boost/test/unit_test.hpp>
#include <algorithm>
#include <fstream>
#include <stdexcept>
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

BOOST_AUTO_TEST_CASE(record_id_layouts) {
    for (const std::string text : {
             "customer_id,qty\nKX-101,20\nKX-102,12\n,5\nKX-104,7\nKX-105,8",
             "customer_id,qty\n,1\nKX-102,12\nKX-103,14",
             "customer_id,qty\nKX-101,20\n,5\nKX-102,12\nrequest_id,qty\nREQ-101,7\nREQ-102,8"}) {
        camo::Masking masking;
        const auto masked = masking.mask(text);
        BOOST_CHECK(!masked.contains("KX-"));
        if (text.contains("request_id")) BOOST_CHECK(masked.ends_with("request_id,qty\nREQ-101,7\nREQ-102,8"));
        BOOST_CHECK_EQUAL(masking.restore(masked), text);
    }
    for (const std::string text : {
             "customer_id,qty,year\nKX-101,12,2025\nKX-102,14,2026",
             "| Record ID | count |\n| --- | ---: |\n| KX-101 | 12 |\n| KX-102 | 14 |",
             "qty=12; customer_id=KX-101\r\nqty=14; customer_id=KX-102",
             "Patient: KX-101\nPatient: KX-102"}) {
        camo::Masking masking;
        const auto masked = masking.mask(text);
        BOOST_CHECK(!masked.contains("KX-101"));
        BOOST_CHECK(!masked.contains("KX-102"));
        for (auto number : {"12", "14", "2025", "2026"})
            if (text.contains(number)) BOOST_CHECK(masked.contains(number));
        BOOST_CHECK_EQUAL(masking.restore(masked), text);
    }
    for (const std::string text : {
             "request_id,tool_call_id,year\nKX-101,call-123,2025\nKX-102,call-124,2026",
             "SKU,qty,price\nKX-101,100,12.25\nKX-102,200,14.25",
             "customer_id,qty\nKX-101,12\n\nKX-102,14",
             "customer_id=KX-101\nrequest_id=KX-102"}) {
        camo::Masking masking;
        BOOST_CHECK_EQUAL(masking.mask(text), text);
    }
}

BOOST_AUTO_TEST_CASE(record_id_detection) {
    camo::Masking masking;
    const std::string text =
        "Customer reference CUST-48392, invoice number INV-2026-0147, "
        "patient record MRN-77831, case file CASE-2026-778 and record number REC-10294.";
    const auto masked = masking.mask(text);
    for (const auto* value : {"CUST-48392", "INV-2026-0147", "MRN-77831", "CASE-2026-778", "REC-10294"}) {
        BOOST_TEST_CONTEXT(value) {
            BOOST_CHECK(!masked.contains(value));
            BOOST_CHECK(masked.contains("CAMO_"));
        }
    }
    BOOST_CHECK_EQUAL(masking.restore(masked), text);
    const std::string untouched =
        "Order 42 ships on Tuesday in version 1.2.3; request id req-12345 stays intact.";
    BOOST_CHECK_EQUAL(masking.mask(untouched), untouched);
    Json request = camo::parse_json(R"({
        "model":"example",
        "messages":[
            {"role":"user","content":"Save the record."},
            {"role":"assistant","content":null,"tool_calls":[{"id":"call_1","type":"function",
              "function":{"name":"save","arguments":"{\"invoice\":{\"id\":\"INV-70031\"},\"safe\":\"keep\"}"}}]}
        ]
    })");
    camo::mask_request(request, masking);
    const auto serialized = request.dump();
    BOOST_CHECK(!serialized.contains("INV-70031"));
    BOOST_CHECK(serialized.contains("\"id\":\"call_1\""));
    const auto sent = camo::parse_json(request.at("messages")[1].at("tool_calls")[0].at("function").at("arguments").get<std::string>());
    BOOST_CHECK(sent.at("invoice").at("id").get<std::string>().starts_with("CAMO_"));
    BOOST_CHECK(sent.at("safe") == "keep");
    const std::vector<std::string> invoice_path{"invoice", "id"};
    const auto* field = masking.json_context_field("id", invoice_path);
    BOOST_REQUIRE(field != nullptr);
    BOOST_CHECK_EQUAL(field->name, "record_id");
    const std::vector<std::string> request_path{"request", "id"};
    BOOST_CHECK(masking.json_context_field("id", request_path) == nullptr);
    const std::vector<std::string> alias_path{"invoice_number"};
    BOOST_CHECK(masking.json_context_field("invoice_number", alias_path) != nullptr);
}

BOOST_AUTO_TEST_CASE(application_number_record_ids) {
    camo::Masking masking;
    const std::string text =
        "The case originated in an application (no. 10424/05) against the Republic of Turkey. "
        "It also concerns two applications (nos. 8319/07 and 11449/07), "
        "applications (nos. 45825/99, 45826/99 and 45827/99), "
        "cases registered under file nos. 36529/97 and 37393/97, "
        "and an appeal (App. No. 34127/03).";
    const auto masked = masking.mask(text);
    for (const auto* value : {"10424/05", "8319/07", "11449/07", "45825/99", "45826/99",
                              "45827/99", "36529/97", "37393/97", "34127/03"}) {
        BOOST_TEST_CONTEXT(value) {
            BOOST_CHECK(!masked.contains(value));
            BOOST_CHECK(masked.contains("CAMO_"));
        }
    }
    BOOST_CHECK_EQUAL(masking.restore(masked), text);
    const std::string untouched =
        "Dates 12/05/2024 and 1998/99, ratio 10424/05/06, version 2026/01, "
        "and citation no. 46410/99 remain intact.";
    BOOST_CHECK_EQUAL(masking.mask(untouched), untouched);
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
        "version 2024-01-01", "(111) 111-1111", "111-111-1111", "+1111111"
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
