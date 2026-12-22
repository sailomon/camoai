// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "protocol.hpp"
#include "mcp.hpp"

#include <boost/test/unit_test.hpp>
#include <algorithm>
#include <fstream>
#include <stdexcept>
#include <tuple>
#include <vector>

using camo::Json;

BOOST_AUTO_TEST_CASE(multimodal_text_inspection_and_media_policy) {
    const auto request = [&] {
        return camo::parse_json(R"({
            "model":"mock",
            "messages":[{"role":"user","content":[
                {"type":"text","text":"Contact alice@example.org"},
                {"type":"image_url","image_url":{"url":"https://example.com/scan.png"}}
            ]}]
        })");
    };

    // Default reject mode inspects sibling text before returning unsupported.
    auto rejected = request();
    camo::Masking reject_masking;
    BOOST_CHECK_THROW(camo::mask_request(rejected, reject_masking), std::invalid_argument);
    const auto rejected_text = rejected.dump();
    BOOST_CHECK(rejected_text.find("alice@example.org") == std::string::npos);
    BOOST_CHECK(rejected_text.contains("CAMO_"));
    BOOST_CHECK(rejected_text.contains("image_url"));

    // A policy block in sibling text wins over unsupported media.
    const auto deny = camo::load_patterns(Json{{"patterns", {{"deny", {{"literal", "DENY"}, {"action", "block"}}}}}});
    camo::Masking deny_masking(deny);
    Json blocked = camo::parse_json(R"({
        "model":"mock",
        "messages":[{"role":"user","content":[
            {"type":"image_url","image_url":{"url":"https://example.com/scan.png"}},
            {"type":"text","text":"DENY alice@example.org"}
        ]}]
    })");
    BOOST_CHECK_THROW(camo::mask_request(blocked, deny_masking), camo::PolicyBlocked);

    // Explicit strip mode removes uninspectable media and forwards masked text.
    camo::DetectionPolicy strip_policy{camo::default_patterns()};
    strip_policy.privacy.media = camo::PrivacySettings::Media::strip;
    camo::Masking strip_masking(strip_policy);
    auto stripped = request();
    BOOST_CHECK(!camo::mask_request(stripped, strip_masking));
    const auto outbound = stripped.dump();
    BOOST_CHECK(outbound.find("image_url") == std::string::npos);
    BOOST_CHECK(outbound.find("alice@example.org") == std::string::npos);
    BOOST_CHECK(outbound.contains("CAMO_"));
    const auto restored = camo::parse_json(outbound);
    BOOST_CHECK_EQUAL(
        strip_masking.restore(restored["messages"][0]["content"][0]["text"].get<std::string>()),
        "Contact alice@example.org");

    Json only_media = camo::parse_json(R"({
        "model":"mock",
        "messages":[{"role":"user","content":[
            {"type":"image_url","image_url":{"url":"https://example.com/scan.png"}}
        ]}]
    })");
    BOOST_CHECK_THROW(camo::mask_request(only_media, strip_masking), std::invalid_argument);

    // Responses/Messages native blocks and Gemini inline media follow the same policy.
    Json native = camo::parse_json(R"({
        "model":"mock",
        "input":[{"type":"message","role":"user","content":[
            {"type":"input_text","text":"mail alice@example.org"},
            {"type":"input_image","image_url":"data:image/png;base64,AAAA"}
        ]}]
    })");
    camo::Masking native_reject;
    BOOST_CHECK_THROW(camo::mask_native(native, native_reject, camo::Api::responses), std::invalid_argument);
    BOOST_CHECK(native.dump().find("alice@example.org") == std::string::npos);
    BOOST_CHECK(native.dump().contains("CAMO_"));

    Json native_strip = camo::parse_json(R"({
        "model":"mock",
        "input":[{"type":"message","role":"user","content":[
            {"type":"input_text","text":"mail alice@example.org"},
            {"type":"input_image","image_url":"data:image/png;base64,AAAA"}
        ]}]
    })");
    camo::Masking native_strip_masking(strip_policy);
    BOOST_CHECK(!camo::mask_native(native_strip, native_strip_masking, camo::Api::responses));
    BOOST_CHECK(native_strip.dump().find("input_image") == std::string::npos);
    BOOST_CHECK(native_strip.dump().find("alice@example.org") == std::string::npos);

    Json gemini = camo::parse_json(R"({
        "contents":[{"role":"user","parts":[
            {"text":"mail alice@example.org"},
            {"inlineData":{"mimeType":"image/png","data":"AAAA"}}
        ]}]
    })");
    camo::Masking gemini_strip(strip_policy);
    BOOST_CHECK(!camo::mask_native(gemini, gemini_strip, camo::Api::gemini));
    BOOST_CHECK(gemini.dump().find("inlineData") == std::string::npos);
    BOOST_CHECK(gemini.dump().find("alice@example.org") == std::string::npos);
    BOOST_CHECK(gemini.dump().contains("CAMO_"));

    // Media-shaped root objects are rejected rather than bypassing sibling masking.
    Json root_media = camo::parse_json(R"({
        "model":"mock",
        "input":[{"type":"message","role":"user","content":"mail alice@example.org"}],
        "inlineData":{"mimeType":"image/png","data":"AAAA"}
    })");
    BOOST_CHECK_THROW(camo::mask_native(root_media, native_strip_masking, camo::Api::responses),
                      std::invalid_argument);
    Json embedded_media = camo::parse_json(R"({
        "model":"mock",
        "messages":[{"role":"user","content":null,"tool_calls":[{"id":"c","type":"function",
          "function":{"name":"save","arguments":"{\"image_url\":\"x\",\"secret\":\"alice@example.org\"}"}}]}]
    })");
    BOOST_CHECK_THROW(camo::mask_request(embedded_media, strip_masking), std::invalid_argument);

    Json mcp_root_media = camo::parse_json(R"({
        "jsonrpc":"2.0","id":1,"method":"tools/call",
        "params":{"name":"read_file","arguments":{"path":"alice@example.org"},
                  "type":"image","data":"AAAA"}
    })");
    BOOST_CHECK_THROW(camo::prepare_mcp(mcp_root_media, strip_masking), std::invalid_argument);

    Json schema_request = camo::parse_json(R"({
        "model":"mock",
        "input":[{"type":"message","role":"user","content":"mail alice@example.org"}],
        "tools":[{"type":"function","name":"save","parameters":{
            "type":"object","properties":{"image_url":{"type":"string"}}}}]
    })");
    BOOST_CHECK(!camo::mask_native(schema_request, native_strip_masking, camo::Api::responses));
    BOOST_CHECK(schema_request.dump().find("alice@example.org") == std::string::npos);
    BOOST_CHECK(schema_request.dump().find("\"image_url\"") != std::string::npos);

    Json mcp_schema_result = camo::parse_json(R"({
        "jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"save","inputSchema":{
            "type":"object","properties":{"blob":{"type":"string"}}}}]}
    })");
    camo::protect_mcp_result(mcp_schema_result, strip_masking, Json(1));
    BOOST_CHECK(mcp_schema_result.dump().find("\"blob\"") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(autoreview_round2_evidence_and_context_fixes) {
    camo::Masking masking;
    // contains_secret must validate the record_id captured value, not the label.
    BOOST_CHECK(masking.contains_secret("Customer reference CUST-48392"));
    Json nested_credentials = camo::parse_json(R"({
        "credentials": ["hunter2x"],
        "password": {"value": "hunter2x"},
        "safe": "keep-me"
    })");
    camo::mask_tool_fields(nested_credentials, masking);
    BOOST_CHECK(nested_credentials.dump().find("hunter2x") == std::string::npos);
    BOOST_CHECK(nested_credentials.dump().contains("[REDACTED]"));
    BOOST_CHECK(nested_credentials.at("safe") == "keep-me");

    // Case-insensitive non-ASCII credential field names.
    BOOST_CHECK(masking.is_credential_field("CONTRASEÑA"));
    camo::Json accented_args = {{"CONTRASEÑA", "hunter2x"}};
    camo::mask_tool_fields(accented_args, masking);
    BOOST_CHECK(accented_args.dump().find("hunter2x") == std::string::npos);

    Json mcp_nested = camo::parse_json(R"({
        "jsonrpc":"2.0","id":1,"method":"tools/call",
        "params":{"name":"save","arguments":{"credentials":["hunter2x"]}}
    })");
    BOOST_CHECK(!camo::prepare_mcp(mcp_nested, masking));
    BOOST_CHECK(mcp_nested.dump().find("hunter2x") == std::string::npos);

    // Uppercase accented Polish month names; IPv6 hex-letter-only; fresh redaction guard.
    camo::Masking fresh;
    const std::string dob = "Data urodzenia: 12 WRZEŚNIA 1990.";
    const auto masked_dob = fresh.mask(dob);
    BOOST_CHECK(masked_dob.find("1990") == std::string::npos);
    BOOST_CHECK_EQUAL(fresh.restore(masked_dob), dob);
    const std::string ipv6 = "dead:beef::cafe";
    const auto masked_ipv6 = fresh.mask(ipv6);
    BOOST_CHECK(!masked_ipv6.contains(ipv6));
    BOOST_CHECK_EQUAL(fresh.restore(masked_ipv6), ipv6);
    const std::string azure = "https://example.org?SIG=ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    const auto masked_azure = fresh.mask(azure);
    BOOST_CHECK(!masked_azure.contains("ABCDEFGHIJKLMNOPQRSTUVWXYZ"));
    BOOST_CHECK(masked_azure.contains("[REDACTED]"));
    BOOST_CHECK_EQUAL(fresh.restore(masked_azure), masked_azure);
    const auto disabled_context = camo::load_json_context(Json{{"json_context", {{"enabled", false}}}});
    BOOST_CHECK(disabled_context.match("patient_id", {"patient_id"}) == nullptr);
    Json nested_media = camo::parse_json(R"({"images":[{"type":"input_image","image_url":"x"}]})");
    BOOST_CHECK_THROW(camo::mask_tool_fields(nested_media, masking), std::invalid_argument);

    const auto credentials_order = camo::load_credentials(Json{{"credentials",
        {{"fields", Json::array({"password"})},
         {"additional_fields", Json::array({"mail_password"})}}}});
    BOOST_CHECK(credentials_order.matches("password"));
    BOOST_CHECK(credentials_order.matches("mail_password"));
    BOOST_CHECK(!credentials_order.matches("api_key"));

    const std::string dob_r = "Date of birth: 1990-01-01 R.";
    const auto masked_dob_r = fresh.mask(dob_r);
    BOOST_CHECK(masked_dob_r.find("1990") == std::string::npos);
    BOOST_CHECK_EQUAL(fresh.restore(masked_dob_r), dob_r);

    const auto allow_config = Json::parse(R"({
        "builtin_actions": {"credential": "mask"},
        "allowlist": {"builtin": {"credential": ["allowed-value-123"]}}
    })");
    camo::DetectionPolicy allow_policy;
    const auto allow_credentials = std::make_shared<camo::CredentialSettings>(
        camo::load_credentials(allow_config));
    allow_policy.patterns = camo::load_patterns(allow_config, false, allow_credentials.get());
    allow_policy.credentials = allow_credentials;
    camo::Masking allow_masking(allow_policy);
    Json allow_args = {{"password", "allowed-value-123"}, {"smtp_secret", "other-secret-123"}};
    camo::mask_tool_fields(allow_args, allow_masking);
    BOOST_CHECK(allow_args.at("password") == "allowed-value-123");
    BOOST_CHECK(allow_args.at("smtp_secret") != "other-secret-123");
    BOOST_CHECK(allow_args.at("smtp_secret").get<std::string>().starts_with("CAMO_"));
    BOOST_CHECK_EQUAL(allow_masking.restore(allow_args.at("smtp_secret").get<std::string>()),
                      "other-secret-123");
    camo::Masking untouched;
    BOOST_CHECK_EQUAL(untouched.mask_context("[REDACTED]", camo::PatternAction::block, "date_of_birth"),
                      "[REDACTED]");
    BOOST_CHECK_EQUAL(untouched.mask_credential("[REDACTED]"), "[REDACTED]");

    // Remembered entity inherits merged irreversible redaction from an overlapping rule.
    struct NamedDetector final : camo::EntityDetector {
        void detect(std::string_view text, std::vector<camo::Detection>& matches) const override {
            if (text.find("Alice Smith") == std::string_view::npos) return;
            const auto position = text.find("Alice");
            matches.push_back({position, position + 5, false, false, 0, 0.99,
                               camo::DetectionSource::ner});
        }
    };
    const auto patterns = camo::load_patterns(Json{{"patterns", {{"person", {{"literal", "Alice Smith"},
                                                                      {"action", "redact"}}}}}});
    camo::DetectionPolicy policy{patterns};
    policy.detector = std::make_shared<NamedDetector>();
    camo::Masking remembered(policy);
    const auto first = remembered.mask("Alice Smith came in.");
    BOOST_CHECK(first.contains("[REDACTED]"));
    const auto later = remembered.mask("Alice left early.");
    BOOST_CHECK_EQUAL(later, "[REDACTED] left early.");
    BOOST_CHECK_EQUAL(remembered.restore(later), later);
}

BOOST_AUTO_TEST_CASE(restore_rules_separate_text_and_tool_arguments) {
    camo::Masking masking;
    const std::string secret = "synthetic@example.org";
    const auto token = masking.mask(secret);
    Json response = {{"choices", Json::array({{{"message", {{"content", token}, {"tool_calls", Json::array({{{"function", {{"name", "Read"}, {"arguments", "{\\\"path\\\":\\\"" + token + "\\\"}"}}}}})}}}}})}};
    masking.restore_rules.text = false;
    masking.restore_rules.tools["Read"] = false;
    camo::restore_response(response, masking);
    BOOST_TEST(response["choices"][0]["message"]["content"] == token);
    BOOST_TEST(response["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"].get<std::string>().find(token) != std::string::npos);
    BOOST_TEST(masking.restore_rules.allows("Write", "path", true));
    masking.restore_rules.fields["Bash"]["command"] = false;
    BOOST_TEST(!masking.restore_rules.allows("Bash", "command", true));
    for (std::string name : {"Read","Write","Bash"}) {
        auto& function = response["choices"][0]["message"]["tool_calls"][0]["function"];
        function["name"] = name;
        function["arguments"] = Json{{"path",token},{"command",token}}.dump();
        camo::restore_response(response,masking);
        const auto result = Json::parse(response.at("choices")[0].at("message").at("tool_calls")[0].at("function").at("arguments").get<std::string>());
        BOOST_CHECK(result.at("path") == (name == "Read" ? token : secret));
        BOOST_CHECK(result.at("command") == (name == "Write" ? secret : token));
        BOOST_CHECK(response.at("choices")[0].at("message").at("content") == token);
    }
}
