// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "api/fast_response.hpp"
#include "api/protocol.hpp"
#include "core/pseudonyms.hpp"

#include <boost/test/unit_test.hpp>

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace {
using camo::FastResponseResult;
using camo::Json;
using camo::Masking;

Masking keyed_masking(const camo::Patterns& patterns = camo::default_patterns()) {
    return Masking(patterns, {}, camo::parse_pseudonym_key(std::string(64, 'a')));
}

std::string unicode_escape_token(std::string_view token) {
    static constexpr char hex[] = "0123456789abcdef";
    std::string escaped;
    for (std::size_t i = 0; i < token.size(); ++i) {
        const auto c = static_cast<unsigned char>(token[i]);
        if (i == 0) {
            escaped += "\\u00";
            escaped.push_back(hex[c >> 4]);
            escaped.push_back(hex[c & 0x0f]);
        } else if (i % 4 == 2) {
            escaped += "\\u00";
            escaped.push_back(hex[c >> 4]);
            escaped.push_back(hex[c & 0x0f]);
        } else {
            escaped.push_back(static_cast<char>(c));
        }
    }
    return escaped;
}

Json legacy_restore(std::string_view body, Masking& masking, std::uint64_t& input,
                    std::uint64_t& output) {
    auto response = camo::parse_json(body);
    camo::capture_usage(response, input, output);
    camo::restore_response(response, masking);
    return response;
}
} // namespace

BOOST_AUTO_TEST_CASE(fast_response_restores_escaped_unicode_and_control_strings) {
    Masking fast = keyed_masking();
    Masking legacy = keyed_masking();
    const std::string secret = "synthetic@example.org";
    const auto token = fast.mask(secret);
    BOOST_REQUIRE(token.starts_with("CAMO_"));
    BOOST_REQUIRE_EQUAL(legacy.mask(secret), token);
    const auto escaped_token = unicode_escape_token(token);

    std::string body =
        R"({"zeta":[1,{"keep":"\u00e9\ud83d\ude00"}],"choices":[{"index":0,"message":{"content":"before \"quoted\" \\ slash \n \u0001 )";
    body += escaped_token;
    body += " ";
    body += "\xF0\x9F\x98\x80";
    body += R"(","refusal":"\u0043\u0041\u004d\u004f\u005f" },"finish_reason":"stop"}],"usage":{"prompt_tokens":3,"completion_tokens":4}})";

    std::uint64_t input = 0;
    std::uint64_t output_tokens = 0;
    std::string output;
    const auto result =
        camo::restore_chat_response_fast(body, fast, input, output_tokens, output);
    BOOST_REQUIRE(result == FastResponseResult::handled);
    BOOST_CHECK_EQUAL(input, 3u);
    BOOST_CHECK_EQUAL(output_tokens, 4u);
    BOOST_CHECK(output.find(R"("zeta":[1,{"keep":"\u00e9\ud83d\ude00"}])") != std::string::npos);

    const auto parsed = camo::parse_json(output);
    const std::string expected =
        std::string("before \"quoted\" \\ slash \n \u0001 ") + secret + " \xF0\x9F\x98\x80";
    BOOST_CHECK_EQUAL(parsed.at("choices")[0].at("message").at("content").get<std::string>(),
                      expected);
    BOOST_CHECK_EQUAL(parsed.at("choices")[0].at("message").at("refusal").get<std::string>(),
                      "CAMO_");
    BOOST_CHECK_EQUAL(parsed.at("zeta")[1].at("keep").get<std::string>(),
                      "\u00e9\xF0\x9F\x98\x80");

    std::uint64_t legacy_input = 0;
    std::uint64_t legacy_output_tokens = 0;
    const auto legacy_response =
        legacy_restore(body, legacy, legacy_input, legacy_output_tokens);
    BOOST_CHECK(parsed == legacy_response);
    BOOST_CHECK_EQUAL(input, legacy_input);
    BOOST_CHECK_EQUAL(output_tokens, legacy_output_tokens);

    // Restoring a secret containing characters that need JSON escaping uses
    // the same escaping as Json's serializer.
    const auto patterns =
        camo::load_patterns(Json::parse(R"({"patterns":{"any":"S[^ ]*"}})"));
    Masking escaped_fast = keyed_masking(patterns);
    Masking escaped_legacy = keyed_masking(patterns);
    const std::string escaped_secret = std::string("S\"\\\n\t\x01") + "\xC3\xA9\xF0\x9F\x98\x80";
    const auto escaped_secret_token = escaped_fast.mask(escaped_secret);
    BOOST_REQUIRE(escaped_secret_token.starts_with("CAMO_"));
    BOOST_REQUIRE_EQUAL(escaped_legacy.mask(escaped_secret), escaped_secret_token);
    const std::string escaped_body =
        R"({"choices":[{"message":{"content":")" + escaped_secret_token + R"("}}]})";
    std::string escaped_output;
    std::uint64_t escaped_input = 0;
    std::uint64_t escaped_output_tokens = 0;
    BOOST_CHECK(camo::restore_chat_response_fast(escaped_body, escaped_fast, escaped_input,
                                                 escaped_output_tokens, escaped_output) ==
                FastResponseResult::handled);
    const auto escaped_parsed = camo::parse_json(escaped_output);
    BOOST_CHECK_EQUAL(
        escaped_parsed.at("choices")[0].at("message").at("content").get<std::string>(),
        escaped_secret);
    std::uint64_t escaped_legacy_input = 0;
    std::uint64_t escaped_legacy_output_tokens = 0;
    const auto escaped_legacy_response =
        legacy_restore(escaped_body, escaped_legacy, escaped_legacy_input,
                       escaped_legacy_output_tokens);
    BOOST_CHECK(escaped_parsed == escaped_legacy_response);
}

BOOST_AUTO_TEST_CASE(fast_response_tool_arguments_valid_and_invalid_json) {
    Masking fast = keyed_masking();
    Masking legacy = keyed_masking();
    const std::string secret = "tool@example.org";
    const auto token = fast.mask(secret);
    BOOST_REQUIRE_EQUAL(legacy.mask(secret), token);
    const auto escaped_token = unicode_escape_token(token);

    const std::string inner =
        "{\"path\":\"" + escaped_token + "\",\"n\":1}";
    const auto body_json = Json{
        {"choices", Json::array({{{"message",
                                    {{"tool_calls",
                                      Json::array({{{"function",
                                                     {{"name", "Read"},
                                                      {"arguments", inner}}}}})}}}}})}};
    const auto body = body_json.dump();

    std::uint64_t input = 0;
    std::uint64_t output_tokens = 0;
    std::string output;
    BOOST_REQUIRE(camo::restore_chat_response_fast(body, fast, input, output_tokens, output) ==
                  FastResponseResult::handled);
    const auto parsed = camo::parse_json(output);
    const auto restored_arguments =
        parsed.at("choices")[0].at("message").at("tool_calls")[0].at("function").at("arguments")
            .get<std::string>();
    BOOST_CHECK_EQUAL(Json::parse(restored_arguments).at("path").get<std::string>(), secret);

    std::uint64_t legacy_input = 0;
    std::uint64_t legacy_output_tokens = 0;
    const auto legacy_response =
        legacy_restore(body, legacy, legacy_input, legacy_output_tokens);
    BOOST_CHECK(parsed == legacy_response);

    // Invalid JSON arguments are restored as an encoded fragment rather than
    // being canonicalized through the JSON parser.
    Masking bad_fast = keyed_masking();
    Masking bad_legacy = keyed_masking();
    const auto bad_token = bad_fast.mask(secret);
    BOOST_REQUIRE_EQUAL(bad_legacy.mask(secret), bad_token);
    const std::string inner_bad = "{\"path\":\"" + bad_token;
    const auto bad_body = Json{
        {"choices", Json::array({{{"message",
                                    {{"tool_calls",
                                      Json::array({{{"function",
                                                     {{"name", "Read"},
                                                      {"arguments", inner_bad}}}}})}}}}})}}
        .dump();
    std::string bad_output;
    std::uint64_t bad_input = 0;
    std::uint64_t bad_output_tokens = 0;
    BOOST_REQUIRE(camo::restore_chat_response_fast(bad_body, bad_fast, bad_input,
                                                   bad_output_tokens, bad_output) ==
                  FastResponseResult::handled);
    const auto bad_parsed = camo::parse_json(bad_output);
    const auto bad_restored =
        bad_parsed.at("choices")[0].at("message").at("tool_calls")[0].at("function")
            .at("arguments").get<std::string>();
    BOOST_CHECK_EQUAL(bad_restored, "{\"path\":\"" + secret);
    std::uint64_t bad_legacy_input = 0;
    std::uint64_t bad_legacy_output_tokens = 0;
    const auto bad_legacy_response =
        legacy_restore(bad_body, bad_legacy, bad_legacy_input, bad_legacy_output_tokens);
    BOOST_CHECK(bad_parsed == bad_legacy_response);
}

BOOST_AUTO_TEST_CASE(fast_response_usage_capture_matches_legacy) {
    const std::vector<std::string> bodies{
        R"({"usage":{"prompt_tokens":10,"completion_tokens":4,"input_tokens":12,"output_tokens":3},"usageMetadata":{"promptTokenCount":7,"candidatesTokenCount":9},"message":{"usage":{"input_tokens":15,"output_tokens":2}},"response":{"usage":{"prompt_tokens":11,"completion_tokens":20}},"choices":[]})",
        R"({"usage":{"prompt_tokens":-5,"input_tokens":3.5,"promptTokenCount":7,"completion_tokens":-1,"output_tokens":8},"choices":[]})",
        R"({"usage":null,"usageMetadata":"ignored","choices":[]})",
        R"({"usage":{"prompt_tokens":18446744073709551615,"completion_tokens":9223372036854775807},"choices":[]})",
    };
    for (const auto& body : bodies) {
        Masking fast;
        std::uint64_t fast_input = 0;
        std::uint64_t fast_output = 0;
        std::string output;
        BOOST_REQUIRE(camo::restore_chat_response_fast(body, fast, fast_input, fast_output,
                                                       output) == FastResponseResult::handled);
        std::uint64_t legacy_input = 0;
        std::uint64_t legacy_output = 0;
        const auto response = camo::parse_json(body);
        camo::capture_usage(response, legacy_input, legacy_output);
        BOOST_CHECK_EQUAL(fast_input, legacy_input);
        BOOST_CHECK_EQUAL(fast_output, legacy_output);
        BOOST_CHECK(camo::parse_json(output) == response);
    }

    Masking masking;
    const std::string malformed = R"({"usage":{"prompt_tokens":99},"choices":[)";
    std::uint64_t input = 1;
    std::uint64_t output_tokens = 2;
    std::string output = "untouched";
    BOOST_CHECK(camo::restore_chat_response_fast(malformed, masking, input, output_tokens,
                                                 output) == FastResponseResult::fallback);
    BOOST_CHECK_EQUAL(input, 1u);
    BOOST_CHECK_EQUAL(output_tokens, 2u);
    BOOST_CHECK_EQUAL(output, "untouched");

    const std::string invalid_shape = R"({"usage":{"prompt_tokens":99},"choices":{}})";
    input = 1;
    output_tokens = 2;
    output = "untouched";
    BOOST_CHECK(camo::restore_chat_response_fast(invalid_shape, masking, input, output_tokens,
                                                 output) == FastResponseResult::fallback);
    BOOST_CHECK_EQUAL(input, 1u);
    BOOST_CHECK_EQUAL(output_tokens, 2u);
    BOOST_CHECK_EQUAL(output, "untouched");
}

BOOST_AUTO_TEST_CASE(fast_response_fallbacks_preserve_state_and_errors) {
    // Malformed JSON, invalid UTF-8, duplicate keys, and excessive nesting all
    // fall back without touching usage counters or the output buffer.
    Masking masking;
    for (const std::string& malformed :
         {std::string("{not json"),
          std::string("{\"choices\":[{\"message\":{\"content\":\"\xFF\"}}]}")}) {
        std::uint64_t input = 1;
        std::uint64_t output_tokens = 2;
        std::string output = "sentinel";
        BOOST_CHECK(camo::restore_chat_response_fast(malformed, masking, input, output_tokens,
                                                     output) == FastResponseResult::fallback);
        BOOST_CHECK_EQUAL(input, 1u);
        BOOST_CHECK_EQUAL(output_tokens, 2u);
        BOOST_CHECK_EQUAL(output, "sentinel");
        BOOST_CHECK_THROW(camo::parse_json(malformed), std::exception);
    }

    Masking duplicates;
    const std::string duplicate_body =
        R"({"choices":[{"message":{"content":"first","content":"second"}}],"usage":{"prompt_tokens":8}})";
    std::uint64_t dup_input = 0;
    std::uint64_t dup_output = 0;
    std::string dup_output_body = "sentinel";
    BOOST_CHECK(camo::restore_chat_response_fast(duplicate_body, duplicates, dup_input,
                                                 dup_output, dup_output_body) ==
                FastResponseResult::fallback);
    BOOST_CHECK_EQUAL(dup_input, 0u);
    BOOST_CHECK_EQUAL(dup_output, 0u);
    BOOST_CHECK_EQUAL(dup_output_body, "sentinel");
    {
        auto parsed = camo::parse_json(duplicate_body);
        std::uint64_t input = 0;
        std::uint64_t output = 0;
        camo::capture_usage(parsed, input, output);
        camo::restore_response(parsed, duplicates);
        BOOST_CHECK_EQUAL(parsed.at("choices")[0].at("message").at("content").get<std::string>(),
                          "second");
        BOOST_CHECK_EQUAL(input, 8u);
    }

    const std::string deep_prefix = R"({"extra":)";
    const std::string deep_suffix =
        R"(,"choices":[{"message":{"content":"ok"}}]})";
    const std::string deep_allowed =
        deep_prefix + std::string(31, '[') + "0" + std::string(31, ']') + deep_suffix;
    const std::string deep_rejected =
        deep_prefix + std::string(32, '[') + "0" + std::string(32, ']') + deep_suffix;
    {
        Masking depth_masking;
        std::uint64_t input = 0;
        std::uint64_t output_tokens = 0;
        std::string output;
        BOOST_CHECK(camo::restore_chat_response_fast(deep_allowed, depth_masking, input,
                                                     output_tokens, output) ==
                    FastResponseResult::handled);
        BOOST_CHECK_EQUAL(camo::parse_json(output).at("choices")[0].at("message").at("content")
                              .get<std::string>(),
                          "ok");
    }
    {
        Masking depth_masking;
        std::uint64_t input = 0;
        std::uint64_t output_tokens = 0;
        std::string output = "sentinel";
        BOOST_CHECK(camo::restore_chat_response_fast(deep_rejected, depth_masking, input,
                                                     output_tokens, output) ==
                    FastResponseResult::fallback);
        BOOST_CHECK_EQUAL(output, "sentinel");
        BOOST_CHECK_THROW(camo::parse_json(deep_rejected), std::exception);
    }

    // Scoped restore rules, shadow mode, non-standard tool_call shapes, and
    // invalid choices shapes fall back to the regular path.
    Masking scoped;
    scoped.restore_rules.tools["Read"] = false;
    Masking shadow;
    shadow.set_shadow(true);
    for (Masking* m : {&scoped, &shadow}) {
        std::uint64_t input = 0;
        std::uint64_t output_tokens = 0;
        std::string output = "sentinel";
        const std::string body = R"({"choices":[{"message":{"content":"ok"}}]})";
        BOOST_CHECK(camo::restore_chat_response_fast(body, *m, input, output_tokens, output) ==
                    FastResponseResult::fallback);
        BOOST_CHECK_EQUAL(input, 0u);
        BOOST_CHECK_EQUAL(output_tokens, 0u);
        BOOST_CHECK_EQUAL(output, "sentinel");
    }

    const std::vector<std::string> nonstandard{
        R"({"choices":[{"message":{"tool_calls":[{"function":{"name":"Read","arguments":null}}]}}]})",
        R"({"choices":[{"message":{"tool_calls":[{"function":{"name":"Read","arguments":{"path":"x"}}}]}}]})",
        R"({"choices":[{"message":{"tool_calls":{"function":{"arguments":"x"}}}}]})",
        R"({"choices":[{"message":{"tool_calls":[null]}}]})",
        R"({"choices":[{"message":{"tool_calls":[{"function":null}]}}]})",
        R"({"choices":[{"message":{"tool_calls":[{"function":{"name":42,"arguments":"x"}}]}}]})",
        R"({"choices":[{"message":{"content":42}}]})",
        R"({"error":"rejected","choices":[]})",
        R"({"error":null,"choices":[]})",
        R"({"choices":{}})",
        R"({"choices":[null]})",
        R"({"choices":[{"message":null}]})",
    };
    for (const auto& body : nonstandard) {
        Masking m;
        std::uint64_t input = 0;
        std::uint64_t output_tokens = 0;
        std::string output = "sentinel";
        BOOST_CHECK(camo::restore_chat_response_fast(body, m, input, output_tokens, output) ==
                    FastResponseResult::fallback);
        BOOST_CHECK_EQUAL(input, 0u);
        BOOST_CHECK_EQUAL(output_tokens, 0u);
        BOOST_CHECK_EQUAL(output, "sentinel");
    }

    // A structured tool argument that falls back still receives the legacy
    // nested restoration.
    {
        Masking fast = keyed_masking();
        Masking legacy = keyed_masking();
        const std::string secret = "struct@example.org";
        const auto token = fast.mask(secret);
        BOOST_REQUIRE_EQUAL(legacy.mask(secret), token);
        const auto body = Json{{"choices",
                                Json::array(
                                    {{{"message",
                                       {{"tool_calls",
                                         Json::array({{{"function",
                                                        {{"name", "Read"},
                                                         {"arguments",
                                                          Json{{"path", token}}}}}}})}}}}})}}
                           .dump();
        std::uint64_t input = 0;
        std::uint64_t output_tokens = 0;
        std::string output = "sentinel";
        BOOST_CHECK(camo::restore_chat_response_fast(body, fast, input, output_tokens, output) ==
                    FastResponseResult::fallback);
        std::uint64_t legacy_input = 0;
        std::uint64_t legacy_output_tokens = 0;
        const auto response = legacy_restore(body, legacy, legacy_input, legacy_output_tokens);
        BOOST_CHECK_EQUAL(
            response.at("choices")[0].at("message").at("tool_calls")[0].at("function")
                .at("arguments").at("path").get<std::string>(),
            secret);
    }

    // Disabled restoration leaves masked tokens intact while still validating
    // the response shape like the regular path.
    {
        Masking disabled_fast = keyed_masking();
        Masking disabled_legacy = keyed_masking();
        const std::string secret = "disabled@example.org";
        const auto token = disabled_fast.mask(secret);
        BOOST_REQUIRE_EQUAL(disabled_legacy.mask(secret), token);
        disabled_fast.disable_restore();
        disabled_legacy.disable_restore();
        const std::string body = Json{{"choices",
                                       Json::array({{{"message", {{"content", token}}}}})}}
                                    .dump();
        std::uint64_t input = 0;
        std::uint64_t output_tokens = 0;
        std::string output;
        BOOST_CHECK(camo::restore_chat_response_fast(body, disabled_fast, input, output_tokens,
                                                     output) == FastResponseResult::handled);
        BOOST_CHECK_EQUAL(
            camo::parse_json(output).at("choices")[0].at("message").at("content").get<std::string>(),
            token);
        std::uint64_t legacy_input = 0;
        std::uint64_t legacy_output_tokens = 0;
        const auto legacy_response =
            legacy_restore(body, disabled_legacy, legacy_input, legacy_output_tokens);
        BOOST_CHECK(camo::parse_json(output) == legacy_response);
    }
}

BOOST_AUTO_TEST_CASE(fast_response_rejects_excessive_raw_nesting_before_parsing) {
    const std::string deep =
        std::string(5000, '[') + "0" + std::string(5000, ']');
    BOOST_CHECK(!Json::accept(deep));
    BOOST_CHECK(Json::parse(deep, nullptr, false).is_discarded());
    BOOST_CHECK_THROW(Json::parse(deep), Json::exception);
    Masking masking;
    std::string payload = "sentinel";
    std::string model = "sentinel";
    BOOST_CHECK(!camo::prepare_chat_request_fast(deep, masking, payload, model));
    BOOST_CHECK_EQUAL(payload, "sentinel");
    BOOST_CHECK_EQUAL(model, "sentinel");
}

BOOST_AUTO_TEST_CASE(fast_response_enforces_restored_byte_limit) {
    // Invalid JSON tool arguments are restored as an encoded fragment, which
    // accounts for JSON escaping before spending the restoration budget. The
    // same body must fail identically on the regular and fast paths.
    const auto patterns =
        camo::load_patterns(Json::parse(R"({"patterns":{"escapes":"\\x01+"}})"));
    const std::string secret(5'600'000, '\x01');
    auto make_body = [](const std::string& token) {
        return Json{{"usage", {{"prompt_tokens", 2}}},
                    {"choices",
                     Json::array({{{"message",
                                    {{"tool_calls",
                                      Json::array({{{"function",
                                                     {{"name", "Write"},
                                                      {"arguments", token}}}}})}}}}})}}
            .dump();
    };

    Masking fast = keyed_masking(patterns);
    const auto token = fast.mask(secret);
    BOOST_REQUIRE(token.starts_with("CAMO_"));
    Masking legacy = keyed_masking(patterns);
    BOOST_REQUIRE_EQUAL(legacy.mask(secret), token);
    const std::string body = make_body(token);

    std::uint64_t input = 0;
    std::uint64_t output_tokens = 0;
    std::string output;
    BOOST_CHECK_THROW(camo::restore_chat_response_fast(body, fast, input, output_tokens,
                                                       output),
                      std::length_error);
    BOOST_CHECK_EQUAL(input, 2u);
    BOOST_CHECK(output.empty());

    std::uint64_t legacy_input = 0;
    std::uint64_t legacy_output = 0;
    auto parsed = camo::parse_json(body);
    camo::capture_usage(parsed, legacy_input, legacy_output);
    BOOST_CHECK_EQUAL(input, legacy_input);
    BOOST_CHECK_EQUAL(output_tokens, legacy_output);
    BOOST_CHECK_THROW(camo::restore_response(parsed, legacy), std::length_error);

    // Plain text restoration accounts for the raw secret length, so content
    // repeated past the limit is rejected on both paths as well.
    Masking repeated_fast = keyed_masking(patterns);
    const std::string smaller(1'048'577, '\x01');
    const auto smaller_token = repeated_fast.mask(smaller);
    BOOST_REQUIRE(smaller_token.starts_with("CAMO_"));
    Masking repeated_legacy = keyed_masking(patterns);
    BOOST_REQUIRE_EQUAL(repeated_legacy.mask(smaller), smaller_token);
    std::string repeated_content;
    for (int i = 0; i < 33; ++i) repeated_content += smaller_token;
    const std::string repeated_body =
        Json{{"choices", Json::array({{{"message", {{"content", repeated_content}}}}})}}
            .dump();
    std::uint64_t repeated_input = 0;
    std::uint64_t repeated_output_tokens = 0;
    BOOST_CHECK_THROW(camo::restore_chat_response_fast(repeated_body, repeated_fast,
                                                       repeated_input,
                                                       repeated_output_tokens, output),
                      std::length_error);
    auto repeated_legacy_body = camo::parse_json(repeated_body);
    BOOST_CHECK_THROW(camo::restore_response(repeated_legacy_body, repeated_legacy),
                      std::length_error);
}
