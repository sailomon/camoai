// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "api/adapters.hpp"

#include <boost/test/unit_test.hpp>

namespace {
using camo::Api;
using camo::Json;
using camo::Masking;

BOOST_AUTO_TEST_CASE(adapter_dispatch_and_text_scan) {
    const std::string secret = "adapter@example.org";
    {
        Masking masking;
        Json request{{"model", "mock"}, {"messages", Json::array({{{"role", "user"}, {"content", "Contact " + secret}}})}};
        auto prepared = camo::adapters::prepare(request.dump(), Api::chat, camo::Operation::generate, masking);
        BOOST_REQUIRE(prepared);
        BOOST_CHECK(!prepared->streaming);
        BOOST_CHECK(!prepared->payload.contains(secret));
        const auto token = masking.mask(secret);
        Json response{{"choices", Json::array({{{"message", {{"content", "Reply " + token}}}}})}};
        camo::adapters::restore(Api::chat, response, masking);
        BOOST_CHECK(response.at("choices")[0].at("message").at("content") == "Reply " + secret);
    }
    {
        Masking masking;
        Json request{{"model", "mock"}, {"input", Json::array({{{"type", "message"}, {"role", "user"},
                                                                 {"content", "Contact " + secret}}})}};
        auto prepared = camo::adapters::prepare(request.dump(), Api::responses, camo::Operation::generate, masking);
        BOOST_REQUIRE(prepared);
        BOOST_CHECK(!prepared->payload.contains(secret));
        const auto token = masking.mask(secret);
        Json response{{"output", Json::array({{{"type", "message"}, {"content", Json::array({{{"type", "output_text"},
            {"text", "Reply " + token}}})}}})}};
        camo::adapters::restore(Api::responses, response, masking);
        BOOST_CHECK(response.dump().contains("Reply " + secret));
    }
    {
        Masking masking;
        Json request{{"model", "mock"}, {"max_tokens", 10},
                     {"messages", Json::array({{{"role", "user"}, {"content", "Contact " + secret}}})}};
        auto prepared = camo::adapters::prepare(request.dump(), Api::messages, camo::Operation::generate, masking);
        BOOST_REQUIRE(prepared);
        BOOST_CHECK(!prepared->payload.contains(secret));
        Json streaming_request = request;
        streaming_request["stream"] = true;
        auto rejected = camo::adapters::prepare(streaming_request.dump(), Api::messages, camo::Operation::count_tokens, masking);
        BOOST_REQUIRE(!rejected);
        BOOST_CHECK(rejected.error().code == "invalid_request");
        const auto token = masking.mask(secret);
        Json response{{"content", Json::array({{{"type", "text"}, {"text", "Reply " + token}}})}};
        camo::adapters::restore(Api::messages, response, masking);
        BOOST_CHECK(response.at("content")[0].at("text") == "Reply " + secret);
    }
    {
        Masking masking;
        Json request{{"contents", Json::array({{{"role", "user"}, {"parts", Json::array({{{"text", "Contact " + secret}}})}}})}};
        auto prepared = camo::adapters::prepare(request.dump(), Api::gemini, camo::Operation::generate, masking);
        BOOST_REQUIRE(prepared);
        BOOST_CHECK(!prepared->payload.contains(secret));
        const auto token = masking.mask(secret);
        Json response{{"candidates", Json::array({{{"content", {{"parts", Json::array({{{"text", "Reply " + token}}})}}}}})}};
        camo::adapters::restore(Api::gemini, response, masking);
        BOOST_CHECK(response.dump().contains("Reply " + secret));
    }
    {
        Masking masking;
        Json request{{"jsonrpc", "2.0"}, {"id", 1}, {"method", "tools/call"},
                     {"params", {{"name", "Read"}, {"arguments", {{"path", secret}}}}}};
        auto prepared = camo::adapters::prepare(request.dump(), Api::mcp, camo::Operation::generate, masking);
        BOOST_REQUIRE(prepared);
        BOOST_CHECK(!prepared->payload.contains(secret));
        const auto token = masking.mask(secret);
        Json response{{"jsonrpc", "2.0"}, {"id", 1}, {"result", {{"text", "Tool " + secret}}}};
        camo::adapters::McpAdapter::protect(response, masking, Json(1));
        BOOST_CHECK(!response.dump().contains(secret));
        BOOST_CHECK_EQUAL(response.at("result").at("text").get<std::string>(), "Tool " + token);
        Json mismatched = response;
        mismatched["id"] = 2;
        BOOST_CHECK_THROW(camo::adapters::McpAdapter::protect(mismatched, masking, Json(1)), std::invalid_argument);
    }
    {
        Masking masking;
        const auto clean = camo::adapters::scan_text(masking, "ordinary text");
        BOOST_CHECK(!clean.blocked);
        BOOST_CHECK_EQUAL(clean.preview, "ordinary text");
        const auto masked = camo::adapters::scan_text(masking, "mail " + secret);
        BOOST_CHECK(!masked.blocked);
        BOOST_CHECK(masked.preview != "mail " + secret);
        BOOST_CHECK(!masked.preview.contains(secret));
    }
    {
        auto patterns = camo::load_patterns(Json{{"patterns", {{"deny", {{"literal", "DENY"}, {"action", "block"}}}}}});
        Masking masking(patterns);
        const auto blocked = camo::adapters::scan_text(masking, "DENY");
        BOOST_CHECK(blocked.blocked);
        BOOST_CHECK(blocked.preview.empty());
    }
}

BOOST_AUTO_TEST_CASE(adapter_telemetry_extraction_and_retention) {
    {
        Masking masking;
        Json request{{"model", "gpt-4o"}, {"reasoning_effort", " high "},
                     {"messages", Json::array({{{"role", "user"}, {"content", "hello"}}})}};
        camo::RequestTelemetry telemetry;
        auto prepared = camo::adapters::prepare(request.dump(), Api::chat, camo::Operation::generate,
                                                masking, &telemetry);
        BOOST_REQUIRE(prepared);
        BOOST_CHECK_EQUAL(prepared->model, "gpt-4o");
        BOOST_CHECK_EQUAL(prepared->effort, "high");
        BOOST_CHECK_EQUAL(telemetry.model, "gpt-4o");
        BOOST_CHECK_EQUAL(telemetry.effort, "high");
    }
    {
        Masking masking;
        Json request{{"model", "claude-3"}, {"output_config", {{"effort", "max"}}}, {"max_tokens", 10},
                     {"messages", Json::array({{{"role", "user"}, {"content", "hi"}}})}};
        camo::RequestTelemetry telemetry;
        auto prepared = camo::adapters::prepare(request.dump(), Api::messages, camo::Operation::generate,
                                                masking, &telemetry);
        BOOST_REQUIRE(prepared);
        BOOST_CHECK_EQUAL(prepared->model, "claude-3");
        BOOST_CHECK_EQUAL(prepared->effort, "max");
    }
    {
        Masking masking;
        Json request{{"generationConfig", {{"thinkingConfig", {{"thinkingBudget", 8192}}}}},
                     {"contents", Json::array({{{"role", "user"}, {"parts", Json::array({{{"text", "hi"}}})}}})}};
        camo::RequestTelemetry telemetry;
        auto prepared = camo::adapters::prepare(request.dump(), Api::gemini, camo::Operation::generate,
                                                masking, &telemetry);
        BOOST_REQUIRE(prepared);
        BOOST_CHECK(prepared->model.empty());
        BOOST_CHECK_EQUAL(prepared->effort, "8192");
    }
    {
        auto patterns = camo::load_patterns(Json{{"patterns", {{"deny", {{"literal", "DENY"}, {"action", "block"}}}}}});
        Masking blocking(patterns);
        Json request{{"model", "blocked-model"}, {"reasoning_effort", "high"},
                     {"messages", Json::array({{{"role", "user"}, {"content", "DENY"}}})}};
        camo::RequestTelemetry telemetry;
        auto rejected = camo::adapters::prepare(request.dump(), Api::chat, camo::Operation::generate,
                                                blocking, &telemetry);
        BOOST_REQUIRE(!rejected);
        BOOST_CHECK_EQUAL(rejected.error().code, "policy_blocked");
        BOOST_CHECK(telemetry.model.empty());
        BOOST_CHECK(telemetry.effort.empty());
    }
    {
        auto patterns = camo::load_patterns(Json{{"patterns", {{"deny", {{"literal", "DENY"}, {"action", "block"}}}}}});
        Masking shadow(patterns);
        shadow.set_shadow(true);
        Json request{{"model", "owner@example.org"}, {"reasoning", {{"effort", "owner@example.org"}}},
                     {"input", Json::array({{{"role", "user"}, {"content", "hello"}}})}};
        camo::RequestTelemetry telemetry;
        auto prepared = camo::adapters::prepare(request.dump(), Api::responses, camo::Operation::generate,
                                                shadow, &telemetry);
        BOOST_REQUIRE(prepared);
        BOOST_CHECK_EQUAL(prepared->payload, request.dump());
        BOOST_CHECK(prepared->model.empty());
        BOOST_CHECK(prepared->effort.empty());
        BOOST_CHECK(telemetry.model.empty());
        BOOST_CHECK(telemetry.effort.empty());
    }
    {
        auto patterns = camo::load_patterns(Json{{"patterns", {{"deny", {{"literal", "DENY"}, {"action", "block"}}}}}});
        Masking shadow(patterns);
        shadow.set_shadow(true);
        Json request{{"model", "shadow-model"}, {"reasoning_effort", "DENY"},
                     {"messages", Json::array({{{"role", "user"}, {"content", "hello"}}})}};
        camo::RequestTelemetry telemetry;
        auto prepared = camo::adapters::prepare(request.dump(), Api::chat, camo::Operation::generate,
                                                shadow, &telemetry);
        BOOST_REQUIRE(prepared);
        BOOST_CHECK_EQUAL(prepared->model, "shadow-model");
        BOOST_CHECK(telemetry.model == "shadow-model");
        BOOST_CHECK(telemetry.effort.empty());
    }
    {
        auto patterns = camo::load_patterns(Json{{"patterns", {{"deny", {{"literal", "DENY"}, {"action", "block"}}}}}});
        Masking shadow(patterns);
        shadow.set_shadow(true);
        Json request{{"model", "shadow-model"}, {"reasoning_effort", "low"},
                     {"messages", Json::array({{{"role", "user"}, {"content", "DENY"}}})}};
        camo::RequestTelemetry telemetry;
        auto prepared = camo::adapters::prepare(request.dump(), Api::chat, camo::Operation::generate,
                                                shadow, &telemetry);
        BOOST_REQUIRE(prepared);
        BOOST_CHECK_EQUAL(prepared->payload, request.dump());
        BOOST_CHECK_EQUAL(prepared->model, "shadow-model");
        BOOST_CHECK_EQUAL(prepared->effort, "low");
        BOOST_CHECK_EQUAL(telemetry.model, "shadow-model");
        BOOST_CHECK_EQUAL(telemetry.effort, "low");
    }
}

BOOST_AUTO_TEST_CASE(adapter_chat_request_fast_path_and_fallbacks) {
    const std::string secret = "fastpath@example.org";
    {
        Masking masking;
        const std::string content = "line1\n\"quote\" \xc3\xbc " + secret;
        Json request{{"model", "gpt-4o"}, {"messages", Json::array({
            {{"role", "system"}, {"content", "be brief"}},
            {{"role", "user"}, {"content", content}}})}};
        camo::RequestTelemetry telemetry;
        auto prepared = camo::adapters::prepare(request.dump(), Api::chat,
                                                camo::Operation::generate, masking, &telemetry);
        BOOST_REQUIRE(prepared);
        BOOST_CHECK(prepared->fast_path);
        BOOST_CHECK(!prepared->streaming);
        BOOST_CHECK_EQUAL(prepared->model, "gpt-4o");
        BOOST_CHECK(telemetry.model == "gpt-4o");
        BOOST_CHECK(!prepared->payload.contains(secret));
        const auto parsed = Json::parse(prepared->payload);
        BOOST_CHECK_EQUAL(parsed.size(), 2u);
        BOOST_CHECK_EQUAL(parsed.at("model"), "gpt-4o");
        BOOST_REQUIRE_EQUAL(parsed.at("messages").size(), 2);
        BOOST_CHECK_EQUAL(parsed.at("messages")[0].size(), 2u);
        BOOST_CHECK_EQUAL(parsed.at("messages")[0].at("role"), "system");
        BOOST_CHECK_EQUAL(parsed.at("messages")[0].at("content"), "be brief");
        const auto token = masking.mask(secret);
        BOOST_CHECK_EQUAL(parsed.at("messages")[1].at("content"),
                          "line1\n\"quote\" \xc3\xbc " + token);
        BOOST_CHECK_EQUAL(prepared->payload, parsed.dump());
    }
    {
        // Root-level extra keys use the regular parser and are preserved.
        Masking masking;
        const std::string content = "Contact " + secret;
        Json request{{"model", "gpt-4o"}, {"stream", false}, {"temperature", 0.25},
                     {"max_tokens", 128}, {"stop", Json::array({"END", secret})},
                     {"messages", Json::array({{{"role", "user"}, {"content", content}}})}};
        auto prepared = camo::adapters::prepare(request.dump(), Api::chat,
                                                camo::Operation::generate, masking);
        BOOST_REQUIRE(prepared);
        BOOST_CHECK(!prepared->fast_path);
        BOOST_CHECK(!prepared->streaming);
        BOOST_CHECK(!prepared->payload.contains(secret));
        const auto parsed = Json::parse(prepared->payload);
        BOOST_CHECK_EQUAL(parsed.size(), 6u);
        BOOST_CHECK(parsed.at("stream").is_boolean());
        BOOST_CHECK(!parsed.at("stream").get<bool>());
        BOOST_CHECK_EQUAL(parsed.at("temperature"), 0.25);
        BOOST_CHECK_EQUAL(parsed.at("max_tokens"), 128);
        BOOST_CHECK_EQUAL(parsed.at("stop")[0], "END");
        BOOST_CHECK_EQUAL(parsed.at("stop")[1], masking.mask(secret));
        BOOST_CHECK_EQUAL(parsed.at("messages")[0].at("content"),
                          "Contact " + masking.mask(secret));
        BOOST_CHECK_EQUAL(prepared->payload, parsed.dump());
        Json streaming = request;
        streaming["stream"] = true;
        auto prepared_stream = camo::adapters::prepare(streaming.dump(), Api::chat,
                                                       camo::Operation::generate, masking);
        BOOST_REQUIRE(prepared_stream);
        BOOST_CHECK(!prepared_stream->fast_path);
        BOOST_CHECK(prepared_stream->streaming);
        const auto parsed_stream = Json::parse(prepared_stream->payload);
        BOOST_CHECK(parsed_stream.at("stream").is_boolean());
        BOOST_CHECK(parsed_stream.at("stream").get<bool>());
        BOOST_CHECK_EQUAL(parsed_stream.at("temperature"), 0.25);
        BOOST_CHECK_EQUAL(parsed_stream.at("max_tokens"), 128);
        BOOST_CHECK_EQUAL(parsed_stream.at("stop")[1], masking.mask(secret));
    }
    {
        // Structured message content also bypasses the fast path without
        // losing its shape.
        Masking masking;
        const std::string content = "Contact " + secret;
        Json request{{"model", "gpt-4o"},
                     {"messages", Json::array({{{"role", "user"},
                                                {"content", Json::array({{{"type", "text"},
                                                                          {"text", content}}})}}})}};
        auto prepared = camo::adapters::prepare(request.dump(), Api::chat,
                                                camo::Operation::generate, masking);
        BOOST_REQUIRE(prepared);
        BOOST_CHECK(!prepared->fast_path);
        const auto parsed = Json::parse(prepared->payload);
        const auto& part = parsed.at("messages")[0].at("content")[0];
        BOOST_CHECK_EQUAL(part.size(), 2u);
        BOOST_CHECK_EQUAL(part.at("type"), "text");
        BOOST_CHECK_EQUAL(part.at("text"), "Contact " + masking.mask(secret));
    }
    {
        // Encoded-secret inspection is skipped on the fast path and rejects
        // the same request when decoding is enabled.
        const std::string encoded = "Contact fastpath%40example.org";
        Json request{{"model", "gpt-4o"},
                     {"messages", Json::array({{{"role", "user"}, {"content", encoded}}})}};
        {
            Masking masking;
            masking.decode_depth = 0;
            auto prepared = camo::adapters::prepare(request.dump(), Api::chat,
                                                    camo::Operation::generate, masking);
            BOOST_REQUIRE(prepared);
            BOOST_CHECK(prepared->fast_path);
            BOOST_CHECK_EQUAL(Json::parse(prepared->payload).at("messages")[0].at("content"), encoded);
        }
        for (unsigned depth : {1u, 2u}) {
            Masking masking;
            masking.decode_depth = depth;
            auto prepared = camo::adapters::prepare(request.dump(), Api::chat,
                                                    camo::Operation::generate, masking);
            BOOST_REQUIRE(!prepared);
            BOOST_CHECK_EQUAL(prepared.error().code, "encoded_policy_blocked");
        }
        {
            // Any positive decode depth disables the fast path even when the
            // request contains no encoded secret.
            Masking masking;
            masking.decode_depth = 1;
            Json benign{{"model", "gpt-4o"},
                        {"messages", Json::array({{{"role", "user"}, {"content", "Contact " + secret}}})}};
            auto prepared = camo::adapters::prepare(benign.dump(), Api::chat,
                                                    camo::Operation::generate, masking);
            BOOST_REQUIRE(prepared);
            BOOST_CHECK(!prepared->fast_path);
            BOOST_CHECK_EQUAL(Json::parse(prepared->payload).at("messages")[0].at("content"),
                              "Contact " + masking.mask(secret));
        }
    }
    {
        Masking masking;
        auto prepared = camo::adapters::prepare("{", Api::chat,
                                                camo::Operation::generate, masking);
        BOOST_REQUIRE(!prepared);
        BOOST_CHECK_EQUAL(prepared.error().code, "invalid_request");
        Json invalid{{"model", "bad model!"}, {"messages", Json::array()}};
        auto rejected = camo::adapters::prepare(invalid.dump(), Api::chat,
                                                camo::Operation::generate, masking);
        BOOST_REQUIRE(!rejected);
        BOOST_CHECK_EQUAL(rejected.error().code, "invalid_request");
    }
}
} // namespace
