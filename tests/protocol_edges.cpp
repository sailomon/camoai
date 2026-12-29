// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "api/protocol.hpp"
#include "api/mcp.hpp"
#include "core/json_policy.hpp"

#include <boost/test/unit_test.hpp>

namespace {
using camo::Api;
using camo::Json;
using camo::Masking;

Json chat_request() {
    return Json::parse(R"({"model":"mock","messages":[{"role":"developer","content":"instructions"}]})");
}

struct Stream {
    Masking masking;
    std::vector<Json> events;
    camo::SseResponse decoder;

    explicit Stream(Api api, std::size_t event_limit = camo::defaults::sse_event_bytes)
        : decoder(masking,
                  [this](std::string_view frame) {
                      if (frame.starts_with("data: {"))
                          events.push_back(Json::parse(frame.substr(6)));
                  },
                  api, event_limit) {}

    void send(const Json& chunk) { decoder.feed("data: " + chunk.dump() + "\n\n"); }
};

BOOST_AUTO_TEST_CASE(chat_option_boundaries) {
    Masking masking;
    auto request = chat_request();
    request.update(Json::parse(R"({
        "temperature":null,"top_p":0.95,"presence_penalty":0,"frequency_penalty":1,
        "max_tokens":null,"max_completion_tokens":100,"stop":null,
        "parallel_tool_calls":false,"tool_choice":"auto","response_format":{"type":"json_object"},
        "reasoning_effort":"high","stream":true,"stream_options":{"include_obfuscation":true}
    })"));
    auto null_effort = request;
    null_effort["reasoning_effort"] = nullptr;
    auto expected_null = null_effort;
    BOOST_CHECK(camo::mask_request(null_effort, masking));
    BOOST_CHECK(null_effort == expected_null);
    for (auto n : {std::size_t{1}, std::size_t{camo::choice_limit}}) {
        request["n"] = n;
        auto copy = request;
        BOOST_CHECK(camo::mask_request(copy, masking));
        BOOST_CHECK(copy == request);
    }
    for (const auto& overrides : Json::parse(R"([
        {"model":"bad model"},{"messages":[]},{"n":0},{"n":1.5},{"unsupported_option":true},
        {"temperature":false},{"seed":1.25},{"tools":{}},{"parallel_tool_calls":"true"},
        {"reasoning_effort":true},{"reasoning_effort":1},{"reasoning_effort":""},
        {"reasoning_effort":"high low"},{"reasoning_effort":"high@example.org"},
        {"reasoning_effort":"high/"},
        {"stream_options":{}},{"stream":true,"stream_options":[]},
        {"stream":true,"stream_options":{"extra":true}},
        {"stream":true,"stream_options":{"include_usage":1}},
        {"messages":[{"role":"unknown","content":"hi"}]},
        {"messages":[{"role":"user","content":null}]},
        {"messages":[{"role":"user","content":"x","tool_calls":[]}]},
        {"messages":[{"role":"user","content":"x","tool_call_id":"a"}]},
        {"messages":[{"role":"user","content":[{"type":"text","text":1}]}]}
    ])")) {
        BOOST_TEST_CONTEXT(overrides.dump()) {
            auto bad = chat_request();
            bad.update(overrides);
            BOOST_CHECK_THROW(camo::mask_request(bad, masking), std::invalid_argument);
        }
    }
    auto too_many = chat_request();
    too_many["n"] = camo::choice_limit + 1;
    BOOST_CHECK_THROW(camo::mask_request(too_many, masking), std::invalid_argument);
    auto long_effort = chat_request();
    long_effort["reasoning_effort"] = std::string(camo::limits::max_effort_bytes + 1, 'a');
    BOOST_CHECK_THROW(camo::mask_request(long_effort, masking), std::invalid_argument);
    {
        auto trimmed = chat_request();
        trimmed["reasoning_effort"] = " high ";
        BOOST_CHECK(!camo::mask_request(trimmed, masking));
        BOOST_CHECK_EQUAL(trimmed.at("reasoning_effort"), "high");
    }
    {
        auto patterns = camo::load_patterns(Json{{"patterns", {{"deny", {{"literal", "DENY"}, {"action", "block"}}}}}});
        Masking blocking(patterns);
        auto sensitive = chat_request();
        sensitive["reasoning_effort"] = "DENY";
        BOOST_CHECK_THROW(camo::mask_request(sensitive, blocking), camo::ProtectedField);
    }
    auto long_name = chat_request();
    long_name["model"] = std::string(camo::limits::max_model_name_bytes + 1, 'a');
    BOOST_CHECK_THROW(camo::mask_request(long_name, masking), std::invalid_argument);
}

BOOST_AUTO_TEST_CASE(chat_text_blocks_and_nullable_tool_content) {
    Masking masking;
    auto request = chat_request();
    request["messages"] = Json::parse(R"([
        {"role":"user","content":[{"type":"text","text":"read a@example.org"}]},
        {"role":"assistant","content":null,"tool_calls":[{"function":{"arguments":"{\"address\":\"a@example.org\"}"}}]}
    ])");
    BOOST_CHECK(!camo::mask_request(request, masking));
    BOOST_CHECK(request.dump().find("a@example.org") == std::string::npos);
    auto& assistant = request.at("messages")[1];
    Json response{{"choices", Json::array({{{"message", assistant}}})}};
    camo::restore_response(response, masking);
    auto& message = response.at("choices")[0].at("message");
    BOOST_CHECK(message.at("content").is_null());
    auto args = message.at("tool_calls")[0].at("function").at("arguments").get<std::string>();
    BOOST_CHECK(Json::parse(args).at("address") == "a@example.org");
}

BOOST_AUTO_TEST_CASE(reject_invalid_choices_and_stream_indices) {
    Masking masking;
    for (auto response : Json::parse(R"([[],{"error":"rejected"},{"choices":{}}])"))
        BOOST_CHECK_THROW(camo::restore_response(response, masking), std::invalid_argument);
    Json oversized{{"choices", std::vector<Json>(camo::choice_limit + 1)}};
    BOOST_CHECK_THROW(camo::restore_response(oversized, masking), std::invalid_argument);
    for (auto index : Json::array({-1, 0.5, camo::choice_limit})) {
        Stream stream(Api::chat);
        Json chunk{{"choices", Json::array({{{"index", index}, {"delta", Json::object()}}})}};
        BOOST_CHECK_THROW(stream.send(chunk), std::invalid_argument);
        BOOST_CHECK(stream.events.empty());
    }
    for (const auto& message : Json::parse(R"([
        {"tool_calls":[null,{"function":null},{"function":{}},{"function":{"name":42,"arguments":null}},
            {"function":{"arguments":"CAMO"}}]},
        {"tool_calls":{"function":{"arguments":"CAMO"}}}
    ])")) {
        Json response{{"choices", Json::array({{{"index", 0}, {"message", message}}})}};
        BOOST_CHECK_NO_THROW(camo::restore_response(response, masking));
    }
}

BOOST_AUTO_TEST_CASE(interleaved_tool_argument_fragments) {
    Stream stream(Api::chat);
    const std::string values[]{"first@example.org","second@example.org"};
    std::string encoded[2],result[2];
    for (int i:{0,1}) encoded[i]=Json{{"path",stream.masking.mask(values[i])}}.dump();
    for (int i:{0,1,1,0}) {
        auto bytes=encoded[i].substr(0,encoded[i].size()>30 ? 28 : std::string::npos);
        encoded[i].erase(0,bytes.size());
        Json call={{"index",i},{"function",{{"arguments",bytes}}}};
        Json choice={{"index",0},{"delta",{{"tool_calls",Json::array({call})}}}};
        stream.send({{"choices",Json::array({choice})}});
    }
    stream.decoder.feed("data: [DONE]\n\n");
    for (auto& frame:stream.events) for (auto& choice:frame.at("choices")) {
        auto delta=choice.at("delta");
        if (!delta.contains("tool_calls")) continue;
        for (auto& call:delta.at("tool_calls")) {
            auto index=call.at("index").get<unsigned>();
            BOOST_REQUIRE_LT(index,2u);
            result[index]+=call.at("function").value("arguments","");
        }
    }
    for (int i:{0,1}) BOOST_CHECK(Json::parse(result[i]).at("path") == values[i]);
}

BOOST_AUTO_TEST_CASE(malformed_final_frame_is_not_completion) {
    Stream stream(Api::chat);
    stream.send(Json::parse(R"({"choices":[{"index":0,"delta":{"content":"ok"}}]})"));
    BOOST_CHECK_THROW(stream.decoder.feed("data: {invalid}\n\n"),std::exception);
    BOOST_CHECK(!stream.decoder.done());
    BOOST_REQUIRE_EQUAL(stream.events.size(),1u);
    BOOST_CHECK(stream.events.front().at("choices")[0].at("delta").at("content") == "ok");
}

BOOST_AUTO_TEST_CASE(chat_stream_tolerates_malformed_tool_calls) {
    const std::vector<std::pair<std::string, std::string>> cases{
        {R"({"choices":[{"index":0,"delta":{"tool_calls":{}}}]})",
         R"({"choices":[{"index":0,"delta":{}}]})"},
        {R"({"choices":[{"index":0,"delta":{"content":"kept","tool_calls":null}}]})",
         R"({"choices":[{"index":0,"delta":{"content":"kept"}}]})"},
        {R"({"choices":[{"index":0,"delta":{"tool_calls":[
             null,{"index":"0"},{"index":-1},{"index":999999},
             {"index":0,"function":"read"},{"index":0,"function":{"name":42}},
             {"index":9223372036854775808},
             {"index":0,"function":{"arguments":{}}}]}}]})",
         R"({"choices":[{"index":0,"delta":{"tool_calls":[
             {"index":0},{"index":0,"function":{}},{"index":0,"function":{}}]}}]})"},
        {R"({"choices":[{"index":0,"delta":{"content":"sibling","tool_calls":[
             null,{"index":"bad"},{"index":0.5},
             {"index":2,"id":"call_2","type":"function","function":{"name":"search","arguments":"{\"q\":\"x\"}"}},
             {"index":3,"function":{"name":7,"arguments":"part"}},
             {"index":4,"function":[]}]}}]})",
         R"({"choices":[{"index":0,"delta":{"content":"sibling","tool_calls":[
             {"index":2,"id":"call_2","type":"function","function":{"name":"search","arguments":"{\"q\":\"x\"}"}},
             {"index":3,"function":{"arguments":"part"}},{"index":4}]}}]})"},
    };
    for (const auto& [input, expected] : cases) {
        BOOST_TEST_CONTEXT(input) {
            Stream stream(Api::chat);
            BOOST_CHECK_NO_THROW(stream.send(Json::parse(input)));
            BOOST_REQUIRE_EQUAL(stream.events.size(), 1u);
            const auto want = Json::parse(expected);
            BOOST_CHECK_MESSAGE(stream.events[0] == want,
                                "got " << stream.events[0].dump() << " expected " << want.dump());
            BOOST_CHECK(!stream.decoder.done());
        }
    }
}

BOOST_AUTO_TEST_CASE(stream_finalization_preserves_metadata_and_partial_text) {
    Stream stream(Api::chat);
    stream.masking.mask("a@example.org");
    stream.decoder.feed("id: 42\nretry: 1000\n\ndata\n");
    stream.send(Json::parse(R"({"id":"x","model":"test","choices":[
        {"index":0,"delta":{"content":"CAMO","refusal":null}},
        {"index":1,"delta":{"tool_calls":[{"index":0},{"index":0,"function":{"name":"read"}},
            {"index":0,"function":{"arguments":"CAMO"}},{"index":1,"function":{"arguments":"{}"}}]}}
    ]})"));
    stream.send(Json::parse(R"({"choices":[{"index":1,"delta":null,"finish_reason":"tool_calls"}]})"));
    stream.decoder.feed("data: [DONE]\n\ndata: invalid\n\n");
    BOOST_REQUIRE(stream.decoder.done());
    BOOST_REQUIRE_EQUAL(stream.events.size(), 3u);
    auto& tools = stream.events[1].at("choices")[0].at("delta").at("tool_calls");
    BOOST_REQUIRE_EQUAL(tools.size(), 1u);
    BOOST_CHECK(tools[0].at("function").at("arguments") == "CAMO");
    BOOST_CHECK(stream.events.back().at("id") == "x");
    BOOST_CHECK(stream.events.back().at("choices")[0].at("delta").at("content") == "CAMO");
}

BOOST_AUTO_TEST_CASE(ner_covers_metadata_and_immutable_fields) {
    struct Detector final : camo::EntityDetector {
        void detect(std::string_view text, std::vector<camo::Detection>& hits) const override {
            if (text == "London") throw camo::PolicyBlocked();
            if (text == "Wolfgang" || text == "John Smith" || text == "Microsoft")
                hits.push_back({0,text.size(),text == "Microsoft"});
        }
    };
    camo::DetectionPolicy policy{camo::default_patterns()};
    policy.detector = std::make_shared<Detector>();
    Masking masking(policy);
    for (auto key : {"type","role","id","name","call_id","tool_use_id","status","previous_response_id"}) {
        Json body = Json::parse(R"({"model":"mock","input":[{"content":"hello"}]})");
        body["input"][0][key] = "London";
        BOOST_CHECK_THROW(camo::mask_native(body,masking,Api::responses),camo::PolicyBlocked);
        body["input"][0][key] = "Wolfgang";
        camo::mask_native(body,masking,Api::responses);
        BOOST_CHECK(body["input"][0][key] == masking.mask("Wolfgang"));
        BOOST_CHECK(!body.dump().contains("Wolfgang"));
    }
    for (auto item : Json::parse(R"([{"signature":"London"},{"thoughtSignature":"Wolfgang"},
        {"encrypted_content":"Microsoft"},{"John Smith":"x"},{"type":"thinking","thinking":"Wolfgang","signature":"opaque"},
        {"type":"redacted_thinking","data":"Wolfgang"}])")) {
        Json body{{"model","mock"},{"messages",Json::array({item})}};
        BOOST_CHECK_THROW(camo::mask_native(body,masking,Api::messages),camo::PolicyBlocked);
    }
    auto chat = Json::parse(R"({"model":"mock","messages":[{"role":"user","content":"hello"}],"tools":[{"type":"function","function":{"name":"Wolfgang"}}]})");
    camo::mask_request(chat,masking);
    BOOST_CHECK(chat["tools"][0]["function"]["name"] == masking.mask("Wolfgang"));
    chat["model"] = "London";
    BOOST_CHECK_THROW(camo::mask_request(chat,masking),camo::PolicyBlocked);
}

BOOST_AUTO_TEST_CASE(json_policy_unknown_fields) {
    camo::DetectionPolicy reject{camo::default_patterns()};
    reject.privacy.unknown_fields = camo::PrivacySettings::UnknownFields::reject;
    Masking strict(reject);
    Json bad{{"model", "mock"}, {"input", Json::array({{{"type", "message"}, {"role", "user"},
                                                         {"content", "hello"}, {"unknown_field", "x"}}})}};
    BOOST_CHECK_THROW(camo::mask_native(bad, strict, Api::responses), std::invalid_argument);
    Json signed_unknown{{"model", "mock"}, {"input", Json::array({{{"type", "thinking"},
        {"thinking", "ok"}, {"signature", "opaque"}, {"unknown_field", "x"}}})}};
    BOOST_CHECK_THROW(camo::mask_native(signed_unknown, strict, Api::responses), std::invalid_argument);
    Json arguments{{"model", "mock"}, {"input", Json::array({{{"type", "function_call"},
                                                              {"arguments", R"({"free_form":"person@example.org"})"}}})}};
    BOOST_CHECK_NO_THROW(camo::mask_native(arguments, strict, Api::responses));
    BOOST_CHECK(!arguments.dump().contains("person@example.org"));
    Json mcp{{"jsonrpc", "2.0"}, {"id", 1}, {"method", "tools/call"},
             {"params", {{"name", "Read"}, {"arguments", {{"free_form", "person@example.org"}}}}}};
    BOOST_CHECK(!camo::prepare_mcp(mcp, strict));
    BOOST_CHECK(!mcp.dump().contains("person@example.org"));
    Json unknown_mcp{{"jsonrpc", "2.0"}, {"id", 1}, {"method", "ping"}, {"params", {{"extra", true}}}};
    BOOST_CHECK_THROW(camo::prepare_mcp(unknown_mcp, strict), std::invalid_argument);
    Json mcp_initialize{{"jsonrpc", "2.0"}, {"id", 1}, {"method", "initialize"},
                        {"params", {{"protocolVersion", "2025-06-18"}, {"capabilities", {{"tools", {{"listChanged", true}}}}},
                                    {"clientInfo", {{"name", "client"}, {"version", "1"}}}}}};
    BOOST_CHECK_NO_THROW(camo::prepare_mcp(mcp_initialize, strict));
    Json messages_tool{{"model", "mock"}, {"max_tokens", 10},
                       {"messages", Json::array({{{"role", "user"}, {"content", "hello"}}})},
                       {"tools", Json::array({{{"name", "Read"}, {"description", "read"},
                                                {"input_schema", {{"type", "object"}, {"properties", {{"path", {{"type", "string"}}}}}}}}})}};
    BOOST_CHECK_NO_THROW(camo::mask_native(messages_tool, strict, Api::messages));
    Json responses_reasoning{{"model", "mock"}, {"input", "hello"}, {"reasoning", {{"effort", "high"}}},
                             {"metadata", {{"custom_key", "custom_value"}}}};
    BOOST_CHECK_NO_THROW(camo::mask_native(responses_reasoning, strict, Api::responses));
    Json gemini_config{{"contents", Json::array({{{"role", "user"}, {"parts", Json::array({{{"text", "hello"}}})}}})},
                       {"generationConfig", {{"maxOutputTokens", 20}, {"topP", 0.5},
                                             {"thinkingConfig", {{"thinkingLevel", "HIGH"}}}}}};
    BOOST_CHECK_NO_THROW(camo::mask_native(gemini_config, strict, Api::gemini));
    Json anthropic_effort{{"model", "mock"}, {"max_tokens", 10},
                          {"output_config", {{"effort", "high"}}},
                          {"messages", Json::array({{{"role", "user"}, {"content", "hello"}}})}};
    BOOST_CHECK_NO_THROW(camo::mask_native(anthropic_effort, strict, Api::messages));
    Json formatted{{"model", "mock"}, {"input", "hello"},
                   {"text", {{"format", {{"type", "json_schema"}, {"name", "x"}, {"schema", {{"type", "object"}}}}}}}};
    BOOST_CHECK_NO_THROW(camo::mask_native(formatted, strict, Api::responses));
    Json anthropic{{"model", "mock"}, {"max_tokens", 10},
                   {"thinking", {{"type", "enabled"}, {"budget_tokens", 10}}},
                   {"messages", Json::array({{{"role", "user"}, {"content", Json::array({{{"type", "tool_result"},
                       {"tool_use_id", "x"}, {"is_error", false}, {"content", "ok"}}})}}})}};
    BOOST_CHECK_NO_THROW(camo::mask_native(anthropic, strict, Api::messages));
    Json mcp_tools{{"jsonrpc", "2.0"}, {"id", 1}, {"result", {{"tools", Json::array({{{"name", "Read"},
        {"inputSchema", {{"type", "object"}, {"properties", {{"path", {{"type", "string"}}}}}}}}})}}}};
    BOOST_CHECK_NO_THROW(camo::protect_mcp_result(mcp_tools, strict, Json(1)));

    camo::DetectionPolicy inspect{camo::default_patterns()};
    Masking permissive(inspect);
    Json allowed{{"model", "mock"}, {"input", Json::array({{{"type", "message"}, {"role", "user"},
                                                             {"content", "hello"}, {"unknown_field", "person@example.org"}}})}};
    BOOST_CHECK_NO_THROW(camo::mask_native(allowed, permissive, Api::responses));
    BOOST_CHECK(!allowed.dump().contains("person@example.org"));
}

BOOST_AUTO_TEST_CASE(known_field_covers_adapter_protocol_fields) {
    for (const auto* key : {
             "stream_id", "generate", "sequence_number", "system_fingerprint",
             "summary_index", "item_id", "partial_json", "content_block",
             "content_block_index", "content_block_start", "content_block_delta",
             "content_block_stop", "message_stop", "mimeType", "mime_type", "media_type",
             "content_type", "filename", "file_url", "file_uri", "imageUri", "fileUri",
             "base64", "bytes", "video", "inlineData", "fileData", "inline_data", "file_data",
             "model", "messages", "input", "contents", "jsonrpc", "method", "params",
             "candidates", "generationConfig", "thinkingConfig", "thinkingLevel",
             "thinkingBudget", "output_config", "reasoning_effort",
             "capabilities", "clientInfo", "protocolVersion"}) {
        BOOST_TEST_CONTEXT(key) { BOOST_CHECK(camo::json_policy::known_field(key)); }
    }
    BOOST_CHECK(!camo::json_policy::known_field("unknown_field"));
}

BOOST_AUTO_TEST_CASE(native_rejects_invalid_shapes_and_protected_fields) {
    Masking masking;
    for (auto body : Json::parse(R"([null,{"model":1},{"model":""},{"model":"m","messages":"text"}])"))
        BOOST_CHECK_THROW(camo::mask_native(body, masking, Api::messages), std::invalid_argument);
    Json bad_gemini{{"contents", "text"}};
    BOOST_CHECK_THROW(camo::mask_native(bad_gemini, masking, Api::gemini), std::invalid_argument);
    for (auto item : Json::parse(R"([
        {"type":"image"},{"type":"document"},{"type":"input_file"},{"type":"input_audio"},
        {"inlineData":{}},{"fileData":{}},{"inline_data":{}},{"file_data":{}},
        {"type":"redacted_thinking","data":42},
        {"type":"redacted_thinking","a@example.org":"value"},
        {"encrypted_content":"a@example.org"},{"signature":"a@example.org"},{"thoughtSignature":"a@example.org"}
    ])")) {
        Json body{{"model", "m"}, {"input", Json::array({item})}};
        BOOST_TEST_CONTEXT(item.dump()) {
            if (item.contains("signature") || item.contains("thoughtSignature") || item.contains("encrypted_content") || item.contains("a@example.org")) {
                BOOST_CHECK_THROW(camo::mask_native(body, masking, Api::responses), camo::ProtectedField);
            } else {
                BOOST_CHECK_THROW(camo::mask_native(body, masking, Api::responses), std::invalid_argument);
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(native_embedded_json_and_opaque_history) {
    Masking masking;
    auto body = Json::parse(R"({"model":"m","previous_response_id":"resp_1","input":[
        {"type":"tool_use","input":{"text":"a@example.org"},"tool_use_id":"tool_1"},
        {"type":"thinking","thinking":"a@example.org"},
        {"type":"reasoning","encrypted_content":null},
        {"type":"function_call","call_id":"c","status":"completed","arguments":"  "},
        {"type":"function_call_output","output":"[not JSON a@example.org"},
        {"type":"function_call_output","output":"[\"a@example.org\"]"},
        {"type":"message","input":"a@example.org","content":"a@example.org"}
    ]})");
    camo::mask_native(body, masking, Api::responses);
    BOOST_CHECK(body.dump().find("a@example.org") == std::string::npos);
    auto token = masking.mask("a@example.org");
    Json reply{{"signature", token}, {"thoughtSignature", token}, {"arguments", {{"value", token}}}};
    camo::restore_native(reply, masking);
    BOOST_CHECK(reply.at("signature") == token);
    BOOST_CHECK(reply.at("thoughtSignature") == token);
    BOOST_CHECK(reply.at("arguments").at("value") == "a@example.org");
    body["input"].push_back({{"type", "function_call"}, {"arguments", "[invalid"}});
    BOOST_CHECK_THROW(camo::mask_native(body, masking, Api::responses), Json::parse_error);
}

BOOST_AUTO_TEST_CASE(gemini_stream_metadata_tools_and_finish) {
    Stream stream(Api::gemini);
    const auto token = stream.masking.mask("owner@example.org");
    stream.send({{"usageMetadata", {{"totalTokenCount", 4}}}});
    auto chunk = Json::parse(
        R"({"candidates":[{"content":{"parts":[{"functionCall":{"args":{}}},{"text":"CAMO"}]}}]})");
    chunk["candidates"][0]["content"]["parts"][0]["functionCall"]["args"]["owner"] = token;
    stream.send(chunk);
    stream.send(Json::parse(R"({"candidates":[{"finishReason":"STOP"},{"index":1,"finishReason":"STOP"}]})"));
    BOOST_REQUIRE_EQUAL(stream.events.size(), 3u);
    BOOST_CHECK(stream.events[0].contains("usageMetadata"));
    BOOST_CHECK(stream.events[1].dump().find("owner@example.org") != std::string::npos);
    BOOST_CHECK(stream.events[2].at("candidates")[0].at("content").at("parts")[0].at("text") == "CAMO");
    chunk["candidates"][0]["index"] = camo::choice_limit;
    BOOST_CHECK_THROW(stream.send(chunk), std::invalid_argument);
    Stream malformed(Api::gemini);
    const std::vector<std::pair<std::string, std::string>> malformed_cases{
        {R"({"candidates":{}})", "{}"},
        {R"({"candidates":{},"usageMetadata":{"totalTokenCount":2}})",
         R"({"usageMetadata":{"totalTokenCount":2}})"},
        {R"({"candidates":[1]})", R"({"candidates":[]})"},
        {R"({"candidates":[{"content":"bad"}]})", R"({"candidates":[{}]})"},
        {R"({"candidates":[{"content":{"parts":{}}}]})",
         R"({"candidates":[{"content":{}}]})"},
        {R"({"candidates":[{"content":{"parts":[{"text":42}]}}]})",
         R"({"candidates":[{"content":{"parts":[]}}]})"},
        {R"({"candidates":[{"finishReason":"STOP","content":"bad"}]})",
         R"({"candidates":[{"finishReason":"STOP"}]})"},
        {R"({"candidates":[{"index":null}]})", R"({"candidates":[]})"},
        {R"({"candidates":[{"index":"0"}]})", R"({"candidates":[]})"},
        {R"({"candidates":[{"index":-1}]})", R"({"candidates":[]})"},
        {R"({"candidates":[{"index":0.5}]})", R"({"candidates":[]})"},
        {R"({"candidates":[{"content":{"parts":[{"text":"ok"},{"text":42},{"text":42,"thought":true},7]},"finishReason":"STOP","safetyRatings":{"x":1}},7,{"index":"bad","content":{"parts":[{"text":"drop"}]}}]})",
         R"({"candidates":[{"content":{"parts":[{"text":"ok"},{"thought":true}]},"finishReason":"STOP","safetyRatings":{"x":1}}]})"},
    };
    for (const auto& [input, expected] : malformed_cases) {
        BOOST_TEST_CONTEXT(input) {
            BOOST_CHECK_NO_THROW(malformed.send(Json::parse(input)));
            BOOST_REQUIRE_EQUAL(malformed.events.size(), 1u);
            BOOST_CHECK_EQUAL(malformed.events[0].dump(), expected);
            malformed.events.clear();
        }
    }
    Stream broken_flush(Api::gemini);
    broken_flush.masking.mask("owner@example.org");
    broken_flush.send({{"candidates", Json::array({{{"content", {{"parts", Json::array({{{"text", "CAMO"}}})}}}}})}});
    broken_flush.send({{"candidates", Json::array({{{"finishReason", "STOP"}, {"content", "bad"}}})}});
    BOOST_REQUIRE_EQUAL(broken_flush.events.size(), 2u);
    BOOST_CHECK(broken_flush.events[1].at("candidates")[0].at("content").at("parts")[0].at("text") == "CAMO");
    Stream broken_parts(Api::gemini);
    broken_parts.masking.mask("owner@example.org");
    broken_parts.send({{"candidates", Json::array({{{"content", {{"parts", Json::array({{{"text", "CAMO"}}})}}}}})}});
    broken_parts.send({{"candidates", Json::array({{{"finishReason", "STOP"}, {"content", {{"parts", "bad"}}}}})}});
    BOOST_REQUIRE_EQUAL(broken_parts.events.size(), 2u);
    BOOST_CHECK(broken_parts.events[1].at("candidates")[0].at("content").at("parts")[0].at("text") == "CAMO");
}

BOOST_AUTO_TEST_CASE(native_stream_tolerates_malformed_event_shapes) {
    Stream stream(Api::responses);
    for (const auto& bad : Json::parse(R"([
        null,[],{},{"type":42},{"type":"response.output_text.delta","delta":42}
    ])")) {
        BOOST_CHECK_NO_THROW(stream.send(bad));
    }
    BOOST_CHECK(stream.events.empty());
    BOOST_CHECK(!stream.decoder.done());
}

BOOST_AUTO_TEST_CASE(native_pending_fragments_are_isolated_by_output) {
    Stream stream(Api::responses);
    stream.masking.mask("owner@example.org");
    stream.send({{"type", "response.mcp_call_arguments.delta"}, {"delta", "CAMO"}});
    const auto passthrough = Json::parse(R"([
        {"type":"response.created"},
        {"type":"response.output_text.delta"},
        {"type":"response.output_text.delta","delta":{}},
        {"type":"response.output_item.done","output_index":1},
        {"type":"response.output_text.done"},
        {"type":"response.mcp_call_arguments.done","content_index":1},
        {"type":"response.mcp_call_arguments.done","summary_index":1}
    ])");
    for (const auto& event : passthrough)
        stream.send(event);
    BOOST_REQUIRE_EQUAL(stream.events.size(), 8u);
    BOOST_CHECK(stream.events[0] == Json::parse(R"({"type":"response.mcp_call_arguments.delta","delta":""})"));
    for (std::size_t i = 0; i < passthrough.size(); ++i)
        BOOST_CHECK(stream.events[i + 1] == passthrough[i]);
    stream.send({{"type", "response.output_item.done"}, {"output_index", 0}});
    BOOST_REQUIRE_EQUAL(stream.events.size(), 10u);
    BOOST_CHECK(stream.events[8] == Json::parse(R"({"type":"response.mcp_call_arguments.delta","delta":"CAMO"})"));
    BOOST_CHECK(stream.events[9] == Json::parse(R"({"type":"response.output_item.done","output_index":0})"));
    stream.send({{"type", "response.incomplete"}});
    BOOST_REQUIRE_EQUAL(stream.events.size(), 11u);
    BOOST_CHECK(stream.events[10] == Json::parse(R"({"type":"response.incomplete"})"));
    BOOST_CHECK(stream.decoder.done());
    stream.send({{"type", "response.completed"}});
    BOOST_CHECK_EQUAL(stream.events.size(), 11u);
    Stream failed(Api::responses);
    failed.send({{"type", "response.failed"}});
    BOOST_CHECK(failed.decoder.done());

    Stream scoped(Api::responses);
    scoped.masking.restore_rules.fields["Read"]["private"] = false;
    const std::string secret = "owner@example.org";
    const auto token = scoped.masking.mask(secret);
    const auto args = Json{{"public", token}, {"private", token}}.dump();
    scoped.send({{"type", "response.output_item.added"}, {"output_index", 0}, {"item", {{"name", "Read"}}}});
    scoped.send({{"type", "response.output_item.added"}, {"output_index", 1}, {"item", {{"name", "Read"}}}});
    scoped.send({{"type", "response.function_call_arguments.delta"}, {"output_index", 1}, {"delta", args}});
    scoped.send({{"type", "response.function_call_arguments.delta"}, {"output_index", 0}, {"delta", args}});
    BOOST_REQUIRE_EQUAL(scoped.events.size(), 4u);
    BOOST_CHECK(scoped.events[2].at("delta") == "");
    BOOST_CHECK(scoped.events[3].at("delta") == "");
    BOOST_CHECK_EQUAL(scoped.decoder.buffered_bytes(), 8u + 2 * args.size());
    scoped.send({{"type", "response.output_item.done"}, {"output_index", 1}});
    BOOST_REQUIRE_EQUAL(scoped.events.size(), 6u);
    BOOST_CHECK_EQUAL(scoped.events[4].at("type").get<std::string>(), "response.function_call_arguments.delta");
    BOOST_CHECK_EQUAL(scoped.events[4].at("output_index").get<unsigned>(), 1u);
    const auto restored1 = Json::parse(scoped.events[4].at("delta").get<std::string>());
    BOOST_CHECK(restored1.at("public") == secret);
    BOOST_CHECK(restored1.at("private") == token);
    BOOST_CHECK(scoped.events[5] == Json::parse(R"({"type":"response.output_item.done","output_index":1})"));
    BOOST_CHECK_EQUAL(scoped.decoder.buffered_bytes(), 4u + args.size());
    scoped.send({{"type", "response.output_item.done"}, {"output_index", 1}});
    BOOST_REQUIRE_EQUAL(scoped.events.size(), 7u);
    BOOST_CHECK(scoped.events[6] == Json::parse(R"({"type":"response.output_item.done","output_index":1})"));
    BOOST_CHECK_EQUAL(scoped.decoder.buffered_bytes(), 4u + args.size());
    scoped.send({{"type", "response.output_item.done"}, {"output_index", 0}});
    BOOST_REQUIRE_EQUAL(scoped.events.size(), 9u);
    BOOST_CHECK_EQUAL(scoped.events[7].at("output_index").get<unsigned>(), 0u);
    const auto restored0 = Json::parse(scoped.events[7].at("delta").get<std::string>());
    BOOST_CHECK(restored0.at("public") == secret);
    BOOST_CHECK(restored0.at("private") == token);
    BOOST_CHECK(scoped.events[8] == Json::parse(R"({"type":"response.output_item.done","output_index":0})"));
    BOOST_CHECK_EQUAL(scoped.decoder.buffered_bytes(), 0u);
    scoped.send({{"type", "response.completed"}});
    BOOST_REQUIRE_EQUAL(scoped.events.size(), 10u);
    BOOST_CHECK(scoped.events[9] == Json::parse(R"({"type":"response.completed"})"));
    BOOST_CHECK(scoped.decoder.done());

    Stream ordered(Api::responses);
    ordered.masking.mask("owner@example.org");
    ordered.send({{"type", "response.output_text.delta"}, {"output_index", 1}, {"content_index", 0}, {"delta", "CAMO"}});
    ordered.send({{"type", "response.output_text.delta"}, {"output_index", 0}, {"content_index", 0}, {"delta", "CAMO"}});
    BOOST_REQUIRE_EQUAL(ordered.events.size(), 2u);
    BOOST_CHECK(ordered.events[0].at("delta") == "");
    BOOST_CHECK(ordered.events[1].at("delta") == "");
    ordered.send({{"type", "response.completed"}});
    BOOST_REQUIRE_EQUAL(ordered.events.size(), 5u);
    BOOST_CHECK_EQUAL(ordered.events[2].at("output_index").get<unsigned>(), 0u);
    BOOST_CHECK(ordered.events[2].at("delta") == "CAMO");
    BOOST_CHECK_EQUAL(ordered.events[3].at("output_index").get<unsigned>(), 1u);
    BOOST_CHECK(ordered.events[3].at("delta") == "CAMO");
    BOOST_CHECK(ordered.events[4] == Json::parse(R"({"type":"response.completed"})"));
    BOOST_CHECK(ordered.decoder.done());
}

BOOST_AUTO_TEST_CASE(native_stream_limits_unresolved_fragments) {
    Stream stream(Api::responses);
    stream.masking.restore_rules.fields["Read"]["private"] = false;
    auto delta = [&](std::size_t index) {
        stream.send({{"type", "response.function_call_arguments.delta"}, {"output_index", index}, {"delta", "x"}});
    };
    for (std::size_t i = 0; i < camo::limits::max_pending_deltas; ++i)
        delta(i);
    BOOST_CHECK_EQUAL(stream.decoder.buffered_bytes(), camo::limits::max_pending_deltas);
    BOOST_CHECK_THROW(delta(camo::limits::max_pending_deltas), std::length_error);
    BOOST_CHECK_EQUAL(stream.events.size(), camo::limits::max_pending_deltas);
    BOOST_CHECK_EQUAL(stream.decoder.buffered_bytes(), 0u);
    BOOST_CHECK(!stream.decoder.done());
    stream.send({{"type", "response.output_item.done"}, {"output_index", 0}});
    BOOST_REQUIRE_EQUAL(stream.events.size(), camo::limits::max_pending_deltas + 1);
    BOOST_CHECK(stream.events.back() == Json::parse(R"({"type":"response.output_item.done","output_index":0})"));
    stream.send({{"type", "response.completed"}});
    BOOST_REQUIRE_EQUAL(stream.events.size(), camo::limits::max_pending_deltas + 2);
    BOOST_CHECK(stream.events.back() == Json::parse(R"({"type":"response.completed"})"));
    BOOST_CHECK(stream.decoder.done());
}

BOOST_AUTO_TEST_CASE(messages_flush_only_at_matching_stop_or_terminal) {
    Stream stream(Api::messages);
    stream.masking.mask("owner@example.org");
    stream.send({{"type", "content_block_delta"}, {"index", 0}, {"delta", {{"text", "CAMO"}}}});
    stream.send({{"type", "content_block_delta"}, {"index", 1}, {"delta", {{"thinking", "opaque"}}}});
    stream.send({{"type", "content_block_stop"}, {"index", 1}});
    BOOST_REQUIRE_EQUAL(stream.events.size(), 3u);
    const auto first_events = Json::parse(R"([
        {"type":"content_block_delta","index":0,"delta":{"text":""}},
        {"type":"content_block_delta","index":1,"delta":{"thinking":"opaque"}},
        {"type":"content_block_stop","index":1}
    ])");
    for (std::size_t i = 0; i < first_events.size(); ++i)
        BOOST_CHECK(stream.events[i] == first_events[i]);
    stream.send({{"type", "message_stop"}});
    BOOST_REQUIRE_EQUAL(stream.events.size(), 5u);
    BOOST_CHECK(stream.events[3] == Json::parse(R"({"type":"content_block_delta","index":0,"delta":{"text":"CAMO"}})"));
    BOOST_CHECK(stream.events[4] == Json::parse(R"({"type":"message_stop"})"));
    BOOST_CHECK(stream.decoder.done());
    stream.send({{"type", "message_stop"}});
    BOOST_CHECK_EQUAL(stream.events.size(), 5u);

    Stream stops(Api::messages);
    stops.masking.restore_rules.fields["Read"]["private"] = false;
    const std::string secret = "owner@example.org";
    const auto token = stops.masking.mask(secret);
    const auto args = Json{{"public", token}, {"private", token}}.dump();
    auto start = [&](unsigned index) {
        stops.send({{"type", "content_block_start"}, {"index", index}, {"content_block", {{"name", "Read"}}}});
    };
    auto partial = [&](unsigned index) {
        stops.send({{"type", "content_block_delta"}, {"index", index}, {"delta", {{"partial_json", args}}}});
    };
    start(0);
    start(1);
    partial(0);
    partial(1);
    BOOST_CHECK_EQUAL(stops.decoder.buffered_bytes(), 8u + 2 * args.size());
    stops.send({{"type", "content_block_stop"}, {"index", 2}});
    BOOST_REQUIRE_EQUAL(stops.events.size(), 5u);
    BOOST_CHECK(stops.events[4] == Json::parse(R"({"type":"content_block_stop","index":2})"));
    BOOST_CHECK_EQUAL(stops.decoder.buffered_bytes(), 8u + 2 * args.size());
    stops.send({{"type", "content_block_stop"}, {"index", 1}});
    BOOST_REQUIRE_EQUAL(stops.events.size(), 7u);
    BOOST_CHECK_EQUAL(stops.events[5].at("type").get<std::string>(), "content_block_delta");
    BOOST_CHECK_EQUAL(stops.events[5].at("index").get<unsigned>(), 1u);
    const auto restored1 = Json::parse(stops.events[5].at("delta").at("partial_json").get<std::string>());
    BOOST_CHECK(restored1.at("public") == secret);
    BOOST_CHECK(restored1.at("private") == token);
    BOOST_CHECK(stops.events[6] == Json::parse(R"({"type":"content_block_stop","index":1})"));
    BOOST_CHECK_EQUAL(stops.decoder.buffered_bytes(), 4u + args.size());
    stops.send({{"type", "content_block_stop"}, {"index", 1}});
    BOOST_REQUIRE_EQUAL(stops.events.size(), 8u);
    BOOST_CHECK(stops.events[7] == Json::parse(R"({"type":"content_block_stop","index":1})"));
    BOOST_CHECK_EQUAL(stops.decoder.buffered_bytes(), 4u + args.size());
    stops.send({{"type", "message_stop"}});
    BOOST_REQUIRE_EQUAL(stops.events.size(), 10u);
    BOOST_CHECK_EQUAL(stops.events[8].at("index").get<unsigned>(), 0u);
    const auto restored0 = Json::parse(stops.events[8].at("delta").at("partial_json").get<std::string>());
    BOOST_CHECK(restored0.at("public") == secret);
    BOOST_CHECK(restored0.at("private") == token);
    BOOST_CHECK(stops.events[9] == Json::parse(R"({"type":"message_stop"})"));
    BOOST_CHECK_EQUAL(stops.decoder.buffered_bytes(), 0u);
    BOOST_CHECK(stops.decoder.done());

    Stream limited(Api::messages, 512);
    limited.masking.restore_rules.fields["Read"]["private"] = false;
    const auto limited_token = limited.masking.mask(secret);
    const auto limited_args = Json{{"public", limited_token}, {"private", limited_token}}.dump();
    limited.send({{"type", "content_block_start"}, {"index", 0}, {"content_block", {{"name", "Read"}}}});
    const std::string chunk(180, 'a');
    limited.send({{"type", "content_block_delta"}, {"index", 0}, {"delta", {{"partial_json", chunk}}}});
    limited.send({{"type", "content_block_delta"}, {"index", 0}, {"delta", {{"partial_json", chunk}}}});
    BOOST_CHECK_EQUAL(limited.decoder.buffered_bytes(), 4u + 2 * chunk.size());
    BOOST_CHECK_THROW(
        limited.send({{"type", "content_block_delta"}, {"index", 0}, {"delta", {{"partial_json", chunk}}}}),
        std::length_error);
    BOOST_CHECK_EQUAL(limited.events.size(), 3u);
    BOOST_CHECK_EQUAL(limited.decoder.buffered_bytes(), 0u);
    BOOST_CHECK(!limited.decoder.done());
    limited.send({{"type", "content_block_start"}, {"index", 0}, {"content_block", {{"name", "Read"}}}});
    limited.send({{"type", "content_block_delta"}, {"index", 0}, {"delta", {{"partial_json", limited_args}}}});
    limited.send({{"type", "content_block_stop"}, {"index", 0}});
    BOOST_REQUIRE_EQUAL(limited.events.size(), 7u);
    BOOST_CHECK(limited.events[4].at("delta").at("partial_json") == "");
    const auto recovered = Json::parse(limited.events[5].at("delta").at("partial_json").get<std::string>());
    BOOST_CHECK(recovered.at("public") == secret);
    BOOST_CHECK(recovered.at("private") == limited_token);
    BOOST_CHECK(limited.events[6] == Json::parse(R"({"type":"content_block_stop","index":0})"));
    BOOST_CHECK_EQUAL(limited.decoder.buffered_bytes(), 0u);
    limited.send({{"type", "message_stop"}});
    BOOST_REQUIRE_EQUAL(limited.events.size(), 8u);
    BOOST_CHECK(limited.decoder.done());

    Stream errored(Api::responses);
    errored.masking.restore_rules.fields["Read"]["private"] = false;
    errored.send({{"type", "response.output_item.added"}, {"output_index", 0}, {"item", {{"name", "Read"}}}});
    errored.send({{"type", "response.function_call_arguments.delta"}, {"output_index", 0}, {"delta", "{\"a\":1}"}});
    BOOST_CHECK_GT(errored.decoder.buffered_bytes(), 0u);
    errored.send({{"type", "response.failed"}});
    BOOST_REQUIRE_EQUAL(errored.events.size(), 3u);
    BOOST_CHECK(errored.events[2] == Json::parse(R"({"type":"response.failed"})"));
    BOOST_CHECK_EQUAL(errored.decoder.buffered_bytes(), 0u);
    BOOST_CHECK(errored.decoder.done());
}

BOOST_AUTO_TEST_CASE(request_telemetry_extracts_protocol_fields) {
    {
        auto telemetry = camo::request_telemetry(
            Json{{"model", " gpt-4o "}, {"reasoning_effort", " high\n"},
                 {"messages", Json::array({{{"role", "user"}, {"content", "hello"}}})}},
            Api::chat);
        BOOST_CHECK_EQUAL(telemetry.model, "gpt-4o");
        BOOST_CHECK_EQUAL(telemetry.effort, "high");
    }
    {
        auto telemetry = camo::request_telemetry(
            Json{{"model", "o3"}, {"reasoning", {{"effort", "medium"}}}}, Api::responses);
        BOOST_CHECK_EQUAL(telemetry.model, "o3");
        BOOST_CHECK_EQUAL(telemetry.effort, "medium");
    }
    {
        auto telemetry = camo::request_telemetry(
            Json{{"model", "o3"}, {"reasoning", Json::object()}, {"reasoning_effort", "low"}}, Api::responses);
        BOOST_CHECK_EQUAL(telemetry.model, "o3");
        BOOST_CHECK_EQUAL(telemetry.effort, "low");
    }
    {
        auto telemetry = camo::request_telemetry(
            Json{{"model", "claude-3"}, {"output_config", {{"effort", "max"}}}}, Api::messages);
        BOOST_CHECK_EQUAL(telemetry.model, "claude-3");
        BOOST_CHECK_EQUAL(telemetry.effort, "max");
    }
    {
        auto telemetry = camo::request_telemetry(
            Json{{"model", "claude-3"}, {"thinking", {{"type", "enabled"}, {"budget_tokens", 2048}}}},
            Api::messages);
        BOOST_CHECK_EQUAL(telemetry.model, "claude-3");
        BOOST_CHECK_EQUAL(telemetry.effort, "enabled");
    }
    {
        auto telemetry = camo::request_telemetry(
            Json{{"model", "claude-3"}, {"thinking", {{"type", nullptr}, {"budget_tokens", 2048}}}},
            Api::messages);
        BOOST_CHECK_EQUAL(telemetry.model, "claude-3");
        BOOST_CHECK_EQUAL(telemetry.effort, "2048");
    }
    {
        auto telemetry = camo::request_telemetry(
            Json{{"model", "body-model"}, {"generationConfig", {{"thinkingConfig", {{"thinkingLevel", "HIGH"}}}}}},
            Api::gemini);
        BOOST_CHECK(telemetry.model.empty());
        BOOST_CHECK_EQUAL(telemetry.effort, "HIGH");
    }
    {
        auto telemetry = camo::request_telemetry(
            Json{{"model", "body-model"}, {"generationConfig", {{"thinkingConfig", {{"thinkingBudget", 8192}}}}}},
            Api::gemini);
        BOOST_CHECK(telemetry.model.empty());
        BOOST_CHECK_EQUAL(telemetry.effort, "8192");
    }
    {
        auto telemetry = camo::request_telemetry(Json{{"path", "x"}}, Api::mcp);
        BOOST_CHECK(telemetry.model.empty());
        BOOST_CHECK(telemetry.effort.empty());
    }
    {
        auto telemetry = camo::request_telemetry(Json::array(), Api::chat);
        BOOST_CHECK(telemetry.model.empty());
        BOOST_CHECK(telemetry.effort.empty());
        auto missing = camo::request_telemetry(Json::object(), Api::responses);
        BOOST_CHECK(missing.model.empty());
        BOOST_CHECK(missing.effort.empty());
        auto wrong_types = camo::request_telemetry(
            Json{{"model", 42}, {"reasoning_effort", true}}, Api::chat);
        BOOST_CHECK(wrong_types.model.empty());
        BOOST_CHECK(wrong_types.effort.empty());
    }
}

BOOST_AUTO_TEST_CASE(request_telemetry_normalizes_values) {
    BOOST_CHECK_EQUAL(camo::normalize_telemetry_value(" \tmodel \r\n", 64), "model");
    BOOST_CHECK_EQUAL(camo::normalize_telemetry_value("mo\x01" "del\x7f", 64), "model");
    BOOST_CHECK_EQUAL(camo::normalize_telemetry_value("ab cd", 3), "ab");
    BOOST_CHECK_EQUAL(camo::normalize_telemetry_value("anything", 0), "");
    BOOST_CHECK_EQUAL(camo::normalize_telemetry_value("caf\xc3\xa9", 5), "caf\xc3\xa9");
    BOOST_CHECK_EQUAL(camo::normalize_telemetry_value("caf\xc3\xa9", 4), "caf");
    std::string invalid = "mo";
    invalid.push_back(static_cast<char>(0xff));
    invalid += "del";
    BOOST_CHECK_EQUAL(camo::normalize_telemetry_value(invalid, 64), "model");
    std::string bad_continuation = "a";
    bad_continuation.push_back(static_cast<char>(0xc3));
    bad_continuation += "b";
    BOOST_CHECK_EQUAL(camo::normalize_telemetry_value(bad_continuation, 64), "ab");
    BOOST_CHECK_EQUAL(camo::normalize_telemetry_value(std::string(300, 'm'), camo::limits::max_model_name_bytes).size(),
                      camo::limits::max_model_name_bytes);
    BOOST_CHECK_EQUAL(camo::normalize_telemetry_value(std::string(100, 'e'), camo::limits::max_effort_bytes).size(),
                      camo::limits::max_effort_bytes);
    auto telemetry = camo::request_telemetry(
        Json{{"model", std::string(300, 'm')}, {"reasoning_effort", std::string(100, 'e')}}, Api::chat);
    BOOST_CHECK_EQUAL(telemetry.model.size(), camo::limits::max_model_name_bytes);
    BOOST_CHECK_EQUAL(telemetry.effort.size(), camo::limits::max_effort_bytes);
}
} // namespace
