// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#define BOOST_TEST_MODULE CamoAI_Properties
#include "api/protocol.hpp"
#include "api/mcp.hpp"

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <random>
#include <regex>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {
using camo::Api;
using camo::Json;
using camo::Masking;

std::string random_text(std::mt19937& rng, std::size_t pieces) {
    static const std::vector<std::string> alphabet{
        "a", "b", " ", "\n", "John", "Cafe", "🙂", "ż", "123", "mail@example.org",
        "CUST-123456", "AKIA0000000000000000", "normal text"
    };
    std::string text;
    for (std::size_t i = 0; i < pieces; ++i) {
        if (!text.empty()) text += ' ';
        text += alphabet[rng() % alphabet.size()];
    }
    return text;
}

std::string expected_restore(std::string text) {
    const std::string credential = "AKIA0000000000000000";
    std::size_t position = 0;
    while ((position = text.find(credential, position)) != std::string::npos) {
        text.replace(position, credential.size(), "[REDACTED]");
        position += 10;
    }
    return text;
}

std::string build_frames(Api api, const std::string& token) {
    auto event = [](const Json& value) { return "data: " + value.dump() + "\n\n"; };
    const std::string first = token.substr(0, 17);
    const std::string rest = token.substr(17) + "!";
    if (api == Api::chat) {
        return event({{"choices", Json::array({{{"index", 0}, {"delta", {{"content", first}}}}})}}) +
               event({{"choices", Json::array({{{"index", 0}, {"delta", {{"content", rest}}}, {"finish_reason", "stop"}}})}}) +
               "data: [DONE]\n\n";
    }
    if (api == Api::messages) {
        auto native = [&](const char* type, Json data = Json::object()) {
            data["type"] = type;
            return "event: " + std::string(type) + "\ndata: " + data.dump() + "\n\n";
        };
        return native("content_block_start", {{"index", 0}, {"content_block", {{"type", "text"}}}}) +
               native("content_block_delta", {{"index", 0}, {"delta", {{"type", "text_delta"}, {"text", first}}}}) +
               native("content_block_delta", {{"index", 0}, {"delta", {{"type", "text_delta"}, {"text", rest}}}}) +
               native("content_block_stop", {{"index", 0}}) +
               native("message_stop");
    }
    if (api == Api::responses) {
        auto native = [](const char* type, Json data = Json::object()) {
            data["type"] = type;
            return "event: " + std::string(type) + "\ndata: " + data.dump() + "\n\n";
        };
        return native("response.output_text.delta", {{"output_index", 0}, {"content_index", 0}, {"delta", first}}) +
               native("response.output_text.delta", {{"output_index", 0}, {"content_index", 0}, {"delta", rest}}) +
               native("response.completed", {{"response", {{"id", "resp_prop"}, {"output", Json::array()}}}});
    }
    return event({{"candidates", Json::array({{{"index", 0}, {"content", {{"parts", Json::array({{{"text", first}}})}}}}})}}) +
           event({{"candidates", Json::array({{{"index", 0},
                                               {"content", {{"parts", Json::array({{{"text", rest}}})}}},
                                               {"finishReason", "STOP"}}})}});
}

std::size_t count_occurrences(std::string_view text, std::string_view needle) {
    std::size_t count = 0;
    std::size_t position = 0;
    while ((position = text.find(needle, position)) != std::string_view::npos) {
        ++count;
        position += needle.size();
    }
    return count;
}

BOOST_AUTO_TEST_CASE(masking_and_redaction_properties) {
    std::mt19937 rng(20261220);
    const auto patterns = camo::load_patterns(Json{{"patterns", {{"customer", "CUST-[0-9]{6}"}}}});
    for (int i = 0; i < 120; ++i) {
        const auto text = random_text(rng, 1 + rng() % 12);
        const std::string email = "mail@example.org";
        const std::string customer = "CUST-123456";
        const std::string credential = "AKIA0000000000000000";
        Masking masking(patterns);
        const auto masked = masking.mask(text);
        BOOST_TEST_CONTEXT(text) {
            BOOST_CHECK(!masked.contains(email));
            BOOST_CHECK(!masked.contains(customer));
            BOOST_CHECK(!masked.contains(credential));
            BOOST_CHECK_EQUAL(masking.restore(masked), expected_restore(text));
            const auto reversible = count_occurrences(text, email) + count_occurrences(text, customer);
            BOOST_CHECK_EQUAL(masking.counts.masked, reversible);
            BOOST_CHECK_EQUAL(masking.counts.redacted, count_occurrences(text, credential));
        }
    }
    const auto redact = camo::load_patterns(Json{
        {"builtin_actions", {{"email", "redact"}}},
        {"patterns", {{"secret", {{"literal", "secret"}, {"action", "redact"}}}}}
    });
    Masking masking(redact);
    const auto redacted = masking.mask("send mail@example.org and secret secret");
    BOOST_CHECK_EQUAL(masking.restore(redacted), redacted);
    BOOST_CHECK(!redacted.contains("mail@example.org"));
    BOOST_CHECK(!redacted.contains("secret"));
    BOOST_CHECK_EQUAL(redacted, "send [REDACTED] and [REDACTED] [REDACTED]");
}

BOOST_AUTO_TEST_CASE(arbitrary_sse_boundaries) {
    std::mt19937 rng(7);
    const std::string secret = "contract@example.org";
    for (auto api : {Api::chat, Api::messages, Api::responses, Api::gemini}) {
        Masking baseline_masking;
        const auto token = baseline_masking.mask(secret);
        const auto wire = build_frames(api, token);
        std::string baseline;
        camo::SseResponse baseline_stream(baseline_masking, [&](std::string_view bytes) { baseline += bytes; }, api);
        baseline_stream.feed(wire);
        BOOST_TEST_CONTEXT("api=" << static_cast<int>(api)) {
            BOOST_CHECK(baseline.find(secret) != std::string::npos);
            BOOST_CHECK(baseline.find("CAMO_") == std::string::npos);
        }
        const auto run_token = baseline_masking.mask(secret);
        for (int run = 0; run < 12; ++run) {
            const auto run_wire = build_frames(api, run_token);
            std::string output;
            camo::SseResponse stream(baseline_masking, [&](std::string_view bytes) { output += bytes; }, api);
            for (std::size_t offset = 0; offset < run_wire.size();) {
                const auto take = std::min<std::size_t>(run_wire.size() - offset, 1 + rng() % 7);
                stream.feed(std::string_view(run_wire).substr(offset, take));
                offset += take;
            }
            BOOST_TEST_CONTEXT("api=" << static_cast<int>(api) << " run=" << run) {
                BOOST_CHECK_EQUAL(output, baseline);
            }
        }
    }
}

std::vector<Json> sse_data_events(std::string_view output) {
    std::vector<Json> events;
    std::size_t position = 0;
    while (position < output.size()) {
        const auto end = output.find("\n\n", position);
        BOOST_REQUIRE(end != std::string_view::npos);
        const auto block = output.substr(position, end - position);
        position = end + 2;
        const auto data = block.rfind("data: ");
        if (data == std::string_view::npos) continue;
        events.push_back(Json::parse(block.substr(data + 6)));
    }
    return events;
}

BOOST_AUTO_TEST_CASE(stream_budget_release_properties) {
    for (auto api : {Api::messages, Api::responses}) {
        const bool messages = api == Api::messages;
        Masking masking;
        const std::string name(64, 'n');
        masking.restore_rules.fields[name]["private"] = false;
        const auto token = masking.mask("person@example.org");
        const auto args = Json{{"public", token}, {"private", token}}.dump();
        const Json expected_args{{"public", "person@example.org"}, {"private", token}};
        std::string output;
        camo::SseResponse stream(masking, [&](std::string_view bytes) { output += bytes; }, api, 512);
        auto send = [&](int slot, Json event) {
            event[messages ? "index" : "output_index"] = slot;
            stream.feed("data: " + event.dump() + "\n\n");
        };
        Json start{{"type", messages ? "content_block_start" : "response.output_item.added"},
                   {messages ? "content_block" : "item", {{"name", name}}}};
        const char* start_type = messages ? "content_block_start" : "response.output_item.added";
        const char* delta_type = messages ? "content_block_delta" : "response.function_call_arguments.delta";
        const char* stop_type = messages ? "content_block_stop" : "response.output_item.done";
        BOOST_REQUIRE_GT(16 * (name.size() + args.size()), 512u);
        for (int i = 0; i < 16; ++i) {
            output.clear();
            send(i, start);
            BOOST_CHECK_EQUAL(stream.buffered_bytes(), name.size());
            if (messages)
                send(i, {{"type", "content_block_delta"}, {"delta", {{"type", "input_json_delta"}, {"partial_json", args}}}});
            else
                send(i, {{"type", "response.function_call_arguments.delta"}, {"delta", args}});
            BOOST_CHECK_EQUAL(stream.buffered_bytes(), name.size() + args.size());
            send(i, {{"type", messages ? "content_block_stop" : "response.output_item.done"}});
            BOOST_CHECK_EQUAL(stream.buffered_bytes(), 0u);
            BOOST_CHECK_EQUAL(count_occurrences(output, "person@example.org"), 1u);
            BOOST_CHECK_EQUAL(count_occurrences(output, token), 1u);
            const auto events = sse_data_events(output);
            BOOST_REQUIRE_EQUAL(events.size(), 4u);
            BOOST_CHECK_EQUAL(events[0].at("type").get<std::string>(), start_type);
            BOOST_CHECK_EQUAL(events[0].at(messages ? "content_block" : "item").at("name").get<std::string>(), name);
            BOOST_CHECK_EQUAL(events[1].at("type").get<std::string>(), delta_type);
            const auto& empty_delta = events[1].at("delta");
            if (messages)
                BOOST_CHECK(empty_delta.at("partial_json").get<std::string>().empty());
            else
                BOOST_CHECK(empty_delta.get<std::string>().empty());
            BOOST_CHECK_EQUAL(events[2].at("type").get<std::string>(), delta_type);
            const auto restored_text = messages
                ? events[2].at("delta").at("partial_json").get<std::string>()
                : events[2].at("delta").get<std::string>();
            BOOST_CHECK_EQUAL(Json::parse(restored_text), expected_args);
            BOOST_CHECK_EQUAL(events[3].at("type").get<std::string>(), stop_type);
        }
        BOOST_CHECK_EQUAL(stream.buffered_bytes(), 0u);
    }
}

BOOST_AUTO_TEST_CASE(encoded_and_protected_keys) {
    const std::string email = "contract@example.org";
    const std::string percent = "contract%40example.org";
    const std::string base64 = "Y29udHJhY3RAZXhhbXBsZS5vcmc=";
    const std::string wrapped = base64.substr(0, base64.size() / 2) + "\r\n " + base64.substr(base64.size() / 2);
    const std::string short_final = base64.substr(0, 24) + "\n" + base64.substr(24);
    const std::string prefixed = "authorization\n" + short_final;
    const std::string uneven = base64.substr(0, 10) + "\n" + base64.substr(10, 10) + "\n" + base64.substr(20);
    for (auto key : {email, percent, base64.substr(0, base64.size() - 1), wrapped, short_final, prefixed, uneven}) {
        Json nested = "x";
        for (int depth = 0; depth < 4; ++depth) nested = Json{{"container", std::move(nested)}};
        Json body{{"model", "mock"}, {"input", Json::array({{{"type", "message"}, {"role", "user"},
                                                           {"content", "hello"}, {"nested", nested}, {key, "value"}}})}};
        Masking masking;
        masking.decode_depth = 3;
        masking.decode_budget = 8192;
        BOOST_TEST_CONTEXT(key) {
            BOOST_CHECK_THROW(([&] {
                camo::mask_native(body, masking, Api::responses);
                masking.inspect_encoded(body);
            })(), camo::PolicyBlocked);
        }
    }
}

BOOST_AUTO_TEST_CASE(blocked_and_invalid_inputs_never_escape) {
    std::mt19937 rng(99);
    const auto patterns = camo::load_patterns(Json{{"patterns", {{"customer", "CUST-[0-9]{6}"}}}});
    for (int i = 0; i < 200; ++i) {
        const auto text = random_text(rng, rng() % 20);
        Json body{{"model", "mock"}, {"messages", Json::array({{{"role", "user"}, {"content", text}}})}};
        Masking masking(patterns);
        BOOST_REQUIRE_NO_THROW(camo::mask_request(body, masking));
        const auto masked = body.at("messages").at(0).at("content").get<std::string>();
        BOOST_CHECK(!masked.contains("mail@example.org"));
        BOOST_CHECK(!masked.contains("CUST-123456"));
        BOOST_CHECK(!masked.contains("AKIA0000000000000000"));
        BOOST_CHECK_EQUAL(masking.restore(masked), expected_restore(text));
    }
    const auto deny = camo::load_patterns(Json{{"patterns", {{"deny", {{"literal", "DENY"}, {"action", "block"}}}}}});
    Masking blocked(deny);
    Json blocked_body{{"model", "mock"}, {"messages", Json::array({{{"role", "user"}, {"content", "DENY"}}})}};
    BOOST_CHECK_THROW(camo::mask_request(blocked_body, blocked), camo::PolicyBlocked);

    const Json valid{{"model", "mock"}, {"messages", Json::array({{{"role", "user"}, {"content", "hello"}}})}};
    std::vector<std::pair<std::string, Json>> malformed;
    malformed.emplace_back("non-object request", Json::array());
    {
        auto body = valid;
        body.erase("model");
        malformed.emplace_back("missing model", std::move(body));
    }
    {
        auto body = valid;
        body["model"] = 1;
        malformed.emplace_back("non-string model", std::move(body));
    }
    {
        auto body = valid;
        body["model"] = "";
        malformed.emplace_back("empty model", std::move(body));
    }
    {
        auto body = valid;
        body["model"] = "bad model";
        malformed.emplace_back("invalid model characters", std::move(body));
    }
    {
        auto body = valid;
        body["model"] = std::string(camo::limits::max_model_name_bytes + 1, 'a');
        malformed.emplace_back("oversized model", std::move(body));
    }
    {
        auto body = valid;
        body.erase("messages");
        malformed.emplace_back("missing messages", std::move(body));
    }
    malformed.emplace_back("messages not array", Json{{"model", "mock"}, {"messages", Json::object()}});
    malformed.emplace_back("messages empty", Json{{"model", "mock"}, {"messages", Json::array()}});
    malformed.emplace_back("message not object", Json{{"model", "mock"}, {"messages", Json::array({"hello"})}});
    malformed.emplace_back("missing role", Json{{"model", "mock"}, {"messages", Json::array({{{"content", "hello"}}})}});
    malformed.emplace_back("non-string role", Json{{"model", "mock"}, {"messages", Json::array({{{"role", 1}, {"content", "hello"}}})}});
    malformed.emplace_back("unknown role", Json{{"model", "mock"}, {"messages", Json::array({{{"role", "unknown"}, {"content", "hello"}}})}});
    malformed.emplace_back("non-string content", Json{{"model", "mock"}, {"messages", Json::array({{{"role", "user"}, {"content", 1}}})}});
    malformed.emplace_back("missing content", Json{{"model", "mock"}, {"messages", Json::array({{{"role", "user"}}})}});
    malformed.emplace_back("content part not object", Json{{"model", "mock"}, {"messages", Json::array({{{"role", "user"}, {"content", Json::array({"hello"})}}})}});
    malformed.emplace_back("part missing type", Json{{"model", "mock"}, {"messages", Json::array({{{"role", "user"}, {"content", Json::array({{{"text", "hello"}}})}}})}});
    malformed.emplace_back("part non-string type", Json{{"model", "mock"}, {"messages", Json::array({{{"role", "user"}, {"content", Json::array({{{"type", 1}}})}}})}});
    malformed.emplace_back("text part non-string text", Json{{"model", "mock"}, {"messages", Json::array({{{"role", "user"}, {"content", Json::array({{{"type", "text"}, {"text", 1}}})}}})}});
    malformed.emplace_back("text part missing text", Json{{"model", "mock"}, {"messages", Json::array({{{"role", "user"}, {"content", Json::array({{{"type", "text"}}})}}})}});
    malformed.emplace_back("unknown request field", Json{{"model", "mock"}, {"messages", Json::array({{{"role", "user"}, {"content", "person@example.org"}}})}, {"unknown", true}});
    malformed.emplace_back("tools not array", Json{{"model", "mock"}, {"messages", Json::array({{{"role", "user"}, {"content", "hello"}}})}, {"tools", Json::object()}});
    malformed.emplace_back("tools empty", Json{{"model", "mock"}, {"messages", Json::array({{{"role", "user"}, {"content", "hello"}}})}, {"tools", Json::array()}});
    malformed.emplace_back("non-boolean stream", Json{{"model", "mock"}, {"messages", Json::array({{{"role", "user"}, {"content", "hello"}}})}, {"stream", "true"}});
    malformed.emplace_back("stream options without stream", Json{{"model", "mock"}, {"messages", Json::array({{{"role", "user"}, {"content", "hello"}}})}, {"stream_options", Json::object()}});
    malformed.emplace_back("invalid stream option", Json{{"model", "mock"}, {"messages", Json::array({{{"role", "user"}, {"content", "hello"}}})}, {"stream", true}, {"stream_options", {{"include_usage", 1}}}});
    {
        Json stop = Json::array();
        for (std::size_t i = 0; i <= camo::limits::max_stop_sequences; ++i) stop.push_back("x");
        malformed.emplace_back("too many stops", Json{{"model", "mock"}, {"messages", Json::array({{{"role", "user"}, {"content", "hello"}}})}, {"stop", std::move(stop)}});
    }
    malformed.emplace_back("non-string stop", Json{{"model", "mock"}, {"messages", Json::array({{{"role", "user"}, {"content", "hello"}}})}, {"stop", Json::array({1})}});
    malformed.emplace_back("n out of range", Json{{"model", "mock"}, {"messages", Json::array({{{"role", "user"}, {"content", "hello"}}})}, {"n", 0}});
    malformed.emplace_back("non-integer n", Json{{"model", "mock"}, {"messages", Json::array({{{"role", "user"}, {"content", "hello"}}})}, {"n", "1"}});
    malformed.emplace_back("unknown message field", Json{{"model", "mock"}, {"messages", Json::array({{{"role", "user"}, {"content", "hello"}, {"extra", true}}})}});
    malformed.emplace_back("tool_calls not array", Json{{"model", "mock"}, {"messages", Json::array({{{"role", "assistant"}, {"content", "hello"}, {"tool_calls", Json::object()}}})}});

    for (const auto& [label, body] : malformed) {
        BOOST_TEST_CONTEXT(label) {
            Masking masking;
            Json copy = body;
            bool rejected = false;
            std::string error;
            try {
                camo::mask_request(copy, masking);
            } catch (const camo::PolicyBlocked& e) {
                rejected = true;
                error = e.what();
            } catch (const std::invalid_argument& e) {
                rejected = true;
                error = e.what();
            } catch (const std::exception& e) {
                BOOST_ERROR(std::string("unexpected exception type: ") + e.what());
            }
            BOOST_CHECK(rejected);
            BOOST_CHECK(error.find("person@example.org") == std::string::npos);
        }
    }
    {
        std::string deep;
        for (int i = 0; i < 40; ++i) deep.push_back('[');
        deep += "1";
        for (int i = 0; i < 40; ++i) deep.push_back(']');
        BOOST_CHECK_THROW(camo::parse_json(deep), std::invalid_argument);
    }
    struct Blocking final : camo::EntityDetector {
        void detect(std::string_view, std::vector<camo::Detection>&) const override {
            throw camo::PolicyBlocked();
        }
    };
    camo::DetectionPolicy policy{camo::default_patterns()};
    policy.detector = std::make_shared<Blocking>();
    Masking blocking(policy);
    BOOST_CHECK_THROW(blocking.mask("anything"), camo::PolicyBlocked);
}
} // namespace
