// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "api/streaming.hpp"
#include "api/protocol.hpp"

#include <boost/test/unit_test.hpp>

#include <map>
#include <string>
#include <utility>
#include <vector>

namespace {
using camo::Api;
using camo::Masking;
using camo::Json;

BOOST_AUTO_TEST_CASE(byte_budget_leases_and_reset) {
    camo::ByteBudget budget(10);
    {
        auto first = budget.lease(6, "budget");
        BOOST_CHECK_EQUAL(budget.used(), 6u);
        auto second = std::move(first);
        BOOST_CHECK_EQUAL(budget.used(), 6u);
        second.grow(budget, 4, "budget");
        BOOST_CHECK_EQUAL(budget.used(), 10u);
        BOOST_CHECK_THROW(second.grow(budget, 1, "budget"), std::length_error);
        BOOST_CHECK_EQUAL(budget.used(), 10u);
    }
    BOOST_CHECK_EQUAL(budget.used(), 0u);
    std::string seen_event, seen_data;
    camo::SseFramer framer(128,
        [&](std::string_view event, std::string_view data) {
            seen_event = event;
            seen_data = data;
        },
        [] {},
        [] { return false; });
    framer.feed("event: stale\ndata: partial");
    framer.reset();
    framer.feed("event: message\ndata: next\n\n");
    BOOST_CHECK_EQUAL(seen_event, "event: message");
    BOOST_CHECK_EQUAL(seen_data, "next");
    seen_event.clear();
    seen_data.clear();
    framer.feed("\xEF\xBB\xBF: comment\r\nevent: message\r\ndata: a\r\ndata:b\r\n\r\n");
    BOOST_CHECK_EQUAL(seen_event, "event: message");
    BOOST_CHECK_EQUAL(seen_data, "a\nb");
}

BOOST_AUTO_TEST_CASE(framer_accepts_arbitrary_chunks) {
    const std::string wire = "\xEF\xBB\xBF: keepalive\r\n\r\nevent: message\r\ndata: first\r\ndata: second\r\n\r\n";
    std::vector<std::pair<std::string,std::string>> events;
    camo::SseFramer framer(256,
        [&](std::string_view event, std::string_view data) {
            events.emplace_back(event, data);
        },
        [] {},
        [] { return false; });
    for (std::size_t offset = 0; offset < wire.size(); ++offset) framer.feed(wire.substr(offset, 1));
    BOOST_REQUIRE_EQUAL(events.size(), 1u);
    BOOST_CHECK_EQUAL(events[0].first, "event: message");
    BOOST_CHECK_EQUAL(events[0].second, "first\nsecond");
}

BOOST_AUTO_TEST_CASE(long_stream_budget_release_and_error_cleanup) {
    Masking masking;
    const std::string name(64, 'n');
    masking.restore_rules.fields[name]["private"] = false;
    const std::string secret = "stream@example.org";
    const auto token = masking.mask(secret);
    const auto args = Json{{"public", token}, {"private", token}}.dump();
    std::string output;
    camo::SseResponse stream(masking, [&](std::string_view bytes) { output += bytes; }, Api::responses, 256);
    auto send = [&](int slot, Json event) {
        event["output_index"] = slot;
        stream.feed("data: " + event.dump() + "\n\n");
    };
    Json start{{"type", "response.output_item.added"}, {"item", {{"name", name}}}};
    for (int i = 0; i < 24; ++i) {
        output.clear();
        send(i, start);
        send(i, {{"type", "response.function_call_arguments.delta"}, {"delta", args}});
        send(i, {{"type", "response.output_item.done"}});
        BOOST_CHECK(output.contains(secret));
        BOOST_CHECK(output.contains(token));
        BOOST_CHECK_EQUAL(stream.buffered_bytes(), 0u);
    }
    send(0, start);
    BOOST_CHECK_GT(stream.buffered_bytes(), 0u);
    BOOST_CHECK_THROW(stream.feed("data: {invalid}\n\n"), std::exception);
    BOOST_CHECK_EQUAL(stream.buffered_bytes(), 0u);
    BOOST_CHECK(!stream.done());
    send(1, {{"type", "response.output_text.delta"}, {"delta", "ok"}});
    BOOST_CHECK(output.find("ok") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(disabled_restore_streams_native_tool_arguments_unchanged) {
    Masking masking;
    masking.restore_rules.fields["Read"]["private"] = false;
    const auto token = masking.mask("stream@example.org");
    masking.disable_restore();
    std::string output;
    camo::SseResponse stream(masking, [&](std::string_view bytes) { output += bytes; }, Api::responses, 512);
    stream.feed("data: " + Json{{"type", "response.output_item.added"}, {"output_index", 0},
                               {"item", {{"name", "Read"}}}}.dump() + "\n\n");
    output.clear();
    const std::string args = Json{{"public", token}, {"private", token}}.dump();
    stream.feed("data: " + Json{{"type", "response.function_call_arguments.delta"},
                               {"output_index", 0}, {"delta", args}}.dump() + "\n\n");
    BOOST_CHECK_EQUAL(stream.buffered_bytes(), 0u);
    const auto data = output.find("data: ");
    BOOST_REQUIRE(data != std::string::npos);
    const auto payload = output.substr(data + 6);
    const auto chunk = Json::parse(payload.substr(0, payload.find('\n')));
    BOOST_CHECK_EQUAL(chunk.at("delta").get<std::string>(), args);
}

BOOST_AUTO_TEST_CASE(interleaved_chat_choices_restore_independently) {
    Masking masking;
    const std::string left = "left@example.org";
    const std::string right = "right@example.org";
    const auto left_token = masking.mask(left);
    const auto right_token = masking.mask(right);
    std::string output;
    camo::SseResponse stream(masking, [&](std::string_view bytes) { output += bytes; });
    auto chunk = [&](std::size_t index, const std::string& text, bool final = false) {
        Json choice{{"index", index}, {"delta", {{"content", text}}}, {"finish_reason", final ? Json("stop") : Json(nullptr)}};
        stream.feed("data: " + Json{{"choices", Json::array({choice})}}.dump() + "\n\n");
    };
    for (std::size_t i = 0; i < left_token.size(); i += 7) {
        chunk(0, left_token.substr(i, 7));
        chunk(1, right_token.substr(i, 7));
    }
    chunk(0, "", true);
    chunk(1, "", true);
    stream.feed("data: [DONE]\n\n");
    BOOST_CHECK(stream.done());
    std::map<std::size_t, std::string> restored;
    for (std::size_t offset = 0; offset < output.size();) {
        const auto end = output.find('\n', offset);
        const auto line = output.substr(offset, end == std::string::npos ? std::string::npos : end - offset);
        offset = end == std::string::npos ? output.size() : end + 1;
        if (!line.starts_with("data: ")) continue;
        const auto json = Json::parse(line.substr(6), nullptr, false);
        if (json.is_discarded()) continue;
        for (const auto& choice : json.at("choices")) {
            const auto& delta = choice.at("delta");
            if (delta.contains("content"))
                restored[choice.at("index").get<std::size_t>()] += delta.at("content").get<std::string>();
        }
    }
    BOOST_CHECK_EQUAL(restored[0], left);
    BOOST_CHECK_EQUAL(restored[1], right);
    BOOST_CHECK(output.find("CAMO_") == std::string::npos);
}
} // namespace
