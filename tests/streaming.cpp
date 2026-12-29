// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "api/streaming.hpp"
#include "api/protocol.hpp"

#include <boost/test/unit_test.hpp>

#include <algorithm>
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
    camo::ByteBudget exact(8);
    BOOST_CHECK_THROW(exact.reserve(9, "budget"), std::length_error);
    BOOST_CHECK_EQUAL(exact.used(), 0u);
    exact.reserve(8, "budget");
    BOOST_CHECK_EQUAL(exact.used(), 8u);
    BOOST_CHECK_THROW(exact.reserve(1, "budget"), std::length_error);
    BOOST_CHECK_EQUAL(exact.used(), 8u);
    exact.release(8);
    BOOST_CHECK_EQUAL(exact.used(), 0u);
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
    std::vector<std::string> exact_events;
    camo::SseFramer bounded(10,
        [&](std::string_view, std::string_view data) { exact_events.emplace_back(data); },
        [] {},
        [] { return false; });
    bounded.feed("data:1234\ndata:1234\n\n");
    BOOST_REQUIRE_EQUAL(exact_events.size(), 1u);
    BOOST_CHECK_EQUAL(exact_events[0], "1234\n1234");
    BOOST_CHECK_THROW(bounded.feed("data:1234\ndata:12345\n"), std::length_error);
    bounded.reset();
    BOOST_CHECK_THROW(bounded.feed("12345678901\n"), std::length_error);
    bounded.reset();
    exact_events.clear();
    bounded.feed("data:1234\ndata:1234\n\n");
    BOOST_REQUIRE_EQUAL(exact_events.size(), 1u);
    BOOST_CHECK_EQUAL(exact_events[0], "1234\n1234");
}

BOOST_AUTO_TEST_CASE(framer_accepts_arbitrary_chunks) {
    const std::string wire = "\xEF\xBB\xBF: keepalive\r\n\r\n"
                             "event: message\r\ndata: first\r\ndata:second\r\n\r\n"
                             "data: caf\xC3\xA9 \xE2\x82\xAC \xF0\x9F\x98\x80\n\n"
                             "event: split\r\ndata: left\r\n\r\n"
                             "data: tail\r\n\r\n"
                             "data:\r\n\r\n";
    const std::vector<std::pair<std::string, std::string>> expected{
        {"event: message", "first\nsecond"},
        {"", "caf\xC3\xA9 \xE2\x82\xAC \xF0\x9F\x98\x80"},
        {"event: split", "left"},
        {"", "tail"},
        {"", ""},
    };
    std::vector<std::pair<std::string, std::string>> events;
    camo::SseFramer framer(256,
        [&](std::string_view event, std::string_view data) {
            events.emplace_back(event, data);
        },
        [] {},
        [] { return false; });
    const auto check = [&] {
        BOOST_REQUIRE_EQUAL(events.size(), expected.size());
        for (std::size_t i = 0; i < expected.size(); ++i) {
            BOOST_CHECK_EQUAL(events[i].first, expected[i].first);
            BOOST_CHECK_EQUAL(events[i].second, expected[i].second);
        }
    };
    for (std::size_t size : {std::size_t{1}, std::size_t{2}, std::size_t{3}, std::size_t{4}, std::size_t{5},
                             std::size_t{7}, std::size_t{11}, wire.size()}) {
        events.clear();
        framer.reset();
        for (std::size_t offset = 0; offset < wire.size(); offset += size)
            framer.feed(std::string_view(wire).substr(offset, std::min(size, wire.size() - offset)));
        check();
    }
    events.clear();
    framer.reset();
    const std::size_t pattern[] = {1, 2, 3, 5, 8, 13};
    for (std::size_t offset = 0, i = 0; offset < wire.size(); ++i) {
        const auto size = std::min(pattern[i % std::size(pattern)], wire.size() - offset);
        framer.feed(std::string_view(wire).substr(offset, size));
        offset += size;
    }
    check();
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
    send(1, start);
    send(0, {{"type", "response.function_call_arguments.delta"}, {"delta", args}});
    BOOST_CHECK_GT(stream.buffered_bytes(), 0u);
    BOOST_CHECK_THROW(stream.feed("data: " + std::string(300, 'x') + "\n\n"), std::length_error);
    BOOST_CHECK_EQUAL(stream.buffered_bytes(), 0u);
    BOOST_CHECK(!stream.done());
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
    std::map<std::size_t, std::string> restored;
    const std::string left_prefix = "\xC3\xA9 ";
    const std::string left_suffix = " \xE2\x82\xAC\xF0\x9F\x98\x80";
    const std::string right_prefix = "\xF0\x9F\x98\x80 ";
    const std::string right_suffix = " fin";
    auto pieces = [](const std::string& prefix, const std::string& token, const std::string& suffix) {
        std::vector<std::string> result{prefix};
        for (std::size_t i = 0; i < token.size(); i += 7) result.push_back(token.substr(i, 7));
        result.push_back(suffix);
        return result;
    };
    const auto left_pieces = pieces(left_prefix, left_token, left_suffix);
    const auto right_pieces = pieces(right_prefix, right_token, right_suffix);
    const auto count = std::max(left_pieces.size(), right_pieces.size());
    for (std::size_t i = 0; i < count; ++i) {
        if (i < left_pieces.size()) chunk(0, left_pieces[i]);
        if (i < right_pieces.size()) chunk(1, right_pieces[i]);
    }
    chunk(0, "", true);
    chunk(1, "", true);
    stream.feed("data: [DONE]\n\n");
    BOOST_CHECK(stream.done());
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
    BOOST_CHECK_EQUAL(restored[0], left_prefix + left + left_suffix);
    BOOST_CHECK_EQUAL(restored[1], right_prefix + right + right_suffix);
    BOOST_CHECK(output.find("CAMO_") == std::string::npos);
}
} // namespace
