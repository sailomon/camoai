// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "api/protocol.hpp"
#include "api/mcp.hpp"

#include <boost/test/unit_test.hpp>
#include <algorithm>
#include <fstream>
#include <stdexcept>
#include <tuple>
#include <vector>

using camo::Json;

BOOST_AUTO_TEST_CASE(european_postal_addresses) {
    for (const std::string address : {"ul. 3 Maja 12, 00-001 Warszawa", "11 Listopada 7/2, 00-001 Warszawa",
                                      "ul. Zielona 12 m. 4, 00-001 Warszawa", "Żurawia 15/7, 00-515 Warszawa",
                                      "Hämeentie 12 B 34, 00530 Helsinki", "Kotikatu 6 A 2\n00100 Helsinki",
                                      "Łąkowa 2A lok. 3, 90-001 Łódź", "Kotikatu 6 A2, FI-00100 Helsinki",
                                      "Musterstraße 123, 12345 Berlin", "Luisenstr. 8A\nDE-80333 München",
                                      "Calle Mayor 12, 28013 Madrid", "Avenida de la Paz, 7, 14001 Córdoba",
                                      "Via Roma 123, 00100 Roma", "Piazza della Libertà, 4\n50129 Firenze"}) {
        camo::Masking masking;
        const auto text = "Address: " + address + ".";
        const auto masked = masking.mask(text);
        BOOST_CHECK_MESSAGE(masked.starts_with("Address: CAMO_") && masked.ends_with("_0000_.") &&
                            masked.rfind(' ') == 8, masked);
        BOOST_CHECK_EQUAL(masking.restore(masked), text);
    }
    {
        camo::Masking masking;
        const std::string text = "Nr 17 Żurawia 15/7, 00-515 Warszawa.";
        const auto masked = masking.mask(text);
        BOOST_CHECK_MESSAGE(masked.starts_with("Nr 17 CAMO_"), masked);
        BOOST_CHECK_EQUAL(masking.restore(masked), text);
    }
    for (const std::string text : {"Art. 3 z dnia 11 listopada 2024, 00-001 Warszawa.",
                                   "Versio 12 B 34, 00530 yksikköä.", "Section 12, 00530 Helsinki.",
                                   "Art. 12 ust. 3, 00-001 Warszawa.", "Section 12, 00-001 Warszawa.",
                                   "Artikel 12, 12345 Berlin.", "Factura 12, 28013 Madrid.",
                                   "Articolo 123, 00100 Roma.", "12, 28013 Madrid.",
                                   "Invoice 12, 00-001 Warszawa.", "In 2020 the Supreme Court ruled."}) {
        camo::Masking masking;
        BOOST_CHECK_EQUAL(masking.mask(text), text);
    }
}

BOOST_AUTO_TEST_CASE(json_context_field_paths_aliases_and_protocol_ids) {
    const auto context = std::make_shared<camo::JsonContextSettings>(camo::load_json_context(Json::parse(R"({
        "json_context": {
            "fields": {
                "record_id": {
                    "aliases": ["recordId", "patient_id"],
                    "paths": ["records[*].id", "**.employee.record"]
                },
                "date_of_birth": {
                    "aliases": ["dob"],
                    "paths": ["customer.dob"],
                    "action": "redact"
                },
                "address": {
                    "aliases": ["mailing_address"],
                    "paths": ["customer.addresses[*].line1"]
                }
            }
        }
    })")));
    camo::DetectionPolicy policy;
    policy.patterns.clear();
    policy.json_context = context;
    camo::Masking masking(policy);
    Json arguments = {
        {"customer", {{"record_id", "REC-123"}, {"dob", "1990-01-02"},
                      {"addresses", Json::array({{{"line1", "12 Oak Street"}}})}}},
        {"records", Json::array({{{"id", "R-1"}, {"type", "invoice"}, {"created_at", "2024-05-06"}}})},
        {"order_id", "ORD-9"}, {"count", 42}, {"type", "record"}
    };
    Json body = {
        {"model", "mock"},
        {"input", Json::array({
            Json{{"type", "function_call"}, {"id", "fc_protocol_1"}, {"call_id", "call_protocol_1"},
                 {"name", "lookup"}, {"arguments", arguments.dump()}},
            Json{{"type", "function_call_output"}, {"call_id", "call_protocol_1"},
                 {"output", Json{{"customer", {{"recordId", "REC-456"}}}, {"safe_id", "SAFE-1"},
                                 {"created_at", "2024-05-06"}}.dump()}}
        })}
    };
    BOOST_CHECK(!camo::mask_native(body, masking, camo::Api::responses));
    const auto outbound = body.dump();
    for (const auto* forbidden : {"REC-123", "REC-456", "R-1", "12 Oak Street", "1990-01-02"})
        BOOST_CHECK_MESSAGE(!outbound.contains(forbidden), forbidden);
    for (const auto* preserved : {"\"call_id\":\"call_protocol_1\"", "\"id\":\"fc_protocol_1\"",
             "\"name\":\"lookup\"", "\"type\":\"function_call\"", "\"type\":\"function_call_output\""})
        BOOST_CHECK_MESSAGE(outbound.contains(preserved), preserved);
    auto sent_args = Json::parse(body.at("input")[0].at("arguments").get<std::string>());
    BOOST_CHECK(sent_args.at("customer").at("record_id").get<std::string>().starts_with("CAMO_"));
    BOOST_CHECK(sent_args.at("customer").at("dob") == "[REDACTED]");
    BOOST_CHECK(sent_args.at("customer").at("addresses")[0].at("line1").get<std::string>().starts_with("CAMO_"));
    BOOST_CHECK(sent_args.at("records")[0].at("id").get<std::string>().starts_with("CAMO_"));
    BOOST_CHECK(sent_args.at("records")[0].at("type") == "invoice");
    BOOST_CHECK(sent_args.at("records")[0].at("created_at") == "2024-05-06");
    BOOST_CHECK(sent_args.at("order_id") == "ORD-9");
    BOOST_CHECK(sent_args.at("count") == 42);
    BOOST_CHECK(sent_args.at("type") == "record");
    auto sent_output = Json::parse(body.at("input")[1].at("output").get<std::string>());
    BOOST_CHECK(sent_output.at("customer").at("recordId").get<std::string>().starts_with("CAMO_"));
    BOOST_CHECK(sent_output.at("safe_id") == "SAFE-1");
    BOOST_CHECK(sent_output.at("created_at") == "2024-05-06");
    camo::restore_native(body, masking);
    const auto restored_args = Json::parse(body.at("input")[0].at("arguments").get<std::string>());
    BOOST_CHECK(restored_args.at("customer").at("record_id") == "REC-123");
    BOOST_CHECK(restored_args.at("customer").at("dob") == "[REDACTED]");
    BOOST_CHECK(restored_args.at("customer").at("addresses")[0].at("line1") == "12 Oak Street");
    BOOST_CHECK(restored_args.at("records")[0].at("id") == "R-1");
    const auto restored_output = Json::parse(body.at("input")[1].at("output").get<std::string>());
    BOOST_CHECK(restored_output.at("customer").at("recordId") == "REC-456");

    camo::Masking defaults;
    Json chat = camo::parse_json(R"({
        "model":"mock",
        "messages":[
            {"role":"user","content":"Save the record."},
            {"role":"assistant","content":null,"tool_calls":[{"id":"call_chat","type":"function",
              "function":{"name":"save","arguments":"{\"recordId\":\"REC-CHAT\",\"address\":\"1 Main St\",\"order_id\":\"ORD-CHAT\",\"created_at\":\"2024-01-01\"}"}}]},
            {"role":"tool","tool_call_id":"call_chat","content":"{\"dob\":\"1980-02-03\",\"patient_id\":\"PAT-9\",\"safe\":\"ok\"}"}
        ]
    })");
    camo::mask_request(chat, defaults);
    const auto chat_out = chat.dump();
    for (const auto* forbidden : {"REC-CHAT", "1 Main St", "1980-02-03", "PAT-9"})
        BOOST_CHECK_MESSAGE(!chat_out.contains(forbidden), forbidden);
    for (const auto* preserved : {"\"id\":\"call_chat\"", "\"tool_call_id\":\"call_chat\"", "ORD-CHAT", "2024-01-01"})
        BOOST_CHECK_MESSAGE(chat_out.contains(preserved), preserved);
    const auto chat_args = Json::parse(chat.at("messages")[1].at("tool_calls")[0].at("function").at("arguments").get<std::string>());
    BOOST_CHECK(chat_args.at("recordId").get<std::string>().starts_with("CAMO_"));
    BOOST_CHECK(chat_args.at("address").get<std::string>().starts_with("CAMO_"));
    BOOST_CHECK(chat_args.at("order_id") == "ORD-CHAT");
    BOOST_CHECK(chat_args.at("created_at") == "2024-01-01");
    const auto tool_result = Json::parse(chat.at("messages")[2].at("content").get<std::string>());
    BOOST_CHECK(tool_result.at("dob").get<std::string>().starts_with("CAMO_"));
    BOOST_CHECK(tool_result.at("patient_id").get<std::string>().starts_with("CAMO_"));
    BOOST_CHECK(tool_result.at("safe") == "ok");
}

BOOST_AUTO_TEST_CASE(stable_pseudonyms_are_scoped_and_request_local) {
    const auto key = camo::parse_pseudonym_key(std::string(64, 'a'));
    const auto rotated = camo::parse_pseudonym_key(std::string(64, 'b'));
    camo::Masking first(camo::default_patterns(), {}, key, "work");
    camo::Masking second(camo::default_patterns(), {}, key, "work");
    camo::Masking other(camo::default_patterns(), {}, key, "personal");
    camo::Masking changed(camo::default_patterns(), {}, rotated, "work");
    const std::string secret = "sarah@example.org";
    const auto id = first.mask(secret);
    BOOST_TEST(second.restore(id) == id);
    BOOST_TEST(second.mask("a@example.org") != id);
    BOOST_TEST(second.mask(secret) == id);
    BOOST_TEST(other.mask(secret) != id);
    BOOST_TEST(changed.mask(secret) != id);
    BOOST_TEST(second.restore(id) == secret);
    for (std::size_t split = 0; split <= id.size(); ++split) {
        std::string pending;
        auto out = first.restore_fragment(id.substr(0, split), pending, false);
        out += first.restore_fragment(id.substr(split), pending, true);
        BOOST_TEST(out == secret);
    }
    BOOST_CHECK_THROW(camo::parse_pseudonym_key("bad"), std::invalid_argument);
    BOOST_CHECK_THROW(camo::parse_pseudonym_key(std::string(64, 'z')), std::invalid_argument);
}

BOOST_AUTO_TEST_CASE(inflected_repeated_mentions) {
    struct SeedDetector final : camo::EntityDetector {
        void detect(std::string_view text, std::vector<camo::Detection>& matches) const override {
            if (text.starts_with("+") || text.starts_with("!") || text.starts_with("?"))
                matches.push_back({1, text.size(), text.front() == '!', false, 0,
                                   text.front() == '?' ? 0.8f : 0.97f, camo::DetectionSource::ner});
        }
    };
    camo::DetectionPolicy policy{camo::default_patterns()};
    policy.detector = std::make_shared<SeedDetector>();
    camo::Masking masking(policy);
    for (auto seed : {"+Łukasz Wiśniewski", "+Michał Nowak", "+Kowalska", "+Warszawa",
                      "+Lauri Mäkinen", "+Mäkelä", "+Helsinki", "+Kot", "+Kuusi", "?Virtanen"})
        (void)masking.mask(seed);
    for (std::string form : {"Wiśniewskiemu", "Wiśniewskiego", "Nowakowi", "Nowakiem",
                             "Kowalską", "Warszawie", "Mäkisellä", "Mäkisen", "Mäkiselle",
                             "Mäkelän", "Helsingissä"}) {
        BOOST_TEST_CONTEXT(form) {
            BOOST_CHECK(masking.contains_secret(form));
            const auto masked = masking.mask(form);
            BOOST_CHECK(!masked.contains(form));
            BOOST_CHECK_EQUAL(masking.restore(masked), form);
        }
    }
    const std::string prose = "kota Kota kuusen Kuusen nowaka XNowakowi Mäkiselläkin Virtasen";
    BOOST_CHECK_EQUAL(masking.mask(prose), prose);
    (void)masking.mask("!Virtanen");
    const auto hidden = masking.mask("Virtasen");
    BOOST_CHECK(!masking.restore(hidden).contains("Virtasen"));
    camo::Masking isolated(policy);
    BOOST_CHECK_EQUAL(isolated.mask("Nowakowi"), "Nowakowi");
    policy.privacy.repeated_mentions = false;
    camo::Masking disabled(policy);
    (void)disabled.mask("+Nowak");
    BOOST_CHECK_EQUAL(disabled.mask("Nowakowi"), "Nowakowi");
}

BOOST_AUTO_TEST_CASE(document_surnames) {
    struct Names final : camo::EntityDetector {
        void detect(std::string_view text, std::vector<camo::Detection>& matches) const override {
            for (std::string_view full : {"Jan Kowalski", "Anna Kowalski", "John Green", "John Smith"}) {
                const auto pos = text.find(full);
                if (pos != text.npos)
                    matches.push_back({pos, pos + full.size(), text.starts_with("Redact"), false, 0,
                                       full == "John Smith" ? 0.8f : 0.97f, camo::DetectionSource::ner});
            }
        }
    };
    camo::DetectionPolicy policy{camo::default_patterns()};
    policy.detector = std::make_shared<Names>();
    camo::Masking masking(policy);
    const std::string text = "Kowalski approved the transaction. The responsible employee is Jan Kowalski. Kowalski left.";
    const auto masked = masking.mask(text);
    BOOST_CHECK(!masked.contains("Kowalski"));
    BOOST_CHECK_EQUAL(masking.restore(masked), text);
    BOOST_CHECK_EQUAL(masking.mask("Kowalski"), "Kowalski");
    BOOST_CHECK_EQUAL(camo::Masking(policy).mask("Kowalski"), "Kowalski");
    BOOST_CHECK(masking.mask("Kowalski met Jan Kowalski and Anna Kowalski.").starts_with("Kowalski met"));
    BOOST_CHECK(masking.mask("Green met John Green.").starts_with("Green met"));
    BOOST_CHECK(masking.mask("Smith met John Smith.").starts_with("Smith met"));
    BOOST_CHECK(masking.mask("Kowalskix kowalski Jan Kowalski").starts_with("Kowalskix kowalski"));
    BOOST_CHECK_EQUAL(masking.mask("Redact Kowalski and Jan Kowalski"), "Redact [REDACTED] and [REDACTED]");
    policy.privacy.repeated_mentions = false;
    BOOST_CHECK(camo::Masking(policy).mask(text).starts_with("Kowalski approved"));
}

BOOST_AUTO_TEST_CASE(repeated_mentions_reuse_within_request) {
    struct NameDetector final : camo::EntityDetector {
        void detect(std::string_view text, std::vector<camo::Detection>& matches) const override {
            const std::string_view marker = "My name is ";
            const auto position = text.find(marker);
            if (position == std::string_view::npos) return;
            const auto start = position + marker.size();
            const auto end = text.find_first_of(" .,", start);
            if (end == std::string_view::npos || end == start) return;
            matches.push_back({start, end, false, false, 0, 0.97, camo::DetectionSource::ner});
        }
    };
    camo::DetectionPolicy policy{camo::default_patterns()};
    policy.detector = std::make_shared<NameDetector>();
    camo::Masking masking(policy);
    const auto first = masking.mask("My name is Alice and I am here.");
    BOOST_CHECK(!first.contains("Alice"));
    const auto repeated = masking.mask("Alice met Alice at the desk; alice stayed lowercase.");
    BOOST_CHECK(repeated.find("Alice") == std::string::npos);
    BOOST_CHECK(repeated.find("alice stayed lowercase.") != std::string::npos);
    BOOST_CHECK_EQUAL(masking.restore(repeated), "Alice met Alice at the desk; alice stayed lowercase.");
    const std::string unicode_punct = "“Alice” — Alice，wrote Alice’s note.";
    const auto punctuated = masking.mask(unicode_punct);
    BOOST_CHECK(punctuated.find("Alice") == std::string::npos);
    BOOST_CHECK_EQUAL(masking.restore(punctuated), unicode_punct);

    // Ambiguous common words are matched case-sensitively and only as whole entities.
    const auto mark = masking.mask("My name is Mark.");
    BOOST_CHECK(!mark.contains("Mark"));
    const auto prose = masking.mask("Please mark the file; Markdown is unrelated.");
    BOOST_CHECK(prose.contains("mark the file"));
    BOOST_CHECK(prose.contains("Markdown"));
    BOOST_CHECK(prose.find(" Mark ") == std::string::npos);

    // A new request context never inherits entities from an earlier request.
    camo::Masking isolated(policy);
    BOOST_CHECK_EQUAL(isolated.mask("Alice met Alice."), "Alice met Alice.");

    // The same request context applies repeated mentions across messages/tool results.
    Json request = camo::parse_json(R"({
        "model":"mock",
        "messages":[
            {"role":"user","content":"My name is Alice."},
            {"role":"tool","tool_call_id":"call_1","content":"Alice wrote to Alice@example.org"}
        ]
    })");
    camo::Masking request_masking(policy);
    camo::mask_request(request, request_masking);
    const auto serialized = request.dump();
    BOOST_CHECK(serialized.find("My name is Alice") == std::string::npos);
    BOOST_CHECK(serialized.find("Alice wrote") == std::string::npos);
    BOOST_CHECK(serialized.find("Alice@example.org") == std::string::npos);

    camo::DetectionPolicy disabled{camo::default_patterns()};
    disabled.detector = std::make_shared<NameDetector>();
    disabled.privacy.repeated_mentions = false;
    camo::Masking no_reuse(disabled);
    (void)no_reuse.mask("My name is Alice.");
    BOOST_CHECK_EQUAL(no_reuse.mask("Alice is elsewhere."), "Alice is elsewhere.");
}

BOOST_AUTO_TEST_CASE(streamed_field_rules) {
    for (std::string tool : {"Read", "Write", "Bash", "exec_command"}) {
        camo::Masking m;
        auto token = m.mask("person@example.org");
        m.restore_rules.text = false;
        m.restore_rules.fields[tool]["command"] = false;
        Json args = {{"path", token}, {"command", token}};
        std::string out;
        camo::SseResponse s(m, [&](std::string_view x){ out += x; });
        auto send = [&](Json d, Json end) {
            Json c = {{"index",0},{"delta",d},{"finish_reason",end}};
            s.feed("data: " + Json({{"choices",Json::array({c})}}).dump() + "\n\n");
        };
        for (auto part : {args.dump().substr(0,19), args.dump().substr(19)}) {
            Json fn = {{"arguments",part}};
            if (out.empty()) fn["name"] = tool;
            Json call = {{"function",fn},{"index",0}};
            send({{"tool_calls",Json::array({call})}}, nullptr);
        }
        send(Json::object(), "tool_calls");
        args["path"] = "person@example.org";
        BOOST_TEST(out.find(Json(args.dump()).dump()) != std::string::npos);
    }
}
