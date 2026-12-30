// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "api/protocol.hpp"
#include "ner/entity_boundaries.hpp"
#include "ner/person_evidence.hpp"
#include "ner/structured_recovery.hpp"
#include "ner/ner_context.hpp"
#include "ner/detail.hpp"
#include "api/mcp.hpp"
#include "masking/internal.hpp"

#define BOOST_TEST_MODULE CamoAI_Core
#include <boost/test/unit_test.hpp>
#include <algorithm>
#include <chrono>
#include <fstream>
#include <limits>
#include <numeric>
#include <set>
#include <stdexcept>
#include <string>
#include <tuple>
#include <vector>

using camo::Json;



BOOST_AUTO_TEST_CASE(unicode_detection_views) {
    camo::Masking m(camo::load_patterns({{"patterns", {
        {"custom", "Café|office|ID-12345678|Q R|ﬂux"},
        {"deny", {{"literal", "DENY"}, {"action", "block"}}},
        {"hide", {{"literal", "HIDE"}, {"action", "redact"}}}
    }}}));
    const std::string before = "€ ﬀ, ", after = ", Łódź";
    for (const auto* value : {"Cafe\u0301", "oﬃce", "Ｉ\u200bＤ—١٢٣٤\u202f５６７８",
                              "ID-1234 5678", "Q\u2007R", "ﬂux"}) {
        const auto text = before + value + after;
        BOOST_CHECK(m.contains_secret(text));
        const auto masked = m.mask(text);
        BOOST_CHECK(masked.starts_with(before + "CAMO_"));
        BOOST_CHECK(masked.ends_with(after));
        BOOST_CHECK_EQUAL(masked.size(), before.size() + 22 + after.size());
        BOOST_CHECK_EQUAL(m.restore(masked), text);
    }
    BOOST_CHECK_THROW(m.mask("ＤＥＮＹ"), camo::PolicyBlocked);
    BOOST_CHECK_EQUAL(m.restore(m.mask("HI\u2060DE")), "[REDACTED]");
    BOOST_CHECK_EQUAL(m.mask("ID-1234\n5678"), "ID-1234\n5678");
    BOOST_CHECK_THROW(m.mask(std::string(262145, ' ') + "DENY"), camo::PolicyBlocked);
    const std::string large_prefix(262145, 'x');
    const std::string large_fullwidth = large_prefix + "Ｉ\u200bＤ—١٢٣٤\u202f５６７８";
    BOOST_CHECK(m.contains_secret(large_fullwidth));
    const auto large_masked = m.mask(large_fullwidth);
    BOOST_CHECK(large_masked.starts_with(large_prefix + "CAMO_"));
    BOOST_CHECK_EQUAL(m.restore(large_masked), large_fullwidth);
    BOOST_CHECK(m.contains_secret(large_prefix + "ID-1234 5678"));
    BOOST_CHECK_THROW(m.mask(large_prefix + "ＤＥＮＹ"), camo::PolicyBlocked);
    std::string oversized(8 * 1024 * 1024 + 1, 'x');
    oversized += "ID-1234 5678";
    BOOST_CHECK_THROW(m.mask(oversized), camo::PolicyBlocked);
    const std::string invalid_utf8 = "Ｉ\xFFＤ—١٢٣٤\u202f５６７８";
    BOOST_CHECK(m.contains_secret(invalid_utf8));
    BOOST_CHECK_EQUAL(m.restore(m.mask(invalid_utf8)), invalid_utf8);
    BOOST_CHECK_THROW(m.mask("ＤＥ\xFFＮＹ"), camo::PolicyBlocked);
    std::string expanding;
    for (int i = 0; i < 280000; ++i) expanding += "\uFDFA";
    BOOST_CHECK_THROW(m.mask(expanding), camo::PolicyBlocked);
}

BOOST_AUTO_TEST_CASE(restore_budget_accounts_for_json_escaping) {
    camo::Masking m(camo::load_patterns(Json::parse(R"({"patterns":{"escapes":"\\x01+"}})")));
    const std::string secret(5'600'000, '\x01');
    const auto token = m.mask(secret);
    BOOST_REQUIRE(token.starts_with("CAMO_"));
    std::string pending;
    BOOST_CHECK_THROW(m.restore_fragment(token, pending, true, true), std::length_error);
}

BOOST_AUTO_TEST_CASE(keyed_tokens_respect_distinct_limit) {
    const auto patterns = camo::load_patterns(Json::parse(R"({"patterns":{"custom":"N[0-9]+"}})"));
    camo::Masking m(patterns, {}, camo::parse_pseudonym_key(std::string(64, 'a')));
    for (std::size_t i = 0; i < 4096; ++i) {
        const auto value = "N" + std::to_string(i);
        BOOST_REQUIRE(m.mask(value).starts_with("CAMO_"));
    }
    BOOST_CHECK_THROW(m.mask("N4096"), std::length_error);
    BOOST_CHECK_THROW(m.mask("N4096"), std::length_error);
    BOOST_CHECK(m.mask("N0").starts_with("CAMO_"));
}

BOOST_AUTO_TEST_CASE(utf8_codepoint_validation) {
    using camo::detail::decode_codepoint;
    for (const std::string invalid : {
             std::string("\xC0\xAF", 2), std::string("\xE0\x80\xAF", 3),
             std::string("\xED\xA0\x80", 3), std::string("\xF4\x90\x80\x80", 4),
             std::string("\xF8\x88\x80\x80\x80", 5)}) {
        const auto [cp, length] = decode_codepoint(invalid, 0);
        BOOST_CHECK_EQUAL(length, 1u);
        BOOST_CHECK_EQUAL(cp, static_cast<uint32_t>(static_cast<unsigned char>(invalid[0])));
    }
    const auto [cp, length] = decode_codepoint("\xC3\xA9", 0);
    BOOST_CHECK_EQUAL(cp, 0xE9u);
    BOOST_CHECK_EQUAL(length, 2u);
}

BOOST_AUTO_TEST_CASE(document_person_evidence) {
    struct Piece { std::size_t start, end; bool active; float person_score; };
    const std::string_view text = "Kowalski, Jan Kowalski. Kowalski";
    std::vector<Piece> tokens{{0, 3, false, .18f}, {3, 8, false, .05f},
                              {10, 13, true, 0}, {14, 22, true, 0}, {24, 32, false, .12f}};
    std::vector<camo::Detection> out;
    camo::detail::PersonEvidence evidence;
    evidence.confirm("Jan Kowalski", .45, false);
    evidence.recover(text, tokens, out);
    BOOST_CHECK(out.empty());
    evidence.confirm("Jan Kowalski", .98, true);
    evidence.recover(text, tokens, out);
    BOOST_REQUIRE_EQUAL(out.size(), 2u);
    BOOST_CHECK_EQUAL(out.front().start, 0u);
    BOOST_CHECK_EQUAL(out.back().end, text.size());
    BOOST_CHECK(out.front().redact && out.back().redact);
    BOOST_CHECK(out.front().source == camo::DetectionSource::repeated);
    out.clear();
    tokens.front().person_score = 0;
    tokens.back().active = true;
    evidence.recover(text, tokens, out);
    BOOST_CHECK(out.empty());
    tokens[2] = {10, 13, false, .22f};
    tokens[3] = {14, 22, false, .08f};
    evidence.recover(text, tokens, out);
    BOOST_REQUIRE_EQUAL(out.size(), 1u);
    BOOST_CHECK_EQUAL(out.front().start, 10u);
    BOOST_CHECK_EQUAL(out.front().end, 22u);
    out.clear();
    camo::detail::PersonEvidence{}.recover(text, tokens, out);
    BOOST_CHECK(out.empty());
}

BOOST_AUTO_TEST_CASE(structured_person_candidates) {
    auto values = [](std::string_view text) {
        std::vector<std::string> out;
        for (const auto& candidate : camo::detail::plan_structured_candidates(text))
            out.emplace_back(candidate.context.substr(
                candidate.focus_start, candidate.focus_end - candidate.focus_start));
        return out;
    };
    auto contains = [](const std::vector<std::string>& values, std::string_view value) {
        return std::find(values.begin(), values.end(), value) != values.end();
    };

    const std::string table =
        "\"id\",\"full_name\",\"first_name\",\"company\"\n"
        "1,\"Ada Lovelace\",\"Grace\",\"Acme Corp\"\n"
        "2,\"Paris\",\"Alan\",\"Globex\"";
    const auto table_values = values(table);
    BOOST_CHECK_EQUAL(table_values.size(), 1u);
    BOOST_CHECK_EQUAL(table_values.front(), "Ada Lovelace");

    const std::string key_values =
        "CONSIGNEE: Stoll\nfull_name: Paris\nfirst name: Ada Lovelace\n"
        "full name: Grace\ncompany: Acme Corp\n";
    const auto kv_values = values(key_values);
    BOOST_CHECK_EQUAL(kv_values.size(), 2u);
    BOOST_CHECK(contains(kv_values, "Stoll"));
    BOOST_CHECK(contains(kv_values, "Ada Lovelace"));

    const std::string swift =
        ":25E:CUST/Ada Lovelace/1 RUE DE LA PAIX/75001 PARIS/FR:\n"
        ":25E:CUST/Stoll/1 RUE DE LA PAIX/FR:\n";
    const auto swift_values = values(swift);
    BOOST_REQUIRE_EQUAL(swift_values.size(), 1u);
    BOOST_CHECK_EQUAL(swift_values.front(), "Ada Lovelace");

    const std::string edifact =
        "'NAD+BY+PAYER+Ada Lovelace::9' +\n"
        "'NAD+BY+ACME CORP+Acme Corporation::9' +\n";
    const auto edifact_values = values(edifact);
    BOOST_CHECK_EQUAL(edifact_values.size(), 1u);
    BOOST_CHECK_EQUAL(edifact_values.front(), "Ada Lovelace");

    BOOST_CHECK(camo::detail::looks_like_person_value("Ada Lovelace"));
    BOOST_CHECK(!camo::detail::looks_like_person_value("Acme Corporation"));
    BOOST_CHECK(!camo::detail::looks_like_person_value("123 Main Street"));
    BOOST_CHECK(!camo::detail::looks_like_person_value("info@example.com"));
}

BOOST_AUTO_TEST_CASE(structured_delimited_skips_non_header_delimiters) {
    std::string noisy = "full_name,company\n";
    for (int row = 0; row < 500; ++row) {
        noisy += "Ada Lovelace,";
        for (int i = 0; i < 2000; ++i) noisy += ";|\t";
        noisy += '\n';
    }
    camo::detail::structured_detail::structured_scan_chars = 0;
    const auto candidates = camo::detail::plan_structured_candidates(noisy);
    BOOST_REQUIRE(!candidates.empty());
    BOOST_CHECK_EQUAL(candidates.front().context, "full name: Ada Lovelace");
    BOOST_CHECK_LT(camo::detail::structured_detail::structured_scan_chars, noisy.size() * 2);
}

BOOST_AUTO_TEST_CASE(trusted_entity_boundaries) {
    struct Partial : camo::EntityDetector {
        std::string_view category, seed;
        float confidence;
        void detect(std::string_view text, std::vector<camo::Detection>& matches) const override {
            auto pos = text.find(seed);
            auto& span = matches.emplace_back(pos, pos + seed.size());
            span.confidence = confidence;
            camo::detail::expand_entity(text, category, span);
        }
    };
    auto check = [](std::string_view category, std::string_view seed, std::string before,
                    std::string expected, std::string after, float confidence = .95f) {
        const auto text = before + expected + after;
        auto detector = std::make_shared<Partial>();
        detector->category = category;
        detector->seed = seed;
        detector->confidence = confidence;
        std::vector<camo::Detection> spans;
        detector->detect(text, spans);
        BOOST_TEST(spans.front().start == before.size());
        BOOST_TEST(spans.front().end == before.size() + expected.size());
        camo::Masking masking({}, detector);
        const auto masked = masking.mask(text);
        BOOST_TEST(masked.starts_with(before + "CAMO_"));
        BOOST_TEST(masked.ends_with(after));
        BOOST_TEST(masked.size() == before.size() + 22 + after.size());
        BOOST_TEST(masking.restore(masked) == text);
    };
    check("PER", "Nowak", "Łódź, ", "J. A. Nowak-Król", ", Anna");
    check("NAME", "Neil", "by ", "O’Neil", " on Friday");
    check("PERSON", "Gogh", "by ", "van Gogh", ".");
    check("PER", "Ana", "to ", "Ana de la Cruz", " and Paul");
    check("PER", "Smith", "by ", "Jones-Smith", " today");
    check("PERSON", "Łuczak", "By: ", "Łuczak, Ł. A.", "; next");
    check("PERSON", "Smith", "By: ", "Smith, J.", "");
    check("PERSON", "Ottosson", "part, [", "[Ottosson]", "](name)");
    check("PERSON", "Schmidt", "Name: Dr. ", "med. Schmidt", "");
    check("PERSON", "Appendix", "", "Appendix", ", B.");
    check("PERSON", "Smith", "By: ", "Smith", ", J. Brown");
    check("PERSON", "Smith", "By: ", "Smith", ", J.", .65f);
    check("PER", "Ana", "by ", "Ana", " Smith, Alice");
    check("PER", "Ana", "by ", "Ana", "-Jones", .65f);
    check("ORG", "Ana", "by ", "Ana", "-Jones");
    check("ADDRESS", "Elm Street", "at ", "12 Elm Street, Apt. 42", ", rent 500");
    check("ADDRESS", "Supreme Court", "In 2020 the ", "Supreme Court", " ruled");
    check("ADDRESS", "Elm Street", "at ", "Elm Street", " 2024");
}

BOOST_AUTO_TEST_CASE(masking) {
    const std::vector<std::string> secrets = {
        "Ala+demo@example.org",
        "glpat-abcdefghijklmnopqrst",
        "AccountKey=abcdefghijklmno1234567890==",
        "AIza" + std::string(35, 'x'),
        "sk_live_1234567890abcdefghijk",
        "postgresql://test:pass@db.local:5432/test",
        "Password=synthetic-secret",
        "sk-proj-0123456789abcdefgh_klmnop-",
        "AKIA0000000000000000",
        "ghp_0123456789abcdefghijklmnop",
        "github_pat_0123456789abcdefghijklmnop",
        "xoxb-fake-slack-token",
        "eyJhbGciOiJJIiwidHlwIjoiSldUIn0.eyJpc3MiOiJfIn0.signature",
        "-----BEGIN PRIVATE KEY-----\nQUJD\n-----END PRIVATE KEY-----",
    };
    const auto reversible = camo::load_patterns(Json::parse(R"({
        "builtin_actions": {
            "email": "mask", "private_key": "mask", "openai": "mask", "aws": "mask",
            "github": "mask", "gitlab": "mask", "azure": "mask", "google": "mask",
            "stripe": "mask", "connection_string": "mask", "github_pat": "mask",
            "slack": "mask", "jwt": "mask", "credential": "mask"
        }
    })"));
    camo::Masking masking(reversible);
    for (const auto& secret : secrets) {
        const auto token = masking.mask(secret);
        BOOST_CHECK_MESSAGE(token.starts_with("CAMO_") && token.size() == 22, "expected a single complete token");
        BOOST_CHECK_MESSAGE(masking.mask(secret) == token, "token should be reused within the request");
        BOOST_CHECK_MESSAGE(masking.restore(token + token + "!") == secret + secret + "!", "restore repeated tokens");
        BOOST_CHECK_MESSAGE(camo::Masking{}.restore(token) == token, "request mappings must be isolated");

        for (std::size_t split = 0; split <= token.size(); ++split) {
            std::string pending;
            auto output = masking.restore_fragment("prefix " + token.substr(0, split), pending, false);
            output += masking.restore_fragment(token.substr(split) + " suffix", pending, false);
            output += masking.restore_fragment({}, pending, true);
            BOOST_CHECK_MESSAGE(output == "prefix " + secret + " suffix", "restore at each token split");
        }
    }
    BOOST_CHECK_MESSAGE(masking.mask("Ordinary text 🌍") == "Ordinary text 🌍", "ordinary text should pass through");
    const auto token = masking.mask(secrets.front());
    const auto unknown = token.substr(0, token.size() - 5) + "ffff_";
    BOOST_CHECK_MESSAGE(masking.restore(unknown) == unknown, "unknown tokens should pass through");
    BOOST_CHECK_MESSAGE(masking.restore(token.substr(0, 20)) == token.substr(0, 20), "incomplete token should pass through");
}

BOOST_AUTO_TEST_CASE(filesystem_path_masking) {
    camo::Masking masking;
    const std::vector<std::string> paths = {
        "/Users/piotrowskim/work/project",
        "/Users/alice project/file.txt",
        "/Users/żółw/project",
        "/Users/alice/Żółw/file",
        "/Users/aliceé",
        "/Users/alice/Documents/My Folder/report (final).pdf",
        "/home/alice/.ssh/id_rsa",
        "/root/secret",
        "C:\\Users\\Bob\\Documents",
        "c:\\users\\bob\\Documents",
        "C:\\Users\\John Doe\\Documents",
        "C:\\Users\\Żółw\\Documents",
        "\\\\?\\C:\\Users\\Bob\\Documents",
        "\\\\?\\UNC\\server\\share\\alice\\file.txt",
        "\\\\server\\share\\alice\\file.txt",
        "\\\\server\\My Share\\Żółw\\file name.txt",
        R"(\\\\server\\share\\alice\\file.txt)",
        R"(\\server\share\dir\\)",
        "/Users/alice/report!final.pdf",
        "/Users/alice/notes;draft.txt",
        "/Users/alice/what?.txt",
        "~/Documents/secret.txt",
        "~/.ssh/id_rsa",
        "~/Documents/My Folder/report (final).pdf",
        "file:///Users/alice/Documents/report.pdf",
        "file://localhost/Users/alice/Documents/report.pdf",
        "file:///home/alice/.ssh/id_rsa",
        "file:///C:/Users/Bob/Documents/report.pdf",
    };
    for (const auto& path : paths) {
        const auto text = "path=" + path + ".";
        const auto masked = masking.mask(text);
        BOOST_CHECK_MESSAGE(masked.starts_with("path=CAMO_"), masked);
        BOOST_CHECK_MESSAGE(masked.ends_with("."), masked);
        BOOST_CHECK(!masked.contains(path));
        BOOST_REQUIRE_GT(masked.size(), std::string("path=.").size());
        const auto token = masked.substr(5, masked.size() - 6);
        BOOST_CHECK_EQUAL(masked, "path=" + token + ".");
        BOOST_CHECK_EQUAL(masking.restore(token), path);
        BOOST_CHECK_EQUAL(masking.restore(masked), text);
    }
    const auto classified = camo::load_patterns(Json::object(), true);
    camo::Masking classify_masking(classified);
    const auto classified_path = classify_masking.mask("C:\\Users\\Bob\\Documents");
    BOOST_CHECK(classified_path.starts_with("CAMO_"));
    BOOST_CHECK_EQUAL(classify_masking.restore(classified_path), "C:\\Users\\Bob\\Documents");

    const auto path_list = "PATH=/Users/alice/bin:/home/bob/bin:/root/.local/bin";
    const auto masked_list = masking.mask(path_list);
    BOOST_CHECK(masked_list.starts_with("PATH=CAMO_"));
    BOOST_CHECK(!masked_list.contains("/Users/alice"));
    BOOST_CHECK(!masked_list.contains("/home/bob"));
    BOOST_CHECK(!masked_list.contains("/root/"));
    BOOST_CHECK_EQUAL(masking.restore(masked_list), path_list);

    const std::string label = "label:/Users/alice/project";
    const auto masked_label = masking.mask(label);
    BOOST_REQUIRE(masked_label.starts_with("label:CAMO_"));
    BOOST_CHECK_EQUAL(masking.restore(masked_label.substr(6)), "/Users/alice/project");
    BOOST_CHECK_EQUAL(masking.restore(masked_label), label);

    for (const std::string text : {
             "https://example.com/Users/foo",
             "https://example.com/home/alice/project",
             "https://example.com/root/secret",
             "https://example.com/?path=/Users/alice/project",
             "https://example.com/#/Users/alice/project",
             "https://example.com/foo(/Users/alice/project)",
             "Users home root C: drive",
             "chars C:\\Users\\ chars",
             "/rooted/secret",
             "/rooté",
             "é/Users/alice/project",
             "/Users/",
             "/home/",
             "\\\\alpha\\beta",
             R"(\\server\\share\alice\file.txt)",
             "~",
             "~user",
             "~alice/Documents/secret.txt",
             "~/",
             "~//",
             "~/   ",
             "word~/Documents/secret.txt",
             "file://",
             "file:///",
             "file://localhost",
             "file://localhost/",
             "file://example.com/Users/alice/Documents/report.pdf",
             "file://example.com",
             "https://example.com/?path=file:///Users/alice/Documents/report.pdf",
             "https://example.com/file:///Users/alice/Documents/report.pdf"}) {
        BOOST_CHECK_EQUAL(masking.mask(text), text);
        BOOST_CHECK_EQUAL(masking.restore(text), text);
    }

    for (const std::string text : {
             R"(\\n- pass\\n+ return 123\\n*** End Patch)",
             R"(\\\\n- pass\\\\n+ return 123\\\\n*** End Patch)"}) {
        BOOST_CHECK_EQUAL(masking.mask(text), text);
        BOOST_CHECK_EQUAL(masking.restore(text), text);
    }

    for (const std::string& text : {
             std::string("Please inspect /Users/alice/report and let me know"),
             std::string("Path /Users/alice/report was created yesterday"),
             std::string("C:\\Users\\Bob\\report and let me know")}) {
        const auto masked = masking.mask(text);
        BOOST_CHECK_MESSAGE(!masked.contains("/Users/alice/report"), masked);
        BOOST_CHECK_MESSAGE(!masked.contains("C:\\Users\\Bob\\report"), masked);
        BOOST_CHECK_EQUAL(masking.restore(masked), text);
    }
    const auto report_token = masking.mask("/Users/alice/report");
    BOOST_CHECK_EQUAL(masking.mask("Please inspect /Users/alice/report and let me know"),
                      "Please inspect " + report_token + " and let me know");
    BOOST_CHECK_EQUAL(masking.mask("Path /Users/alice/report was created yesterday"),
                      "Path " + report_token + " was created yesterday");
    BOOST_CHECK_EQUAL(masking.mask("C:\\Users\\Bob\\report and let me know"),
                      masking.mask("C:\\Users\\Bob\\report") + " and let me know");

    for (const std::string& path : {
             std::string("/Users/alice/my project"),
             std::string("/Users/alice/new folder"),
             std::string("/Users/alice/New folder"),
             std::string("/Users/alice/Research And Development"),
             std::string("/Users/alice/My Project"),
             std::string("/home/alice/my folder"),
             std::string("~/New folder"),
             std::string("file:///Users/alice/New folder"),
             std::string("C:\\Users\\Bob\\my folder"),
             std::string("C:\\Users\\Bob\\New folder"),
             std::string("C:\\Users\\Bob\\My Project")}) {
        const std::string text = "Please inspect " + path + ".";
        const auto masked = masking.mask(text);
        BOOST_CHECK_MESSAGE(masked == "Please inspect " + masking.mask(path) + ".",
                            text << " => " << masked);
        BOOST_CHECK_MESSAGE(!masked.contains(" project"), text << " => " << masked);
        BOOST_CHECK_MESSAGE(!masked.contains(" folder"), text << " => " << masked);
        BOOST_CHECK_EQUAL(masking.restore(masked), text);
        BOOST_CHECK_EQUAL(masking.mask("path=" + path), "path=" + masking.mask(path));
    }
    for (const auto& [text, path] : {
             std::pair{std::string("Please inspect /Users/alice/my project and let me know"),
                       std::string("/Users/alice/my project")},
             std::pair{std::string("Please inspect /Users/alice/New folder and let me know"),
                       std::string("/Users/alice/New folder")},
             std::pair{std::string("Please inspect C:\\Users\\Bob\\New folder and let me know"),
                       std::string("C:\\Users\\Bob\\New folder")}}) {
        const std::string expected = "Please inspect " + masking.mask(path) + " and let me know";
        const auto masked = masking.mask(text);
        BOOST_CHECK_EQUAL(masked, expected);
        BOOST_CHECK_EQUAL(masking.restore(masked), text);
    }

    const std::string json_path =
        R"({"url":"https://example.com","path":"/Users/alice/project"})";
    const auto masked_json = masking.mask(json_path);
    BOOST_CHECK(masked_json.contains("https://example.com"));
    BOOST_CHECK(!masked_json.contains("/Users/alice/project"));
    BOOST_CHECK_EQUAL(masking.restore(masked_json), json_path);
    const std::string assignment_path = "url=https://example.com,path=/Users/alice/project";
    const auto masked_assignment = masking.mask(assignment_path);
    BOOST_CHECK(masked_assignment.contains("https://example.com"));
    BOOST_CHECK(!masked_assignment.contains("/Users/alice/project"));
    BOOST_CHECK_EQUAL(masking.restore(masked_assignment), assignment_path);

    camo::Masking disabled(camo::load_patterns(Json::parse(R"({"disabled":["filesystem_path"]})")));
    BOOST_CHECK_EQUAL(disabled.mask("/Users/alice/project"), "/Users/alice/project");
    BOOST_CHECK_EQUAL(disabled.mask("~/Documents/secret.txt"), "~/Documents/secret.txt");
    BOOST_CHECK_EQUAL(disabled.mask("file:///Users/alice/Documents/report.pdf"),
                      "file:///Users/alice/Documents/report.pdf");

    camo::Masking redact(
        camo::load_patterns(Json::parse(R"({"builtin_actions":{"filesystem_path":"redact"}})")));
    BOOST_CHECK_EQUAL(redact.mask("/Users/alice/project"), "[REDACTED]");
    BOOST_CHECK_EQUAL(redact.mask("~/Documents/secret.txt"), "[REDACTED]");
    BOOST_CHECK_EQUAL(redact.mask("file:///Users/alice/Documents/report.pdf"), "[REDACTED]");
    BOOST_CHECK_EQUAL(redact.restore("[REDACTED]"), "[REDACTED]");

    camo::Masking blocked(
        camo::load_patterns(Json::parse(R"({"builtin_actions":{"filesystem_path":"block"}})")));
    BOOST_CHECK_THROW(blocked.mask("/Users/alice/project"), camo::PolicyBlocked);
    BOOST_CHECK_THROW(blocked.mask("~/Documents/secret.txt"), camo::PolicyBlocked);
    BOOST_CHECK_THROW(blocked.mask("file:///Users/alice/Documents/report.pdf"), camo::PolicyBlocked);
    BOOST_CHECK_EQUAL(blocked.mask("ordinary text"), "ordinary text");

    camo::Masking allowed(camo::load_patterns(Json::parse(R"({
        "allowlist": {"builtin": {"filesystem_path": ["/Users/alice/project"]}}
    })")));
    BOOST_CHECK_EQUAL(allowed.mask("/Users/alice/project"), "/Users/alice/project");
    const auto still_masked = allowed.mask("/Users/alice/other");
    BOOST_CHECK(still_masked.starts_with("CAMO_"));
    BOOST_CHECK_EQUAL(allowed.restore(still_masked), "/Users/alice/other");

    camo::Masking allowed_extended(camo::load_patterns(Json::parse(R"({
        "allowlist": {"builtin": {"filesystem_path": [
            "~/Documents/secret.txt",
            "file:///Users/alice/Documents/report.pdf"
        ]}}
    })")));
    BOOST_CHECK_EQUAL(allowed_extended.mask("~/Documents/secret.txt"), "~/Documents/secret.txt");
    BOOST_CHECK_EQUAL(allowed_extended.mask("file:///Users/alice/Documents/report.pdf"),
                      "file:///Users/alice/Documents/report.pdf");
    const auto still_masked_tilde = allowed_extended.mask("~/Documents/other.txt");
    BOOST_CHECK(still_masked_tilde.starts_with("CAMO_"));
    BOOST_CHECK_EQUAL(allowed_extended.restore(still_masked_tilde), "~/Documents/other.txt");
    const auto still_masked_url =
        allowed_extended.mask("file:///Users/alice/Documents/other.pdf");
    BOOST_CHECK(still_masked_url.starts_with("CAMO_"));
    BOOST_CHECK_EQUAL(allowed_extended.restore(still_masked_url),
                      "file:///Users/alice/Documents/other.pdf");

    for (const std::string& path : {
             std::string("~/Documents/secret.txt"),
             std::string("~/.ssh/id_rsa"),
             std::string("file:///Users/alice/Documents/report.pdf"),
             std::string("file://localhost/Users/alice/Documents/report.pdf"),
             std::string("file:///C:/Users/Bob/Documents/report.pdf")}) {
        const auto masked = masking.mask(path);
        BOOST_REQUIRE(masked.starts_with("CAMO_"));
        BOOST_CHECK_EQUAL(masked.find("CAMO_", 1), std::string::npos);
        BOOST_CHECK_EQUAL(masking.restore(masked), path);
    }
    const std::string mixed_tilde_and_url =
        "Copied ~/.ssh/id_rsa and file:///Users/alice/Documents/report.pdf";
    const auto masked_mixed = masking.mask(mixed_tilde_and_url);
    BOOST_CHECK(!masked_mixed.contains("~/.ssh/id_rsa"));
    BOOST_CHECK(!masked_mixed.contains("file:///Users/alice/Documents/report.pdf"));
    BOOST_CHECK_EQUAL(masking.restore(masked_mixed), mixed_tilde_and_url);

    const auto extended_classified = camo::load_patterns(Json::object(), true);
    camo::Masking extended_classify(extended_classified);
    const auto classified_tilde = extended_classify.mask("~/Documents/secret.txt");
    BOOST_CHECK(classified_tilde.starts_with("CAMO_"));
    BOOST_CHECK_EQUAL(extended_classify.counts.types["filesystem_path"], 1u);
    BOOST_CHECK_EQUAL(extended_classify.counts.regex, 1u);
    BOOST_CHECK_EQUAL(extended_classify.restore(classified_tilde), "~/Documents/secret.txt");
    const auto classified_file_url =
        extended_classify.mask("file:///Users/alice/Documents/report.pdf");
    BOOST_CHECK(classified_file_url.starts_with("CAMO_"));
    BOOST_CHECK_EQUAL(classified_file_url.find("CAMO_", 1), std::string::npos);
    BOOST_CHECK_EQUAL(extended_classify.counts.types["filesystem_path"], 2u);
    BOOST_CHECK_EQUAL(extended_classify.counts.regex, 2u);
    BOOST_CHECK_EQUAL(extended_classify.restore(classified_file_url),
                      "file:///Users/alice/Documents/report.pdf");
}

BOOST_AUTO_TEST_CASE(filesystem_path_extended_edges) {
    camo::Masking masking;
    for (const std::string& text : {
             std::string("file:///tmp/file"),
             std::string("FILE:///Users/alice/Documents/report.pdf"),
             std::string("file://LOCALHOST/Users/alice/Documents/report.pdf"),
             std::string("file:///tmp/dir/"),
             std::string("~/dir/"),
             std::string("~/./secret.txt"),
             std::string("~/project/../secret.txt"),
             std::string("~/../secret.txt"),
             std::string("file:///./Users/alice/secret"),
             std::string("file:///Users/./alice/secret"),
             std::string("file:///Users/alice/../secret"),
             std::string("file:///Users/alice/.."),
             std::string("file:///Users/./"),
             std::string("file:///C:/")}) {
        const auto masked = masking.mask(text);
        BOOST_REQUIRE_MESSAGE(masked.starts_with("CAMO_"), text << " => " << masked);
        BOOST_CHECK_EQUAL(masked.find("CAMO_", 1), std::string::npos);
        BOOST_CHECK_EQUAL(masking.restore(masked), text);
    }

    for (const std::string& text : {
             std::string("file:///C:"),
             std::string("file:///C:?q=1"),
             std::string("file:///C:\\Users\\alice"),
             std::string("file:///?q=1"),
             std::string("file:///#section"),
             std::string("file://localhost/?q=1"),
             std::string("file://localhost/#section"),
             std::string("file:////Users/alice/secret"),
             std::string("FILE://"),
             std::string("file://LOCALHOST/"),
             std::string("https://example.com/?path=file:///tmp/file"),
             std::string("https://example.com/?a=1,file:///tmp/file"),
             std::string("https://example.com/?a=1;file:///tmp/file")}) {
        BOOST_CHECK_EQUAL(masking.mask(text), text);
        BOOST_CHECK_EQUAL(masking.restore(text), text);
    }

    for (const std::string& path : {
             std::string("/Users/alice/./secret.txt"),
             std::string("/Users/alice/project/../secret.txt"),
             std::string("~/./secret.txt"),
             std::string("~/project/../secret.txt"),
             std::string("file:///./Users/alice/secret"),
             std::string("file:///Users/./alice/secret")}) {
        const std::string sentence = "Please inspect " + path + ". Then continue";
        const auto masked = masking.mask(sentence);
        BOOST_CHECK_EQUAL(masked, "Please inspect " + masking.mask(path) + ". Then continue");
        BOOST_CHECK_EQUAL(masking.restore(masked), sentence);
    }

    const std::string url_list = "file:///Users/alice/a,file:///Users/bob/b";
    const auto masked_url_list = masking.mask(url_list);
    BOOST_CHECK(!masked_url_list.contains("/Users/alice/a"));
    BOOST_CHECK(!masked_url_list.contains("/Users/bob/b"));
    BOOST_CHECK_EQUAL(masking.restore(masked_url_list), url_list);

    const std::string mixed_list = "~/a,C:\\Users\\Bob\\secret;file:///tmp/dir/";
    const auto masked_mixed_list = masking.mask(mixed_list);
    BOOST_CHECK(!masked_mixed_list.contains("~/a"));
    BOOST_CHECK(!masked_mixed_list.contains("C:\\Users\\Bob\\secret"));
    BOOST_CHECK(!masked_mixed_list.contains("/tmp/dir/"));
    BOOST_CHECK_EQUAL(masking.restore(masked_mixed_list), mixed_list);

    for (const std::string& list : {
             std::string("file:///Users/alice/a;~/b"),
             std::string("~/a,C:\\Users\\Bob"),
             std::string("file:///Users/alice/a;file:///Users/bob/b")}) {
        const auto masked = masking.mask(list);
        BOOST_CHECK(!masked.contains("/Users/alice"));
        BOOST_CHECK(!masked.contains("/Users/bob"));
        BOOST_CHECK(!masked.contains("~/"));
        BOOST_CHECK(!masked.contains("C:\\Users\\Bob"));
        BOOST_CHECK_EQUAL(masking.restore(masked), list);
    }

    std::string long_list;
    for (int i = 0; i < 256; ++i) {
        if (i != 0) long_list += ',';
        long_list += "file:///Users/alice/p" + std::to_string(i);
    }
    const auto masked_long_list = masking.mask(long_list);
    BOOST_REQUIRE(masked_long_list.starts_with("CAMO_"));
    BOOST_CHECK_EQUAL(masked_long_list.find("/Users/"), std::string::npos);
    BOOST_CHECK_EQUAL(masking.restore(masked_long_list), long_list);

    const std::string after_url = "https://example.com,file:///Users/alice/secret";
    const auto masked_after_url = masking.mask(after_url);
    BOOST_CHECK(masked_after_url.contains("https://example.com"));
    BOOST_CHECK(!masked_after_url.contains("/Users/alice/secret"));
    BOOST_CHECK_EQUAL(masking.restore(masked_after_url), after_url);

    const std::string tilde_after_url = "https://example.com,~/secret";
    const auto masked_tilde_after_url = masking.mask(tilde_after_url);
    BOOST_CHECK(masked_tilde_after_url.contains("https://example.com"));
    BOOST_CHECK(!masked_tilde_after_url.contains("~/secret"));
    BOOST_CHECK_EQUAL(masking.restore(masked_tilde_after_url), tilde_after_url);

    for (const std::string& text : {
             std::string("https://example.com;file:///Users/alice/secret"),
             std::string("https://example.com;~/secret")}) {
        const auto masked = masking.mask(text);
        BOOST_CHECK(masked.contains("https://example.com"));
        BOOST_CHECK(!masked.contains("/Users/alice/secret"));
        BOOST_CHECK(!masked.contains("~/secret"));
        BOOST_CHECK_EQUAL(masking.restore(masked), text);
    }

    camo::Masking listed_classify(camo::load_patterns(Json::object(), true));
    const auto classified_list = listed_classify.mask(mixed_list);
    BOOST_CHECK_EQUAL(classified_list.find("CAMO_"), 0u);
    BOOST_CHECK_EQUAL(listed_classify.counts.types["filesystem_path"], 3u);
    BOOST_CHECK_EQUAL(listed_classify.counts.regex, 3u);
    BOOST_CHECK_EQUAL(listed_classify.restore(classified_list), mixed_list);

    camo::Masking allowed_trailing(camo::load_patterns(Json::parse(R"({
        "allowlist": {"builtin": {"filesystem_path": [
            "file:///tmp/dir/",
            "~/dir/"
        ]}}
    })")));
    BOOST_CHECK_EQUAL(allowed_trailing.mask("file:///tmp/dir/"), "file:///tmp/dir/");
    BOOST_CHECK_EQUAL(allowed_trailing.mask("~/dir/"), "~/dir/");
    const auto still_masked_trailing = allowed_trailing.mask("file:///tmp/other/");
    BOOST_REQUIRE(still_masked_trailing.starts_with("CAMO_"));
    BOOST_CHECK_EQUAL(allowed_trailing.restore(still_masked_trailing), "file:///tmp/other/");

    for (const std::string& text : {
             std::string("file:///Users/alice/192.168.1.10/report.txt"),
             std::string("/Users/alice/user@example.com/.ssh/id_rsa"),
             std::string("~/user@example.com/.ssh/id_rsa")}) {
        const auto masked = masking.mask(text);
        BOOST_REQUIRE(masked.starts_with("CAMO_"));
        BOOST_CHECK_EQUAL(masked.find("CAMO_", 1), std::string::npos);
        BOOST_CHECK_EQUAL(masking.restore(masked), text);
    }

    for (const std::string& text : {
             std::string("https://example.com/?q=C:/Users/alice/secret"),
             std::string("https://example.com/#x=C:/Users/alice/secret"),
             std::string("https://example.com/path:/Users/alice/secret"),
             std::string("https://example.com/C:/Users/alice/secret")}) {
        BOOST_CHECK_EQUAL(masking.mask(text), text);
        BOOST_CHECK_EQUAL(masking.restore(text), text);
    }

    const std::string curly_apostrophe = "\xE2\x80\x99";
    const std::vector<std::pair<std::string, std::string>> dot_segment_cases = {
        {"(/Users/alice/.)", "/Users/alice/."},
        {"(/Users/alice/..)", "/Users/alice/.."},
        {"file:///Users/alice/..)", "file:///Users/alice/.."},
        {"~/.)", "~/."},
        {"~/..)", "~/.."},
        {"~/.,", "~/."},
        {"\\\\server\\share\\..)", "\\\\server\\share\\.."},
        {"C:\\Users\\Bob\\..)", "C:\\Users\\Bob\\.."},
        {"/Users/alice/." + curly_apostrophe, "/Users/alice/."},
        {"/Users/alice/.." + curly_apostrophe, "/Users/alice/.."},
        {"(/Users/alice/.." + curly_apostrophe + ")", "/Users/alice/.."},
        {"~/" + std::string(".") + curly_apostrophe, "~/."},
        {"~/" + std::string("..") + curly_apostrophe, "~/.."},
        {"file:///Users/alice/." + curly_apostrophe, "file:///Users/alice/."},
        {"file:///Users/alice/.." + curly_apostrophe, "file:///Users/alice/.."},
        {"\\\\server\\share\\.." + curly_apostrophe, "\\\\server\\share\\.."},
        {"C:\\Users\\Bob\\.." + curly_apostrophe, "C:\\Users\\Bob\\.."},
    };
    for (const auto& [text, path] : dot_segment_cases) {
        const auto masked = masking.mask(text);
        const auto masked_path = masking.mask(path);
        BOOST_REQUIRE(masked_path.starts_with("CAMO_"));
        const auto at = text.find(path);
        BOOST_REQUIRE(at != std::string::npos);
        const auto expected =
            text.substr(0, at) + masked_path + text.substr(at + path.size());
        BOOST_CHECK_EQUAL(masked, expected);
        BOOST_CHECK_EQUAL(masking.restore(masked), text);
    }
    const std::string dot_sentence = "Please inspect /Users/alice/..). Then continue";
    const auto masked_dot_sentence = masking.mask(dot_sentence);
    BOOST_CHECK_EQUAL(masked_dot_sentence,
                      "Please inspect " + masking.mask("/Users/alice/..") + "). Then continue");
    BOOST_CHECK_EQUAL(masking.restore(masked_dot_sentence), dot_sentence);
    BOOST_CHECK_EQUAL(masking.mask("Please inspect /Users/alice/report. Then continue"),
                      "Please inspect " + masking.mask("/Users/alice/report") + ". Then continue");

    const auto dot_allow_config = Json::parse(R"({
        "allowlist": {"builtin": {"filesystem_path": [
            "/Users/alice/.",
            "/Users/alice/..",
            "file:///Users/alice/.",
            "file:///Users/alice/..",
            "~/.",
            "~/..",
            "\\\\server\\share\\..",
            "C:\\Users\\Bob\\.."
        ]}}
    })");
    camo::Masking allowed_dots(camo::load_patterns(dot_allow_config));
    for (const auto& [text, path] : dot_segment_cases) {
        (void)path;
        BOOST_CHECK_EQUAL(allowed_dots.mask(text), text);
        BOOST_CHECK_EQUAL(allowed_dots.restore(text), text);
    }

    camo::Masking dot_classify(camo::load_patterns(Json::object(), true));
    std::size_t dot_classify_count = 0;
    for (const std::string& path : {
             std::string("~/." + curly_apostrophe),
             std::string("~/.." + curly_apostrophe),
             std::string("/Users/alice/.." + curly_apostrophe),
             std::string("file:///Users/alice/.." + curly_apostrophe),
             std::string("\\\\server\\share\\.." + curly_apostrophe),
             std::string("C:\\Users\\Bob\\.." + curly_apostrophe)}) {
        const auto masked = dot_classify.mask(path);
        BOOST_REQUIRE_MESSAGE(masked.starts_with("CAMO_"), path << " => " << masked);
        BOOST_CHECK_EQUAL(masked.find("CAMO_", 1), std::string::npos);
        BOOST_CHECK(masked.ends_with(curly_apostrophe));
        BOOST_CHECK_EQUAL(dot_classify.counts.types["filesystem_path"], ++dot_classify_count);
        BOOST_CHECK_EQUAL(dot_classify.counts.regex, dot_classify_count);
        BOOST_CHECK_EQUAL(dot_classify.restore(masked), path);
    }

    for (const std::string& path : {
             std::string("/Users/alice/dir/"),
             std::string("/Users/alice/dir//"),
             std::string("/home/alice/dir/"),
             std::string("/root/dir/"),
             std::string("/root//"),
             std::string("C:\\Users\\Bob\\dir\\"),
             std::string("C:\\Users\\Bob\\dir\\\\"),
             std::string("\\\\server\\share\\dir\\"),
             std::string("\\\\?\\C:\\Users\\Bob\\dir\\"),
             std::string("\\\\?\\UNC\\server\\share\\dir\\"),
             std::string("file:///tmp/dir//"),
             std::string("~/dir//")}) {
        const auto masked = masking.mask(path);
        BOOST_REQUIRE_MESSAGE(masked.starts_with("CAMO_"), path << " => " << masked);
        BOOST_CHECK_EQUAL(masked.find("CAMO_", 1), std::string::npos);
        BOOST_CHECK_EQUAL(masked.find('/'), std::string::npos);
        BOOST_CHECK_EQUAL(masked.find('\\'), std::string::npos);
        BOOST_CHECK_EQUAL(masking.restore(masked), path);
    }

    const auto trailing_allow_config = Json::parse(R"({
        "allowlist": {"builtin": {"filesystem_path": [
            "/Users/alice/dir/",
            "/Users/alice/dir//",
            "/home/alice/dir/",
            "/root/dir/",
            "C:\\Users\\Bob\\dir\\",
            "\\\\server\\share\\dir\\",
            "file:///tmp/dir/",
            "~/dir/"
        ]}}
    })");
    camo::Masking allowed_trailing_all(camo::load_patterns(trailing_allow_config));
    for (const std::string& path : {
             std::string("/Users/alice/dir/"),
             std::string("/Users/alice/dir//"),
             std::string("/home/alice/dir/"),
             std::string("/root/dir/"),
             std::string("C:\\Users\\Bob\\dir\\"),
             std::string("\\\\server\\share\\dir\\"),
             std::string("file:///tmp/dir/"),
             std::string("~/dir/")}) {
        BOOST_CHECK_EQUAL(allowed_trailing_all.mask(path), path);
        BOOST_CHECK_EQUAL(allowed_trailing_all.restore(path), path);
    }
    BOOST_CHECK_EQUAL(masking.mask("/Users/alice/dir/. Then"),
                      masking.mask("/Users/alice/dir/.") + " Then");
    BOOST_CHECK_EQUAL(masking.mask("/Users/alice/dir/. Then").find("/."), std::string::npos);

    std::string suppressed_url_query = "https://example.com/?q=";
    while (suppressed_url_query.size() < 72 * 1024) suppressed_url_query += "/Users/a=";
    const auto masked_url_query = masking.mask(suppressed_url_query);
    BOOST_CHECK_EQUAL(masked_url_query, suppressed_url_query);
    BOOST_CHECK_EQUAL(masking.restore(masked_url_query), suppressed_url_query);
}

BOOST_AUTO_TEST_CASE(filesystem_path_xml_tags) {
    camo::Masking masking;

    for (const std::string& text : {
             std::string("</root>"),
             std::string("<root></root>"),
             std::string("</root><root></root>"),
             std::string("</Users/alice>"),
             std::string("</home/alice>")}) {
        BOOST_CHECK_EQUAL(masking.mask(text), text);
        BOOST_CHECK_EQUAL(masking.restore(text), text);
    }

    for (const std::string& path : {
             std::string("/home/alice"),
             std::string("/root/.ssh/id_rsa"),
             std::string("/Users/alice/project")}) {
        const auto masked_path = masking.mask(path);
        BOOST_REQUIRE(masked_path.starts_with("CAMO_"));
        const std::string xml_path = "<root>" + path + "</root>";
        const auto masked_xml_path = masking.mask(xml_path);
        BOOST_CHECK_EQUAL(masked_xml_path, "<root>" + masked_path + "</root>");
        BOOST_CHECK_EQUAL(masking.restore(masked_xml_path), xml_path);
    }

    for (const std::string& path : {
             std::string("/root/.ssh/id_rsa"),
             std::string("/Users/alice/project"),
             std::string("/home/alice/project"),
             std::string("~/.ssh/id_rsa"),
             std::string("file:///Users/alice/project"),
             std::string("C:\\Users\\Bob\\Documents"),
             std::string("\\\\server\\share\\alice\\file.txt")}) {
        const std::string text = "path=" + path + ".";
        const auto masked = masking.mask(text);
        BOOST_CHECK_MESSAGE(masked.starts_with("path=CAMO_"), path << " => " << masked);
        BOOST_CHECK_MESSAGE(masked.ends_with("."), path << " => " << masked);
        BOOST_CHECK_MESSAGE(!masked.contains(path), path << " => " << masked);
        BOOST_CHECK_EQUAL(masking.restore(masked), text);
    }

    const std::string max_results = "<max-results>622948787</max-results>";
    const auto masked_max_results = masking.mask(max_results);
    BOOST_CHECK(masked_max_results.contains("<max-results>"));
    BOOST_CHECK(masked_max_results.contains("</max-results>"));
    BOOST_CHECK_EQUAL(masking.restore(masked_max_results), max_results);

    const std::string key = R"(<key name="$skip">252480571</key>)";
    const auto masked_key = masking.mask(key);
    BOOST_CHECK(masked_key.contains(R"(<key name="$skip">)"));
    BOOST_CHECK(masked_key.contains("</key>"));
    BOOST_CHECK_EQUAL(masking.restore(masked_key), key);
}

BOOST_AUTO_TEST_CASE(filesystem_path_list_boundaries) {
    camo::Masking masking;
    const std::string prefix = "file:///tmp/a";
    const std::string masked_prefix = masking.mask(prefix);
    BOOST_REQUIRE(masked_prefix.starts_with("CAMO_"));
    for (const std::string& separator : {std::string(","), std::string(";")}) {
        for (const std::string& next : {
                 std::string("/Users/bob/secret"),
                 std::string("/home/bob/secret"),
                 std::string("C:\\Users\\Bob\\secret"),
                 std::string("\\\\server\\share\\secret"),
                 std::string("~/secret"),
                 std::string("file:///Users/bob/secret")}) {
            const std::string list = prefix + separator + next;
            const std::string masked_next = masking.mask(next);
            BOOST_REQUIRE(masked_next.starts_with("CAMO_"));
            const auto masked = masking.mask(list);
            BOOST_CHECK_EQUAL(masked, masked_prefix + separator + masked_next);
            BOOST_CHECK_EQUAL(masking.restore(masked), list);
        }
    }

    for (const std::string& list : {
             std::string("~/a:~/b"),
             std::string("~/a:C:\\Users\\Bob\\secret"),
             std::string("~/a:file:///Users/bob/x")}) {
        const auto colon = list.find(':');
        BOOST_REQUIRE(colon != std::string::npos);
        const std::string first = list.substr(0, colon);
        const std::string second = list.substr(colon + 1);
        const std::string masked_first = masking.mask(first);
        const std::string masked_second = masking.mask(second);
        BOOST_REQUIRE(masked_first.starts_with("CAMO_"));
        BOOST_REQUIRE(masked_second.starts_with("CAMO_"));
        const auto masked = masking.mask(list);
        BOOST_CHECK_EQUAL(masked, masked_first + ":" + masked_second);
        BOOST_CHECK_EQUAL(masking.restore(masked), list);
    }

    for (const std::string& text : {
             std::string("file:///tmp/a:~/b"),
             std::string("file:///tmp/a:/Users/bob/secret"),
             std::string("file:///tmp/a:file:///Users/bob/secret"),
             std::string("file:///tmp/a:C:\\Users\\Bob\\secret")}) {
        const std::string first = "file:///tmp/a";
        BOOST_REQUIRE(text.starts_with(first + ":"));
        const std::string second = text.substr(first.size() + 1);
        const std::string masked_first = masking.mask(first);
        const std::string masked_second = masking.mask(second);
        BOOST_REQUIRE(masked_first.starts_with("CAMO_"));
        BOOST_REQUIRE(masked_second.starts_with("CAMO_"));
        const auto masked = masking.mask(text);
        BOOST_CHECK_EQUAL(masked, masked_first + ":" + masked_second);
        BOOST_CHECK_EQUAL(masking.restore(masked), text);
    }

    for (const std::string& text : {
             std::string("https://example.com/#frag,file:///Users/alice/secret"),
             std::string("https://example.com/#x,~/secret"),
             std::string("https://example.com/#x,/Users/alice/secret"),
             std::string("https://example.com/#x;file:///Users/alice/secret"),
             std::string("https://example.com/?frag,file:///Users/alice/secret"),
             std::string("https://example.com/?x,~/secret"),
             std::string("https://example.com/?x,/Users/alice/secret"),
             std::string("https://example.com/?x;file:///Users/alice/secret"),
             std::string("https://example.com/?q=a,:/Users/alice/secret"),
             std::string("https://example.com/#a;:/Users/alice/secret"),
             std::string("https://example.com/a,:/Users/alice/secret"),
             std::string("https://example.com/a;:/Users/alice/secret"),
             std::string("https://example.com/?q=a;:/home/alice/secret"),
             std::string("https://example.com/a,:/root/.ssh/id_rsa")}) {
        BOOST_CHECK_EQUAL(masking.mask(text), text);
        BOOST_CHECK_EQUAL(masking.restore(text), text);
    }

    const std::string file_drive_list = "file:///tmp/a,C:\\Users\\Bob";
    BOOST_CHECK_EQUAL(masking.mask(file_drive_list),
                      masking.mask("file:///tmp/a") + "," + masking.mask("C:\\Users\\Bob"));
    BOOST_CHECK_EQUAL(masking.restore(masking.mask(file_drive_list)), file_drive_list);
    const std::string tilde_drive_list = "~/a:C:\\Users\\Bob";
    BOOST_CHECK_EQUAL(masking.mask(tilde_drive_list),
                      masking.mask("~/a") + ":" + masking.mask("C:\\Users\\Bob"));
    BOOST_CHECK_EQUAL(masking.restore(masking.mask(tilde_drive_list)), tilde_drive_list);
    const std::string file_colon_slash_list = "file:///tmp/a,:/Users/bob/secret";
    BOOST_CHECK_EQUAL(masking.mask(file_colon_slash_list),
                      masking.mask("file:///tmp/a") + ",:" + masking.mask("/Users/bob/secret"));
    BOOST_CHECK_EQUAL(masking.restore(masking.mask(file_colon_slash_list)), file_colon_slash_list);

    for (const std::string& text : {
             std::string("C:\\Users\\Bob\\secret"),
             std::string("file:///C:/Users/Bob/secret")}) {
        const auto masked = masking.mask(text);
        BOOST_REQUIRE(masked.starts_with("CAMO_"));
        BOOST_CHECK_EQUAL(masked.find("CAMO_", 1), std::string::npos);
        BOOST_CHECK_EQUAL(masking.restore(masked), text);
    }
    BOOST_CHECK_EQUAL(masking.mask("12:30 meeting"), "12:30 meeting");
    BOOST_CHECK_EQUAL(masking.mask("The ratio is 3:4."), "The ratio is 3:4.");

    std::string long_paths;
    for (int i = 0; i < 2048; ++i) {
        if (i != 0) long_paths += ',';
        long_paths += "/Users/alice/p" + std::to_string(i);
    }
    const auto masked_long_paths = masking.mask(long_paths);
    BOOST_REQUIRE(masked_long_paths.starts_with("CAMO_"));
    BOOST_CHECK_EQUAL(masked_long_paths.find("/Users/"), std::string::npos);
    BOOST_CHECK_EQUAL(masked_long_paths.find(' '), std::string::npos);
    BOOST_CHECK(masked_long_paths.find(',') != std::string::npos);
    BOOST_CHECK_EQUAL(masking.restore(masked_long_paths), long_paths);

    camo::Masking classified(camo::load_patterns(Json::object(), true));
    const std::string classified_file_list = "file:///tmp/a,/Users/bob/secret";
    const auto classified_file_masked = classified.mask(classified_file_list);
    BOOST_CHECK_EQUAL(classified_file_masked.find("CAMO_"), 0u);
    BOOST_CHECK_EQUAL(classified.counts.types["filesystem_path"], 2u);
    BOOST_CHECK_EQUAL(classified.counts.regex, 2u);
    BOOST_CHECK_EQUAL(classified.restore(classified_file_masked), classified_file_list);
    const std::string classified_colon_list = "~/a:C:\\Users\\Bob\\docs:file:///Users/bob/x";
    const auto classified_colon_masked = classified.mask(classified_colon_list);
    BOOST_CHECK_EQUAL(classified_colon_masked.find("CAMO_"), 0u);
    BOOST_CHECK_EQUAL(classified.counts.types["filesystem_path"], 5u);
    BOOST_CHECK_EQUAL(classified.counts.regex, 5u);
    BOOST_CHECK_EQUAL(classified.restore(classified_colon_masked), classified_colon_list);

    camo::Masking allowed(camo::load_patterns(Json::parse(R"({
        "allowlist": {"builtin": {"filesystem_path": [
            "file:///tmp/a",
            "~/a",
            "C:\\Users\\Bob\\docs"
        ]}}
    })")));
    const std::string allowed_file_list = "file:///tmp/a,/Users/bob/secret";
    const auto masked_allowed_file = allowed.mask(allowed_file_list);
    BOOST_CHECK(masked_allowed_file.starts_with("file:///tmp/a,"));
    BOOST_CHECK(!masked_allowed_file.contains("/Users/bob/secret"));
    BOOST_CHECK_EQUAL(allowed.restore(masked_allowed_file), allowed_file_list);
    const std::string allowed_colon_list = "~/a:C:\\Users\\Bob\\docs:file:///Users/bob/x";
    const auto masked_allowed_colon = allowed.mask(allowed_colon_list);
    BOOST_CHECK(masked_allowed_colon.starts_with("~/a:C:\\Users\\Bob\\docs:"));
    BOOST_CHECK(!masked_allowed_colon.contains("file:///Users/bob/x"));
    BOOST_CHECK_EQUAL(allowed.restore(masked_allowed_colon), allowed_colon_list);
}

BOOST_AUTO_TEST_CASE(filesystem_path_scanner_scaling) {
    camo::Masking masking;
    const std::size_t size = 128 * 1024;
    std::string continuation = "/Users/alice/x";
    continuation.append(size, '\x80');
    const auto masked_continuation = masking.mask(continuation);
    BOOST_REQUIRE(masked_continuation.starts_with("CAMO_"));
    const auto continuation_suffix = masked_continuation.find('\x80');
    BOOST_REQUIRE(continuation_suffix != std::string::npos);
    BOOST_CHECK_EQUAL(masked_continuation.size() - continuation_suffix, size);
    BOOST_CHECK_EQUAL(masking.restore(masked_continuation), continuation);

    std::string ascii(size, 'a');
    std::string base64;
    const std::string base64_chunk = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWZnaGlqa2xtbm9wcXJzdHV2d3h5ejAxMjM0NTY3ODkrLw";
    while (base64.size() < size) base64 += base64_chunk;
    base64.resize(size);
    std::string jwt;
    const std::string jwt_chunk = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.";
    while (jwt.size() < size) jwt += jwt_chunk;
    jwt.resize(size);
    for (const std::string* vector : {&ascii, &base64, &jwt}) {
        const auto masked = masking.mask(*vector);
        BOOST_CHECK(!masked.empty());
    }
}

BOOST_AUTO_TEST_CASE(mac_address_masking) {
    camo::Masking masking;
    const std::vector<std::string> addresses = {
        "00:1a:2b:3c:4d:5e",
        "00:1A:2B:3C:4D:5E",
        "AA-bb-CC-dd-EE-ff",
        "00 1a 2b 3c 4d 5e",
        "00 1A 2B 3C 4D 5E",
        "aabb.ccdd.eeff",
        "0123.4567.89ab",
    };
    for (const auto& address : addresses) {
        const auto text = "mac=" + address + ".";
        const auto masked = masking.mask(text);
        BOOST_CHECK_MESSAGE(masked.starts_with("mac=CAMO_"), masked);
        BOOST_CHECK_MESSAGE(masked.ends_with("."), masked);
        BOOST_CHECK(!masked.contains(address));
        BOOST_REQUIRE_GT(masked.size(), std::string("mac=.").size());
        const auto token = masked.substr(4, masked.size() - 5);
        BOOST_CHECK_EQUAL(masked, "mac=" + token + ".");
        BOOST_CHECK_EQUAL(masking.restore(token), address);
        BOOST_CHECK_EQUAL(masking.restore(masked), text);
    }
    const auto list = "src 00:1a:2b:3c:4d:5e dst aa-bb-cc-dd-ee-ff";
    const auto masked_list = masking.mask(list);
    BOOST_CHECK(!masked_list.contains("00:1a:2b:3c:4d:5e"));
    BOOST_CHECK(!masked_list.contains("aa-bb-cc-dd-ee-ff"));
    BOOST_CHECK_EQUAL(masking.restore(masked_list), list);

    const auto classified = camo::load_patterns(Json::object(), true);
    camo::Masking classify_masking(classified);
    const auto classified_mac = classify_masking.mask("00:1a:2b:3c:4d:5e");
    BOOST_CHECK(classified_mac.starts_with("CAMO_"));
    BOOST_CHECK(classify_masking.counts.types["mac_address"] == 1u);
    BOOST_CHECK_EQUAL(classify_masking.restore(classified_mac), "00:1a:2b:3c:4d:5e");

    const auto labeled_mac = masking.mask("value:00:1a:2b:3c:4d:5e");
    BOOST_CHECK(!labeled_mac.contains("00:1a:2b:3c:4d:5e"));
    BOOST_CHECK_EQUAL(masking.restore(labeled_mac), "value:00:1a:2b:3c:4d:5e");

    camo::Masking without_ipv4_phone(
        camo::load_patterns(Json::parse(R"({"disabled":["ipv4","phone","uuid"]})")));
    for (const std::string text : {
             "192.168.1.1",
             "10.0.0.1",
             "001122334455",
             "deadbeefcafe",
             "00:1a:2b:3c:4d",
             "00:1a:2b:3c:4d:5e:6f",
             "00:1a:2b:3c:4d:5e-00",
             "00:1a-2b:3c-4d:5e",
             "00:1a:2b:3c:4d:5g",
             "00 1a 2b 3c 4d",
             "00 1a 2b 3c 4d 5e 6f",
             "00  1a  2b  3c  4d  5e",
             "aa bb cc dd ee ff",
             "00 1a 2b 3c 4d 5g",
             "001a.2b3c.4d5e.6f70",
             "001a.2b3c.4d5",
             "aabb.ccdd.eeff.0011",
             "00.11.22.33.44.55",
             "x00:1a:2b:3c:4d:5e",
             "00:1a:2b:3c:4d:5ez",
             "550e8400-e29b-41d4-a716-446655440000"}) {
        BOOST_CHECK_EQUAL(without_ipv4_phone.mask(text), text);
    }

    camo::Masking without_competing_mac_detectors(
        camo::load_patterns(Json::parse(R"({"disabled":["ipv4","ipv6","phone"]})")));
    for (const std::string text : {
             "2001::0a:0b:0c:0d:0e:0f",
             "ff02::0a:0b:0c:0d:0e:0f",
             "::0a:0b:0c:0d:0e:0f",
             "00:1a:2b:3c:4d:5e::1",
             "00:1a:2b:3c:4d:5e::",
             "0:00:1a:2b:3c:4d:5e",
             "00:1a:2b:3c:4d:5e:0",
             "001.aabb.ccdd.eeff",
             "aabb.ccdd.eeff.001"}) {
        BOOST_CHECK_EQUAL(without_competing_mac_detectors.mask(text), text);
    }

    camo::Masking disabled(
        camo::load_patterns(Json::parse(R"({"disabled":["mac_address"]})")));
    BOOST_CHECK_EQUAL(disabled.mask("00:1a:2b:3c:4d:5e"), "00:1a:2b:3c:4d:5e");

    camo::Masking redact(
        camo::load_patterns(Json::parse(R"({"builtin_actions":{"mac_address":"redact"}})")));
    BOOST_CHECK_EQUAL(redact.mask("00:1a:2b:3c:4d:5e"), "[REDACTED]");
    BOOST_CHECK_EQUAL(redact.restore("[REDACTED]"), "[REDACTED]");

    camo::Masking blocked(
        camo::load_patterns(Json::parse(R"({"builtin_actions":{"mac_address":"block"}})")));
    BOOST_CHECK_THROW(blocked.mask("00:1a:2b:3c:4d:5e"), camo::PolicyBlocked);
    BOOST_CHECK_EQUAL(blocked.mask("ordinary text"), "ordinary text");

    camo::Masking allowed(camo::load_patterns(Json::parse(R"({
        "allowlist": {"builtin": {"mac_address": ["00:1a:2b:3c:4d:5e"]}}
    })")));
    BOOST_CHECK_EQUAL(allowed.mask("00:1a:2b:3c:4d:5e"), "00:1a:2b:3c:4d:5e");
    const auto still_masked = allowed.mask("AA-bb-CC-dd-EE-ff");
    BOOST_CHECK(still_masked.starts_with("CAMO_"));
    BOOST_CHECK_EQUAL(allowed.restore(still_masked), "AA-bb-CC-dd-EE-ff");
}

BOOST_AUTO_TEST_CASE(bic_swift_masking) {
    camo::Masking masking(
        camo::load_patterns(Json::parse(R"({"enabled":["bic_swift"]})")));
    const std::vector<std::string> codes = {
        "DEUTDEFF",
        "DEUTDEFF500",
        "BPKOPLPW",
        "deutdeff",
        "DeUtDeFf",
        "deutdeff500",
        "BPKOPLPWXXX",
        "HSBCGB2L",
        "NLBXXKPR",
    };
    for (const auto& code : codes) {
        const auto text = "bic=" + code + ".";
        const auto masked = masking.mask(text);
        BOOST_CHECK_MESSAGE(masked.starts_with("bic=CAMO_"), masked);
        BOOST_CHECK_MESSAGE(masked.ends_with("."), masked);
        BOOST_CHECK(!masked.contains(code));
        BOOST_REQUIRE_GT(masked.size(), std::string("bic=.").size());
        const auto token = masked.substr(4, masked.size() - 5);
        BOOST_CHECK_EQUAL(masking.restore(token), code);
        BOOST_CHECK_EQUAL(masking.restore(masked), text);
    }
    const auto list = "transfer via DEUTDEFF500 and BPKOPLPW";
    const auto masked_list = masking.mask(list);
    BOOST_CHECK(!masked_list.contains("DEUTDEFF500"));
    BOOST_CHECK(!masked_list.contains("BPKOPLPW"));
    BOOST_CHECK_EQUAL(masking.restore(masked_list), list);

    const std::vector<std::string> unlabeled_codes = {
        "DEUTDEFF",
        "DEUTDEFF500",
        "BPKOPLPW",
        "BPKOPLPWXXX",
        "NLBXXKPR",
        "BARCGB22",
        "CHASUS33",
        "HSBCGB2L",
        "DEUTXKFF500",
    };
    for (const std::string& code : unlabeled_codes) {
        const auto masked_unlabeled = masking.mask(code);
        BOOST_CHECK_MESSAGE(masked_unlabeled.starts_with("CAMO_"), masked_unlabeled);
        BOOST_CHECK_EQUAL(masking.restore(masked_unlabeled), code);
    }

    const std::vector<std::pair<std::string, std::string>> labeled_cases = {
        {"BIC: DEUTDEFF", "DEUTDEFF"},
        {"BIC: DEUTDEFF500", "DEUTDEFF500"},
        {"BIC: deutdeff", "deutdeff"},
        {"SWIFT: DeUtDeFf", "DeUtDeFf"},
        {"SWIFT=deutdeff", "deutdeff"},
        {"bic=DeUtDeFf", "DeUtDeFf"},
        {"SWIFT: deutdeff500", "deutdeff500"},
        {"bic=deutdeff500", "deutdeff500"},
        {"Swift code: DeUtDeFf500", "DeUtDeFf500"},
        {"Swift code: deutdeff500", "deutdeff500"},
        {"BIC CODE: deutdeff", "deutdeff"},
        {"SWIFT=BPKOPLPWXXX", "BPKOPLPWXXX"},
        {"SWIFT identifier: BPKOPLPWXXX", "BPKOPLPWXXX"},
        {"bic/swift: BPKOPLPWXXX", "BPKOPLPWXXX"},
        {"bank identifier code: DEUTDEFF", "DEUTDEFF"},
        {"bank identifier code: deutdeff", "deutdeff"},
        {"BIC: NLBXXKPR", "NLBXXKPR"},
        {"BIC: nlbxxkpr", "nlbxxkpr"},
        {"swift: NLBXXKPR", "NLBXXKPR"},
        {"DEUTDEFF (BIC)", "DEUTDEFF"},
        {"deutdeff (BIC)", "deutdeff"},
        {"(BIC) DEUTDEFF", "DEUTDEFF"},
        {"(BIC) deutdeff", "deutdeff"},
        {"(    bic identifier identifier number    ) DEUTDEFF", "DEUTDEFF"},
        {"[    bic identifier identifier number    ] DEUTDEFF", "DEUTDEFF"},
        {"DEUTDEFF (    bic identifier identifier number    )", "DEUTDEFF"},
        {R"({"bic": "DEUTDEFF"})", "DEUTDEFF"},
        {R"({"bic": "deutdeff"})", "deutdeff"},
    };
    for (const auto& [text, code] : labeled_cases) {
        const auto masked_labeled = masking.mask(text);
        BOOST_CHECK_MESSAGE(!masked_labeled.contains(code), masked_labeled);
        BOOST_CHECK_EQUAL(masking.restore(masked_labeled), text);
    }

    const auto slash = "BIC: DEUTDEFF/DEUTDEFF500";
    const auto masked_slash = masking.mask(slash);
    BOOST_CHECK(!masked_slash.contains("DEUTDEFF"));
    BOOST_CHECK(!masked_slash.contains("DEUTDEFF500"));
    BOOST_CHECK_EQUAL(masking.restore(masked_slash), slash);
    const auto hyphen = "DEUTDEFF500-report";
    const auto masked_hyphen = masking.mask(hyphen);
    BOOST_CHECK(!masked_hyphen.contains("DEUTDEFF500"));
    BOOST_CHECK(masked_hyphen.ends_with("-report"));
    BOOST_CHECK_EQUAL(masking.restore(masked_hyphen), hyphen);

    const auto classified = camo::load_patterns(
        Json::parse(R"({"enabled":["bic_swift"]})"), true);
    camo::Masking classify_masking(classified);
    const auto classified_bic = classify_masking.mask("DEUTDEFF500");
    BOOST_CHECK(classified_bic.starts_with("CAMO_"));
    BOOST_CHECK(classify_masking.counts.types["bic_swift"] == 1u);
    BOOST_CHECK_EQUAL(classify_masking.restore(classified_bic), "DEUTDEFF500");

    for (const std::string text : {
             "ordinary",
             "Ordinary",
             "ORDINARY",
             "operator",
             "OPERATOR",
             "ACCIDENT",
             "ABERDEEN",
             "ABRASION",
             "ADMITTED",
             "CIVILIAN",
             "PASSWORD",
             "SOFTWARE",
             "INTERNAL",
             "DEADBEEF",
             "DEADBEEF500",
             "BIC: DEADBEEF500",
             "SWIFT=facebeef",
             "CAFEBABE",
             "ABCDEFGH",
             "republic",
             "Republic",
             "REPUBLIC",
             "portugal",
             "Portugal",
             "PORTUGAL",
             "displays",
             "Displays",
             "DISPLAYS",
             "missions",
             "Missions",
             "MISSIONS",
             "billings",
             "Billings",
             "BILLINGS",
             "facebeef",
             "FACEBEEF",
             "FACEBEEFXXX",
             "FACEBEEF500",
             "DEADBEEFXXX",
             "DEADBEEF500",
             "ordinaryxxx",
             "ORDINARYXXX",
             "ORDINARY500",
             "DISPLAYS500",
             "MISSIONS500",
             "BILLINGS500",
             "MESSAGESXXX",
             "BRANCHESXXX",
             "BUSINESSXXX",
             "PORTUGALXXX",
             "REPUBLICXXX",
             "SWIFT messages",
             "SWIFT branches",
             "SWIFT messages: deutdeff",
             "SWIFT branches: deutdeff",
             "SWIFT deutdeff",
             "BIC deutdeff",
             "SWIFT code deutdeff",
             "BIC\n: DEUTDEFF",
             "BIC\r: DEUTDEFF",
             "BIC:\nDEUTDEFF",
             "BIC:\rDEUTDEFF",
             "BIC\n: deutdeff500",
             "(BIC\n) DEUTDEFF",
             "(BIC)\nDEUTDEFF",
             "SWIFT: messages",
             "BIC: business",
             "non-SWIFT: deutdeff",
             "non-SWIFT: DEUTDEFF",
             "non-SWIFT: deutdeff500",
             "fake-BIC: business",
             "fake-BIC: DEUTDEFF",
             "fake-BIC: deutdeff500",
             "1BIC: deutdeff",
             "1BIC: DEUTDEFF",
             "1BIC: deutdeff500",
             "\"(BIC)\" deutdeff",
             "(BIC) \"deutdeff\"",
             "deutdeff (BIC)-x",
             "deutdeff (BIC)/x",
             "deutdeff",
             "DeUtDeFf",
             "bpkoplpw",
             "deutdeff500",
             "bpkoplpwxxx",
             "DEUT-DEFF",
             "DEUT/DEFF",
             "REPUBLIC/PORTUGAL",
             "republic-portugal",
             "DEUTZZFF",
             "DEUTXXFF",
             "DEUT00FF",
             "DEUTDEF",
             "BPKOPLP",
             "DEUTDEFF5",
             "DEUTDEFF5000",
             "DEUTDEFF50000",
             "XDEUTDEFF",
             "XDEUTDEFF500",
             "DEUTDEFF500Y",
             "DEUTDEFFY",
             "DEUTDEFF500_report",
             "deutdeff_500"}) {
        BOOST_CHECK_EQUAL(masking.mask(text), text);
    }

    camo::Masking disabled(
        camo::load_patterns(Json::parse(R"({"disabled":["bic_swift"]})")));
    BOOST_CHECK_EQUAL(disabled.mask("DEUTDEFF500"), "DEUTDEFF500");

    camo::Masking redact(
        camo::load_patterns(Json::parse(
            R"({"enabled":["bic_swift"],"builtin_actions":{"bic_swift":"redact"}})")));
    BOOST_CHECK_EQUAL(redact.mask("DEUTDEFF"), "[REDACTED]");
    BOOST_CHECK_EQUAL(redact.restore("[REDACTED]"), "[REDACTED]");

    camo::Masking blocked(
        camo::load_patterns(Json::parse(
            R"({"enabled":["bic_swift"],"builtin_actions":{"bic_swift":"block"}})")));
    BOOST_CHECK_THROW(blocked.mask("DEUTDEFF"), camo::PolicyBlocked);
    BOOST_CHECK_EQUAL(blocked.mask("ordinary text"), "ordinary text");

    camo::Masking allowed(camo::load_patterns(Json::parse(R"({
        "enabled": ["bic_swift"],
        "allowlist": {"builtin": {"bic_swift": ["DEUTDEFF"]}}
    })")));
    BOOST_CHECK_EQUAL(allowed.mask("DEUTDEFF"), "DEUTDEFF");
    const auto still_masked = allowed.mask("BPKOPLPW");
    BOOST_CHECK(still_masked.starts_with("CAMO_"));
    BOOST_CHECK_EQUAL(allowed.restore(still_masked), "BPKOPLPW");
}

BOOST_AUTO_TEST_CASE(default_disabled_bic_swift_can_be_enabled) {
    const std::string text = "BIC: DEUTDEFF";
    camo::Masking defaults;
    BOOST_CHECK_EQUAL(defaults.mask(text), text);

    camo::Masking enabled(
        camo::load_patterns(Json::parse(R"({"enabled":["bic_swift"]})")));
    const auto masked = enabled.mask(text);
    BOOST_CHECK(masked != text);
    BOOST_CHECK(!masked.contains("DEUTDEFF"));
    BOOST_CHECK_EQUAL(enabled.restore(masked), text);

    camo::Masking disabled(
        camo::load_patterns(Json::parse(R"({"disabled":["bic_swift"],"enabled":["bic_swift"]})")));
    BOOST_CHECK_EQUAL(disabled.mask(text), text);
}

BOOST_AUTO_TEST_CASE(vin_masking) {
    camo::Masking masking;
    const std::vector<std::string> vins = {
        "1HGCM82633A004352",
        "1M8GDM9AXKP042788",
        "5YJ3E1EA8KF000001",
        "LZWADAGA1EB123456",
        "WVWZZZ1KX6W123456",
    };
    for (const auto& vin : vins) {
        const auto text = "vin=" + vin + ".";
        const auto masked = masking.mask(text);
        BOOST_CHECK_MESSAGE(masked.starts_with("vin=CAMO_"), masked);
        BOOST_CHECK_MESSAGE(masked.ends_with("."), masked);
        BOOST_CHECK(!masked.contains(vin));
        BOOST_REQUIRE_GT(masked.size(), std::string("vin=.").size());
        const auto token = masked.substr(4, masked.size() - 5);
        BOOST_CHECK_EQUAL(masking.restore(token), vin);
        BOOST_CHECK_EQUAL(masking.restore(masked), text);
    }
    const auto list = "vins 1HGCM82633A004352 and 1M8GDM9AXKP042788";
    const auto masked_list = masking.mask(list);
    BOOST_CHECK(!masked_list.contains("1HGCM82633A004352"));
    BOOST_CHECK(!masked_list.contains("1M8GDM9AXKP042788"));
    BOOST_CHECK_EQUAL(masking.restore(masked_list), list);

    const std::string eu_vin = "WBA3A5C50DF594133";
    BOOST_CHECK_EQUAL(masking.mask(eu_vin), eu_vin);
    for (const std::string& text : {
             std::string("VIN: ") + eu_vin,
             std::string("vin=") + eu_vin,
             std::string("Vehicle identification number: ") + eu_vin,
             std::string("chassis number ") + eu_vin,
             eu_vin + " (VIN)",
             std::string("(VIN) ") + eu_vin,
             std::string("{\"vin\": \"") + eu_vin + "\"}",
             std::string("VIN No. ") + eu_vin,
             std::string("chassis no. ") + eu_vin,
             std::string("(VIN No.) ") + eu_vin,
             std::string("(Chassis No.) ") + eu_vin,
             std::string("[VIN No.] ") + eu_vin,
             eu_vin + " (VIN No.)",
             eu_vin + " (Chassis No.)",
             eu_vin + " [Chassis No.]",
             std::string("VIN \"") + eu_vin + "\"",
             std::string("{\"vin\":\n \"") + eu_vin + "\"}"}) {
        const auto masked_labeled = masking.mask(text);
        BOOST_CHECK_MESSAGE(!masked_labeled.contains(eu_vin), masked_labeled);
        BOOST_CHECK_EQUAL(masking.restore(masked_labeled), text);
    }

    for (const auto& eu : {std::string("SALGS2DF8DA123456"), std::string("VF1KZ0Y0A12345678")}) {
        BOOST_CHECK_EQUAL(masking.mask(eu), eu);
        for (const auto& text : {std::string("VIN: ") + eu, std::string("vin=") + eu}) {
            const auto masked = masking.mask(text);
            BOOST_CHECK_MESSAGE(!masked.contains(eu), masked);
            BOOST_CHECK_EQUAL(masking.restore(masked), text);
        }
    }
    for (const auto& na_or_cn : {std::string("1HGCM82633A004352"), std::string("LZWADAGA1EB123456")}) {
        const auto masked = masking.mask(na_or_cn);
        BOOST_CHECK_MESSAGE(masked.starts_with("CAMO_"), masked);
        BOOST_CHECK_EQUAL(masking.restore(masked), na_or_cn);
    }

    const auto classified = camo::load_patterns(Json::object(), true);
    camo::Masking classify_masking(classified);
    const auto classified_vin = classify_masking.mask("1HGCM82633A004352");
    BOOST_CHECK(classified_vin.starts_with("CAMO_"));
    BOOST_CHECK(classify_masking.counts.types["vin"] == 1u);
    BOOST_CHECK_EQUAL(classify_masking.restore(classified_vin), "1HGCM82633A004352");

    for (const std::string text : {
             "1HGCM82643A004352",
             "VIN: 1HGCM82643A004352",
             "5YJ3E1EA7KF000001",
             "VIN: 5YJ3E1EA7KF000001",
             "LZWADAGA2EB123456",
             "VIN: LZWADAGA2EB123456",
             "1HGCM826I3A004352",
             "1HGCM826O3A004352",
             "1HGCM826Q3A004352",
             "1hgcm82633a004352",
             "1HGCM82633A00435",
             "1HGCM82633A0043520",
             "ABCDEFGHJKLMNPRST",
             "WVWZZZ1KX6W123456",
             "ABCDEFGH723456789",
             "00000000000000000",
             "VIN: 00000000000000000",
             "11111111111111111",
             "VIN: 11111111111111111",
             "VIN: 1HGCM82633A00435"}) {
        BOOST_CHECK_EQUAL(masking.mask(text), text);
    }

    camo::Masking disabled(
        camo::load_patterns(Json::parse(R"({"disabled":["vin"]})")));
    BOOST_CHECK_EQUAL(disabled.mask("1HGCM82633A004352"), "1HGCM82633A004352");
    BOOST_CHECK_EQUAL(disabled.mask("VIN: " + eu_vin), "VIN: " + eu_vin);

    camo::Masking redact(
        camo::load_patterns(Json::parse(R"({"builtin_actions":{"vin":"redact"}})")));
    BOOST_CHECK_EQUAL(redact.mask("1HGCM82633A004352"), "[REDACTED]");
    BOOST_CHECK_EQUAL(redact.restore("[REDACTED]"), "[REDACTED]");

    camo::Masking blocked(
        camo::load_patterns(Json::parse(R"({"builtin_actions":{"vin":"block"}})")));
    BOOST_CHECK_THROW(blocked.mask("1HGCM82633A004352"), camo::PolicyBlocked);
    BOOST_CHECK_EQUAL(blocked.mask("ordinary text"), "ordinary text");

    camo::Masking allowed(camo::load_patterns(Json::parse(R"({
        "allowlist": {"builtin": {"vin": ["1HGCM82633A004352"]}}
    })")));
    BOOST_CHECK_EQUAL(allowed.mask("1HGCM82633A004352"), "1HGCM82633A004352");
    const auto still_masked = allowed.mask("1M8GDM9AXKP042788");
    BOOST_CHECK(still_masked.starts_with("CAMO_"));
    BOOST_CHECK_EQUAL(allowed.restore(still_masked), "1M8GDM9AXKP042788");
}

BOOST_AUTO_TEST_CASE(imei_masking) {
    camo::Masking masking;
    const std::vector<std::string> imeis = {
        "356938035643809",
        "490154203237518",
        "860123456789014",
        "011234567890126",
    };
    for (const auto& imei : imeis) {
        const auto text = "imei=" + imei + ".";
        const auto masked = masking.mask(text);
        BOOST_CHECK_MESSAGE(masked.starts_with("imei=CAMO_"), masked);
        BOOST_CHECK_MESSAGE(masked.ends_with("."), masked);
        BOOST_CHECK(!masked.contains(imei));
        BOOST_REQUIRE_GT(masked.size(), std::string("imei=.").size());
        const auto token = masked.substr(5, masked.size() - 6);
        BOOST_CHECK_EQUAL(masking.restore(token), imei);
        BOOST_CHECK_EQUAL(masking.restore(masked), text);
    }
    const auto list = "devices 356938035643809, 490154203237518 and 860123456789014";
    const auto masked_list = masking.mask(list);
    BOOST_CHECK(!masked_list.contains("356938035643809"));
    BOOST_CHECK(!masked_list.contains("490154203237518"));
    BOOST_CHECK(!masked_list.contains("860123456789014"));
    BOOST_CHECK_EQUAL(masking.restore(masked_list), list);

    const auto classified = camo::load_patterns(Json::parse(R"({"disabled":["payment_card"]})"), true);
    camo::Masking classify_masking(classified);
    const auto classified_imei = classify_masking.mask("356938035643809");
    BOOST_CHECK(classified_imei.starts_with("CAMO_"));
    BOOST_CHECK(classify_masking.counts.types["imei"] == 1u);
    BOOST_CHECK_EQUAL(classify_masking.restore(classified_imei), "356938035643809");

    const auto overlap_classified = camo::load_patterns(Json::object(), true);
    camo::Masking count_masking(overlap_classified);
    const auto count_masked = count_masking.mask("356938035643809");
    BOOST_CHECK(count_masked.starts_with("CAMO_"));
    BOOST_CHECK_EQUAL(count_masking.counts.regex, 1u);
    BOOST_CHECK_EQUAL(count_masking.counts.types.size(), 1u);
    BOOST_CHECK_EQUAL(count_masking.counts.types.count("imei") +
                      count_masking.counts.types.count("payment_card"), 1u);
    BOOST_CHECK_EQUAL(count_masking.restore(count_masked), "356938035643809");

    const auto overlap_masked = masking.mask("356938035643809");
    BOOST_CHECK(overlap_masked.starts_with("CAMO_"));
    BOOST_CHECK_EQUAL(overlap_masked.find("CAMO_", 1), std::string::npos);
    BOOST_CHECK_EQUAL(masking.restore(overlap_masked), "356938035643809");
    const std::string amex = "378282246310005";
    camo::Masking without_imei(
        camo::load_patterns(Json::parse(R"({"disabled":["imei"]})")));
    const auto amex_masked = without_imei.mask(amex);
    BOOST_CHECK(amex_masked.starts_with("CAMO_"));
    BOOST_CHECK_EQUAL(without_imei.restore(amex_masked), amex);
    camo::Masking without_card(
        camo::load_patterns(Json::parse(R"({"disabled":["payment_card"]})")));
    const auto imei_masked = without_card.mask("356938035643809");
    BOOST_CHECK(imei_masked.starts_with("CAMO_"));
    BOOST_CHECK_EQUAL(without_card.restore(imei_masked), "356938035643809");

    for (const std::string text : {
             "356938035643808",
             "490154203237519",
             "35693803564380",
             "8601234567890123",
             "860123456789012",
             "35693803564380A",
             "000000000000000",
             "123456789012345",
             "1356938035643809",
             "9356938035643809",
             "_356938035643809",
             "356938035643809_",
             "3569380356438090"}) {
        BOOST_CHECK_EQUAL(masking.mask(text), text);
    }

    camo::Masking disabled(
        camo::load_patterns(Json::parse(R"({"disabled":["imei"]})")));
    BOOST_CHECK_EQUAL(disabled.mask("860123456789014"), "860123456789014");

    camo::Masking redact(
        camo::load_patterns(Json::parse(R"({"builtin_actions":{"imei":"redact"}})")));
    BOOST_CHECK_EQUAL(redact.mask("860123456789014"), "[REDACTED]");
    BOOST_CHECK_EQUAL(redact.restore("[REDACTED]"), "[REDACTED]");

    camo::Masking blocked(
        camo::load_patterns(Json::parse(R"({"builtin_actions":{"imei":"block"}})")));
    BOOST_CHECK_THROW(blocked.mask("860123456789014"), camo::PolicyBlocked);
    BOOST_CHECK_EQUAL(blocked.mask("ordinary text"), "ordinary text");

    camo::Masking allowed(camo::load_patterns(Json::parse(R"({
        "allowlist": {"builtin": {"imei": ["860123456789014"]}}
    })")));
    BOOST_CHECK_EQUAL(allowed.mask("860123456789014"), "860123456789014");
    const auto still_masked = allowed.mask("011234567890126");
    BOOST_CHECK(still_masked.starts_with("CAMO_"));
    BOOST_CHECK_EQUAL(allowed.restore(still_masked), "011234567890126");
}

BOOST_AUTO_TEST_CASE(iccid_masking) {
    camo::Masking masking;
    const std::vector<std::string> iccids = {
        "891234567890123001",
        "8912345678901234562",
        "89123456789012345675",
        "891234567890123456788",
        "8912345678901234567898",
    };
    for (const auto& iccid : iccids) {
        const auto text = "iccid=" + iccid + ".";
        const auto masked = masking.mask(text);
        BOOST_CHECK_MESSAGE(masked.starts_with("iccid=CAMO_"), masked);
        BOOST_CHECK_MESSAGE(masked.ends_with("."), masked);
        BOOST_CHECK(!masked.contains(iccid));
        BOOST_REQUIRE_GT(masked.size(), std::string("iccid=.").size());
        const auto token = masked.substr(6, masked.size() - 7);
        BOOST_CHECK_EQUAL(masking.restore(token), iccid);
        BOOST_CHECK_EQUAL(masking.restore(masked), text);
    }
    const auto list = "sims 891234567890123001 and 8912345678901234567898";
    const auto masked_list = masking.mask(list);
    BOOST_CHECK(!masked_list.contains("891234567890123001"));
    BOOST_CHECK(!masked_list.contains("8912345678901234567898"));
    BOOST_CHECK_EQUAL(masking.restore(masked_list), list);

    const auto classified = camo::load_patterns(Json::object(), true);
    camo::Masking classify_masking(classified);
    const auto classified_iccid = classify_masking.mask("8912345678901234562");
    BOOST_CHECK(classified_iccid.starts_with("CAMO_"));
    BOOST_CHECK(classify_masking.counts.types["iccid"] == 1u);
    BOOST_CHECK_EQUAL(classify_masking.restore(classified_iccid), "8912345678901234562");

    for (const std::string text : {
             "8912345678901234563",
             "891234567890123002",
             "88123456789012345675",
             "89123456789012345",
             "89123456789012345600002",
             "89123456789012345678980",
             "89123456789012345A2",
             "123456789012345678",
             "18912345678901234562",
             "891234567890123001A"}) {
        BOOST_CHECK_EQUAL(masking.mask(text), text);
    }

    camo::Masking disabled(
        camo::load_patterns(Json::parse(R"({"disabled":["iccid"]})")));
    BOOST_CHECK_EQUAL(disabled.mask("8912345678901234562"), "8912345678901234562");

    camo::Masking redact(
        camo::load_patterns(Json::parse(R"({"builtin_actions":{"iccid":"redact"}})")));
    BOOST_CHECK_EQUAL(redact.mask("8912345678901234562"), "[REDACTED]");
    BOOST_CHECK_EQUAL(redact.restore("[REDACTED]"), "[REDACTED]");

    camo::Masking blocked(
        camo::load_patterns(Json::parse(R"({"builtin_actions":{"iccid":"block"}})")));
    BOOST_CHECK_THROW(blocked.mask("8912345678901234562"), camo::PolicyBlocked);
    BOOST_CHECK_EQUAL(blocked.mask("ordinary text"), "ordinary text");

    camo::Masking allowed(camo::load_patterns(Json::parse(R"({
        "allowlist": {"builtin": {"iccid": ["8912345678901234562"]}}
    })")));
    BOOST_CHECK_EQUAL(allowed.mask("8912345678901234562"), "8912345678901234562");
    const auto still_masked = allowed.mask("89123456789012345675");
    BOOST_CHECK(still_masked.starts_with("CAMO_"));
    BOOST_CHECK_EQUAL(allowed.restore(still_masked), "89123456789012345675");
}

BOOST_AUTO_TEST_CASE(crypto_wallet_masking) {
    camo::Masking masking;
    const std::vector<std::string> wallets = {
        "16UwLL9Risc3QfPqBUvKofHmBQ7wMtjvM",
        "31nVrspaydBz8aMpxH9WkS2DuhgqS1fCuG",
        "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
        "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4",
        "bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3",
        "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
        "BC1P0XLXVLHEMJA6C4DQV22UAPCTQUPFHLXM9H8Z3K2E72Q4K9HCZ7VQZK5JJ0",
        "TA4gwPhsaSzZCaj2RT8dqxMRfy9S5M9V3E",
        "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
        "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
        "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
        "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb",
        // Witness versions v1-v16 with the minimum 2-byte program and a
        // 40-byte maximum program for v1/v2.
        "bc1pqqqqqcnjqs",
        "bc1zqqqqvmec0n",
        "bc1rqqqqg6l72j",
        "bc1yqqqq5adv34",
        "bc19qqqqsut255",
        "bc1xqqqqulpqmh",
        "bc18qqqqc78x7k",
        "bc1gqqqqd3vdye",
        "bc1fqqqqfs2tpc",
        "bc12qqqq9nqpwm",
        "bc1tqqqqpjx8t6",
        "bc1vqqqqa454sa",
        "bc1dqqqqe5jn4u",
        "bc1wqqqq4hce6l",
        "bc10qqqq3k7ll7",
        "bc1sqqqqkfw08p",
        "bc1pqqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0jqgfzyvjz2f38wjxkpz",
        "bc1zqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqmdjnz5",
    };
    for (const auto& wallet : wallets) {
        const auto text = "wallet=" + wallet + ".";
        const auto masked = masking.mask(text);
        BOOST_CHECK_MESSAGE(masked.starts_with("wallet=CAMO_"), masked);
        BOOST_CHECK_MESSAGE(masked.ends_with("."), masked);
        BOOST_CHECK(!masked.contains(wallet));
        BOOST_REQUIRE_GT(masked.size(), std::string("wallet=.").size());
        const auto token = masked.substr(7, masked.size() - 8);
        BOOST_CHECK_EQUAL(masking.restore(token), wallet);
        BOOST_CHECK_EQUAL(masking.restore(masked), text);
        BOOST_CHECK(masking.contains_secret(wallet));
    }

    const std::vector<std::string> invalid = {
        // Bech32 / Bech32m checksum, case, witness version and program length.
        "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5",
        "bc1Qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
        "bc1qW508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
        "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqh2y7hd",
        "bc1qqqqsyqcyq5rqwzqfpg9scrgwpugpzysnqslask",
        "bc1pqqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0sagmhkq",
        "bc1qqqqsyqcyq5rqwzqfpg9scrgwpuk7nx3h",
        "bc1qqqqsyqcyq5rqwzqfpg9scrgwpugpzysnzsf6edgu",
        "bc1pqqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0jqgfzyvjz2f389q02am2l",
        "bc13qqqsyqcyq5rqwzqfpg9scrgwpugpzysnlzezjf",
        "tc1qw508d6qejxtdg4y5r3zarvary0c5xw7kg3g4ty",
        // Exact length boundaries: overlong witness programs and Base58 lengths.
        "bc1zqqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0jqgfzyvjz2f389qpaxg6c",
        "bc1zqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqpu2ref",
        // Base58Check checksum, version and exact length boundaries.
        "16UwLL9Risc3QfPqBUvKofHmBQ7qtUrfS",
        "111111Gk2Yb7VgCTZ6sjfwWYwgqTprAfTgy",
        "3R2cuenjG5nFubqX9Wzuukdin2YfLYZyD1",
        "31nVrspaydBz8aMpxH9WkS2DuhgqS1fCuG1",
        "TA4gwPhsaSzZCaj2RT8dqxMRfy9S5M9V3",
        "TA4gwPhsaSzZCaj2RT8dqxMRfy9S5M9V3E1",
        "3R86qz7sgoerx1VuyhUqEZJ1YCwn8c44nw",
        "TZQHvW1AHdTS21s7SsTxL5dDJUQNqfwwzy",
        // Ethereum checksum, case policy and hex boundaries.
        "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAeD",
        "0X5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
        "0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed",
        "0x5AAEB6053F3E94C9B9A09F33669435E7EF1BEAED",
        "0x0000000000000000000000000000000000000000",
        "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAe",
        "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed0",
        "5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
        // Embedded in longer alphanumeric / base58 / hex runs.
        "x16UwLL9Risc3QfPqBUvKofHmBQ7wMtjvM",
        "16UwLL9Risc3QfPqBUvKofHmBQ7wMtjvMx",
        "_16UwLL9Risc3QfPqBUvKofHmBQ7wMtjvM_",
        "xTA4gwPhsaSzZCaj2RT8dqxMRfy9S5M9V3E",
        "TA4gwPhsaSzZCaj2RT8dqxMRfy9S5M9V3Ex",
        "_TA4gwPhsaSzZCaj2RT8dqxMRfy9S5M9V3E_",
        "xbc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
        "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4x",
        "_bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4_",
        "x0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
        "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed_",
        "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAedf",
        // Arbitrary hex and unsupported checksum-free formats.
        "0123456789abcdef0123456789abcdef01234567",
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "4Nd1mBQtrMJVYVfKf2PJy9NZUZdTAsp7D4xWLs4gDB4T",
    };
    for (const auto& text : invalid) {
        BOOST_TEST_CONTEXT(text) {
            BOOST_CHECK_EQUAL(masking.mask(text), text);
            BOOST_CHECK(!masking.contains_secret(text));
        }
    }

    const auto delimited =
        "wallets: (0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed), "
        "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4; "
        "16UwLL9Risc3QfPqBUvKofHmBQ7wMtjvM, "
        "TA4gwPhsaSzZCaj2RT8dqxMRfy9S5M9V3E!";
    const auto delimited_masked = masking.mask(delimited);
    BOOST_CHECK(delimited_masked.starts_with("wallets: (CAMO_"));
    BOOST_CHECK(delimited_masked.ends_with("!"));
    BOOST_CHECK_EQUAL(masking.restore(delimited_masked), delimited);

    const auto classified = camo::load_patterns(Json::object(), true);
    for (const auto& wallet : {wallets[2], wallets[0], wallets[7], wallets[8]}) {
        camo::Masking classify_masking(classified);
        const auto classified_wallet = classify_masking.mask(wallet);
        BOOST_CHECK(classified_wallet.starts_with("CAMO_"));
        BOOST_CHECK_EQUAL(classify_masking.counts.regex, 1u);
        BOOST_CHECK_EQUAL(classify_masking.counts.types["crypto_wallet"], 1u);
        BOOST_CHECK_EQUAL(classify_masking.restore(classified_wallet), wallet);
    }
    camo::Masking multi_classify(classified);
    const std::string multiple_wallets =
        wallets[2] + " " + wallets[0] + " " + wallets[7] + " " + wallets[8];
    const auto multiple_masked = multi_classify.mask(multiple_wallets);
    BOOST_CHECK_EQUAL(multi_classify.counts.regex, 4u);
    BOOST_CHECK_EQUAL(multi_classify.counts.types["crypto_wallet"], 4u);
    BOOST_CHECK_EQUAL(multi_classify.restore(multiple_masked), multiple_wallets);
    for (const auto& wallet : {wallets[2], wallets[0], wallets[7], wallets[8]})
        BOOST_CHECK(!multiple_masked.contains(wallet));

    camo::Masking disabled(
        camo::load_patterns(Json::parse(R"({"disabled":["crypto_wallet"]})")));
    BOOST_CHECK_EQUAL(disabled.mask(wallets[8]), wallets[8]);
    BOOST_CHECK(!disabled.contains_secret(wallets[8]));

    camo::Masking redact(
        camo::load_patterns(Json::parse(R"({"builtin_actions":{"crypto_wallet":"redact"}})")));
    BOOST_CHECK_EQUAL(redact.mask(wallets[8]), "[REDACTED]");
    BOOST_CHECK_EQUAL(redact.restore("[REDACTED]"), "[REDACTED]");

    camo::Masking blocked(
        camo::load_patterns(Json::parse(R"({"builtin_actions":{"crypto_wallet":"block"}})")));
    BOOST_CHECK_THROW(blocked.mask(wallets[8]), camo::PolicyBlocked);
    BOOST_CHECK_EQUAL(blocked.mask("ordinary text"), "ordinary text");

    camo::Masking allowed(camo::load_patterns(Json::parse(R"({
        "allowlist": {"builtin": {"crypto_wallet": ["0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"]}}
    })")));
    BOOST_CHECK_EQUAL(allowed.mask(wallets[8]), wallets[8]);
    BOOST_CHECK(!allowed.contains_secret(wallets[8]));
    const auto still_masked = allowed.mask(wallets[2]);
    BOOST_CHECK(still_masked.starts_with("CAMO_"));
    BOOST_CHECK_EQUAL(allowed.restore(still_masked), wallets[2]);

}

BOOST_AUTO_TEST_CASE(guard_and_fast_scanner_regressions) {
    camo::Masking masking(
        camo::load_patterns(Json::parse(R"({"enabled":["calendar_date"]})")));
    const auto hex_ipv6 = masking.mask("host abcd::cafe");
    BOOST_CHECK(!hex_ipv6.contains("abcd::cafe"));
    const auto dated = "DOB: 1990-01-019";
    const auto masked_date = masking.mask(dated);
    BOOST_CHECK_EQUAL(masked_date, dated);
    const auto dated_prefix = "DOB: 1990-01-01 stays masked";
    const auto masked_prefix = masking.mask(dated_prefix);
    BOOST_CHECK(masked_prefix != dated_prefix);
    BOOST_CHECK(!masked_prefix.contains("1990"));
    BOOST_CHECK(masked_prefix.starts_with("DOB: CAMO_"));
    BOOST_CHECK_EQUAL(masking.restore(masked_prefix), dated_prefix);
    BOOST_CHECK_EQUAL(masking.mask("01.01.19909"), "01.01.19909");
    BOOST_CHECK_EQUAL(masking.mask("01/01/19905"), "01/01/19905");
    BOOST_CHECK_EQUAL(masking.mask("1990-01-019"), "1990-01-019");
    BOOST_CHECK_EQUAL(masking.mask("1990/01/015"), "1990/01/015");
    for (const auto* date : {"dobis 1990-01-01", "dobwas 1990-01-01"}) {
        const auto masked = masking.mask(date);
        BOOST_CHECK(masked != date);
        BOOST_CHECK(!masked.contains("1990"));
        BOOST_CHECK_EQUAL(masking.restore(masked), date);
    }
    const auto compact_suffix = "dob 01.01.1990r.";
    const auto masked_compact = masking.mask(compact_suffix);
    BOOST_CHECK(masked_compact != compact_suffix);
    BOOST_CHECK(!masked_compact.contains("1990"));
    BOOST_CHECK(masked_compact.ends_with("r."));
    BOOST_CHECK_EQUAL(masking.restore(masked_compact), compact_suffix);
    const auto spaced_suffix = "dob 01.01.1990 r.";
    const auto masked_spaced = masking.mask(spaced_suffix);
    BOOST_CHECK(!masked_spaced.contains("1990"));
    BOOST_CHECK(masked_spaced.ends_with(" r."));
    BOOST_CHECK_EQUAL(masking.restore(masked_spaced), spaced_suffix);

    const auto disabled = camo::load_json_context(Json::parse(R"({"json_context":{"enabled":false}})"));
    const std::vector<std::string> path{"customer", "id"};
    BOOST_CHECK(disabled.match("invoice_id", path) == nullptr);
    BOOST_CHECK(disabled.match("id", path) == nullptr);

    for (const auto* value : {"526-02-50-995", "4111 1111-1111 1111", "+44 (20) 7946-0958"}) {
        const auto masked = masking.mask(value);
        BOOST_TEST_CONTEXT(value) {
            BOOST_CHECK(masked != value);
            BOOST_CHECK(!masked.contains(value));
            BOOST_CHECK_EQUAL(masking.restore(masked), value);
        }
    }
    const auto bearer_allow = camo::load_patterns(Json::parse(R"({
        "builtin_actions":{"bearer":"mask"},
        "allowlist":{"builtin":{"bearer":["51aAAB5AF28a9AacF77E9D4c6BB88D7cF21A"]}}
    })"));
    camo::Masking allowed_bearer(bearer_allow);
    const std::string allowed_bearer_text = "Bearer 51aAAB5AF28a9AacF77E9D4c6BB88D7cF21A";
    BOOST_CHECK_EQUAL(allowed_bearer.mask(allowed_bearer_text), allowed_bearer_text);
    BOOST_CHECK(!allowed_bearer.contains_secret(allowed_bearer_text));

    const auto custom = camo::load_json_context(Json::parse(R"({
        "json_context":{"additional_fields":{"identifier":{"aliases":["id"],"action":"redact"}}}
    })"));
    const auto* precedence = custom.match("id", std::vector<std::string>{"customer", "id"});
    BOOST_REQUIRE(precedence != nullptr);
    BOOST_CHECK_EQUAL(precedence->name, "identifier");
}

BOOST_AUTO_TEST_CASE(literal_matcher_dense_ids_parity) {
    const std::vector<std::string> patterns{"abcd", "bcx", "bc", "", "abcd", "xbc"};
    camo::LiteralMatcher sparse(patterns, false);
    camo::LiteralMatcher dense(patterns, true);
    const std::string text = "xabcdxbcdbcxxabcd";
    std::vector<std::tuple<std::size_t, std::size_t, std::uint32_t>> sparse_matches;
    std::vector<std::tuple<std::size_t, std::size_t, std::uint32_t>> dense_matches;
    sparse.scan_ids(text, [&](std::size_t start, std::size_t end, std::uint32_t id) {
        sparse_matches.emplace_back(start, end, id);
    });
    dense.scan_ids(text, [&](std::size_t start, std::size_t end, std::uint32_t id) {
        dense_matches.emplace_back(start, end, id);
    });
    BOOST_CHECK(sparse_matches == dense_matches);
    BOOST_CHECK(!sparse_matches.empty());

    const std::vector<std::string> binary_patterns{
        std::string("\xC3\xA9") + "clair", std::string("\xC4\x85") + "bc",
        std::string("\xFF\xFE"), "abc"
    };
    const std::string binary_text = "x" + binary_patterns[0] + binary_patterns[1] + "abc" +
                                    binary_patterns[2] + "x";
    auto collect = [&](const camo::LiteralMatcher& matcher, std::string_view text, auto&& report) {
        matcher.scan_ids(text, report);
    };
    std::vector<std::tuple<std::size_t, std::size_t, std::uint32_t>> sparse_binary, dense_binary;
    camo::LiteralMatcher binary_sparse(binary_patterns, false), binary_dense(binary_patterns, true);
    collect(binary_sparse, binary_text, [&](std::size_t s, std::size_t e, std::uint32_t id) {
        sparse_binary.emplace_back(s, e, id);
    });
    collect(binary_dense, binary_text, [&](std::size_t s, std::size_t e, std::uint32_t id) {
        dense_binary.emplace_back(s, e, id);
    });
    BOOST_CHECK(sparse_binary == dense_binary);
    BOOST_CHECK(!sparse_binary.empty());

    std::vector<std::string> large_patterns;
    for (int i = 0; i < 600; ++i) {
        int value = i;
        std::string suffix(4, 'a');
        for (int j = 0; j < 4; ++j) {
            suffix[j] = static_cast<char>('a' + value % 26);
            value /= 26;
        }
        large_patterns.push_back("k" + std::to_string(i) + suffix);
    }
    std::string large_text;
    for (const auto& pattern : large_patterns) large_text += pattern + ":";
    camo::LiteralMatcher large_sparse(large_patterns, false), large_dense(large_patterns, true);
    std::vector<std::tuple<std::size_t, std::size_t, std::uint32_t>> sparse_large, dense_large;
    collect(large_sparse, large_text, [&](std::size_t s, std::size_t e, std::uint32_t id) {
        sparse_large.emplace_back(s, e, id);
    });
    collect(large_dense, large_text, [&](std::size_t s, std::size_t e, std::uint32_t id) {
        dense_large.emplace_back(s, e, id);
    });
    BOOST_CHECK(sparse_large == dense_large);
    BOOST_CHECK_EQUAL(sparse_large.size(), large_patterns.size());
}

BOOST_AUTO_TEST_CASE(detection_overlap_resolution_is_deterministic) {
    const auto same = [](const camo::Detection& a, const camo::Detection& b) {
        return a.start == b.start && a.end == b.end && a.redact == b.redact &&
               a.block == b.block && a.group == b.group && a.confidence == b.confidence &&
               a.source == b.source && a.flag == b.flag && a.label == b.label;
    };
    std::vector<camo::Detection> input;
    input.push_back({7, 12, false, false, 1, 0.80, camo::DetectionSource::regex});
    input.push_back({5, 10, true, false, 2, 0.95, camo::DetectionSource::ner});
    input.push_back({10, 15, false, false, 3, 0.70, camo::DetectionSource::validator});
    camo::resolve_detections(input);
    BOOST_REQUIRE_EQUAL(input.size(), 1u);
    BOOST_CHECK_EQUAL(input[0].start, 5u);
    BOOST_CHECK_EQUAL(input[0].end, 15u);
    BOOST_CHECK(input[0].redact);
    BOOST_CHECK(!input[0].block);
    BOOST_CHECK_CLOSE(static_cast<double>(input[0].confidence), 0.95, 0.1);

    const std::vector<camo::Detection> tied_input{
        {0, 4, false, false, 9, 1.0, camo::DetectionSource::regex},
        {0, 4, false, false, 4, 1.0, camo::DetectionSource::validator},
        {0, 4, false, true, 7, 0.5, camo::DetectionSource::ner}
    };
    auto tied = tied_input;
    camo::resolve_detections(tied);
    BOOST_REQUIRE_EQUAL(tied.size(), 1u);
    BOOST_CHECK(tied[0].block);
    BOOST_CHECK(!tied[0].redact);
    BOOST_CHECK(tied[0].source == camo::DetectionSource::ner);
    const auto resolved_tied = tied;
    camo::resolve_detections(tied);
    BOOST_REQUIRE_EQUAL(tied.size(), resolved_tied.size());
    BOOST_CHECK(same(tied[0], resolved_tied[0]));

    std::reverse(tied.begin(), tied.end());
    camo::resolve_detections(tied);
    BOOST_REQUIRE_EQUAL(tied.size(), resolved_tied.size());
    BOOST_CHECK(same(tied[0], resolved_tied[0]));

    auto reversed_input = tied_input;
    std::reverse(reversed_input.begin(), reversed_input.end());
    camo::resolve_detections(reversed_input);
    BOOST_REQUIRE_EQUAL(reversed_input.size(), resolved_tied.size());
    BOOST_CHECK(same(reversed_input[0], resolved_tied[0]));

    // A single already-resolved span is stable and blocking wins on overlap.
    std::vector<camo::Detection> block_mask{
        {0, 5, false, false, 1, 1.0, camo::DetectionSource::regex},
        {3, 8, false, true, 2, 0.99, camo::DetectionSource::validator}
    };
    camo::resolve_detections(block_mask);
    BOOST_REQUIRE_EQUAL(block_mask.size(), 1u);
    BOOST_CHECK(block_mask[0].block);
    BOOST_CHECK_EQUAL(block_mask[0].start, 0u);
    BOOST_CHECK_EQUAL(block_mask[0].end, 8u);

    std::vector<camo::Detection> multiple{
        {8, 12, false, false, 1, 0.80f, camo::DetectionSource::regex},
        {0, 4, true, false, 2, 0.90f, camo::DetectionSource::ner},
        {2, 6, false, true, 3, 0.70f, camo::DetectionSource::validator},
        {12, 14, false, false, 4, 1.0f, camo::DetectionSource::repeated}
    };
    auto expected_multiple = multiple;
    camo::resolve_detections(expected_multiple);
    BOOST_REQUIRE_EQUAL(expected_multiple.size(), 3u);
    std::reverse(multiple.begin(), multiple.end());
    camo::resolve_detections(multiple);
    BOOST_REQUIRE_EQUAL(multiple.size(), expected_multiple.size());
    for (std::size_t i = 0; i < multiple.size(); ++i) {
        BOOST_CHECK(same(multiple[i], expected_multiple[i]));
    }
    camo::resolve_detections(multiple);
    BOOST_REQUIRE_EQUAL(multiple.size(), expected_multiple.size());
    for (std::size_t i = 0; i < multiple.size(); ++i) {
        BOOST_CHECK(same(multiple[i], expected_multiple[i]));
    }

    // Adjacent, non-overlapping spans stay separate tokens.
    std::vector<camo::Detection> adjacent{
        {0, 3, false, false, 0, 1.0, camo::DetectionSource::regex},
        {3, 6, false, false, 0, 1.0, camo::DetectionSource::regex}
    };
    camo::resolve_detections(adjacent);
    BOOST_CHECK_EQUAL(adjacent.size(), 2u);
}

BOOST_AUTO_TEST_CASE(detection_resolution_is_permutation_equivalent) {
    const auto same = [](const camo::Detection& a, const camo::Detection& b) {
        return a.start == b.start && a.end == b.end && a.redact == b.redact &&
               a.block == b.block && a.group == b.group && a.confidence == b.confidence &&
               a.source == b.source && a.flag == b.flag && a.label == b.label;
    };
    const auto check = [&](std::vector<camo::Detection> base,
                           const std::vector<camo::Detection>& expected,
                           std::string_view description) {
        auto indices = [&] {
            std::vector<std::size_t> values(base.size());
            std::iota(values.begin(), values.end(), 0);
            return values;
        }();
        do {
            std::vector<camo::Detection> input;
            input.reserve(base.size());
            for (const auto index : indices) input.push_back(base[index]);
            camo::resolve_detections(input);
            BOOST_REQUIRE_EQUAL(input.size(), expected.size());
            for (std::size_t i = 0; i < input.size(); ++i) {
                BOOST_CHECK_MESSAGE(same(input[i], expected[i]),
                    description << " permutation " << indices[0] << indices[1]
                                << " span " << i);
            }
        } while (std::next_permutation(indices.begin(), indices.end()));
    };

    std::vector<camo::Detection> actions{
        {1, 6, true, false, 5, 0.80f, camo::DetectionSource::regex, false, "a"},
        {3, 8, false, true, 2, 0.70f, camo::DetectionSource::ner, false, "b"},
        {5, 10, false, false, 1, 0.95f, camo::DetectionSource::ner, true, "c"},
        {9, 12, true, false, 3, 0.80f, camo::DetectionSource::context, false, "d"},
        {12, 14, false, false, 4, 1.0f, camo::DetectionSource::repeated, false, "e"},
        {13, 13, false, false, 0, 1.0f, camo::DetectionSource::regex, false, "ignored"}
    };
    // Verify all permutations normalize to the same merged output.
    check(std::move(actions), {
        {1, 12, true, true, 2, 0.95f, camo::DetectionSource::ner, false, "b"},
        {12, 14, false, false, 4, 1.0f, camo::DetectionSource::repeated, false, "e"}
    }, "action merge");

    check({
        {0, 4, false, false, 7, 0.90f, camo::DetectionSource::regex, false, "g7"},
        {0, 4, false, false, 3, 0.90f, camo::DetectionSource::regex, false, "g3"},
        {0, 4, false, false, 0, 0.99f, camo::DetectionSource::ner, false, "n"},
        {0, 4, false, false, 0, 0.99f, camo::DetectionSource::ner, true, "nf"},
        {0, 4, false, false, 5, 0.90f, camo::DetectionSource::validator, false, "v"}
    }, {
        {0, 4, false, false, 0, 0.99f, camo::DetectionSource::ner, false, "n"}
    }, "ranking precedence");

    check({
        {2, 5, false, false, 6, 1.0f, camo::DetectionSource::regex, true, "f1"},
        {2, 5, false, false, 6, 1.0f, camo::DetectionSource::regex, false, "f2"}
    }, {
        {2, 5, false, false, 6, 1.0f, camo::DetectionSource::regex, false, "f2"}
    }, "flag precedence");
}

BOOST_AUTO_TEST_CASE(continuation_context_rejects_near_zero_probability) {
    ::camoai::detail::ContinuationContext context;
    BOOST_CHECK(context.accept("B-LOC", .95, .9, .15, true, true));
    BOOST_CHECK(!context.accept("I-LOC", .01, .9, 1.0, true, true));
    BOOST_CHECK(context.accept("B-LOC", .95, .9, 1.0, true, true));
    BOOST_CHECK(!context.accept("I-LOC", .44, .9, 1.0, true, true));
    BOOST_CHECK(context.accept("B-LOC", .95, .9, 1.0, true, true));
    BOOST_CHECK(context.accept("I-LOC", .45, .9, 1.0, true, true));
}

BOOST_AUTO_TEST_CASE(continuation_context_edge_cases) {
    using Context = ::camoai::detail::ContinuationContext;
    {
        Context context;
        BOOST_CHECK(!context.accept("B-LOC", .95, .9, .15, false, true));
        BOOST_CHECK(!context.accept("I-LOC", .8, .9, .15, true, true));
        BOOST_CHECK(!context.accept("I-LOC", .89, .9, .15, true, true));
        BOOST_CHECK(context.accept("I-LOC", .9, .9, .15, true, true));
    }
    {
        Context context;
        context.accept("B-LOC", .95, .9, .15, true, false);
        BOOST_CHECK(!context.accept("I-LOC", .8, .9, .15, true, true));
    }
    {
        Context context;
        BOOST_CHECK(!context.accept("I-LOC", .8, .9, .15, true, true));
        BOOST_CHECK(!context.accept("E-LOC", .8, .9, .15, true, true));
        BOOST_CHECK(context.accept("B-LOC", .95, .9, .15, true, true));
        BOOST_CHECK(context.accept("E-LOC", .8, .9, .15, true, true));
        BOOST_CHECK(!context.accept("I-LOC", .8, .9, .15, true, true));
        BOOST_CHECK(context.accept("B-LOC", .95, .9, .15, true, true));
        BOOST_CHECK(context.accept("E-LOC", .95, .9, .15, true, true));
        BOOST_CHECK(!context.accept("I-LOC", .8, .9, .15, true, true));
    }
    {
        Context context;
        BOOST_CHECK(context.accept("B-LOC", .95, .9, .15, true, true));
        BOOST_CHECK(context.accept("E-LOC", .8, .9, .15, true, true));
        BOOST_CHECK(!context.accept("I-LOC", .8, .9, .15, true, true));
        BOOST_CHECK(context.accept("B-LOC", .95, .9, .15, true, true));
        BOOST_CHECK(context.accept("I-LOC", .8, .9, .15, true, true));
        BOOST_CHECK(!context.accept("I-LOC", .8, .9, .15, true, true));
    }
    {
        Context context;
        BOOST_CHECK(context.accept("B-LOC", .95, .9, .15, true, true));
        BOOST_CHECK(context.accept("B-ORG", .95, .9, .15, true, true));
        BOOST_CHECK(!context.accept("I-LOC", .8, .9, .15, true, true));
        BOOST_CHECK(context.accept("B-ORG", .95, .9, .15, true, true));
        BOOST_CHECK(context.accept("I-ORG", .8, .9, .15, true, true));
        BOOST_CHECK(context.accept("B-LOC", .95, .9, .15, true, true));
        BOOST_CHECK(context.accept("O", .95, .9, .15, true, true));
        BOOST_CHECK(!context.accept("I-LOC", .8, .9, .15, true, true));
    }
    {
        Context context;
        BOOST_CHECK(!context.accept("B-LOC", std::numeric_limits<double>::quiet_NaN(),
            .9, .15, true, true));
        BOOST_CHECK(!context.accept("I-LOC", .8, .9, .15, true, true));
        BOOST_CHECK(!context.accept("B-LOC", std::numeric_limits<double>::infinity(),
            .9, .15, true, true));
        BOOST_CHECK(!context.accept("I-LOC", .8, .9, .15, true, true));
        BOOST_CHECK(!context.accept("B-LOC", -std::numeric_limits<double>::infinity(),
            .9, .15, true, true));
    }
}

BOOST_AUTO_TEST_CASE(shadow_has_detection_counts_would_actions) {
    camo::Masking masking(camo::load_patterns(Json::parse(R"({
        "patterns": {"contact": {"literal": "person@example.org"},
                     "deny": {"literal": "DENY-ME", "action": "block"}}
    })")));
    masking.set_shadow(true);
    BOOST_CHECK(masking.has_detection("contact person@example.org"));
    BOOST_CHECK_EQUAL(masking.counts.would_redacted, 1u);
    BOOST_CHECK_EQUAL(masking.counts.would_blocked, 0u);
    BOOST_CHECK_EQUAL(masking.counts.redacted, 0u);
    BOOST_CHECK(masking.has_detection("DENY-ME"));
    BOOST_CHECK_EQUAL(masking.counts.would_blocked, 1u);
    BOOST_CHECK_EQUAL(masking.counts.would_redacted, 1u);
    BOOST_CHECK(!masking.has_detection("plain text"));
    BOOST_CHECK_EQUAL(masking.counts.would_redacted, 1u);
    BOOST_CHECK_EQUAL(masking.counts.would_blocked, 1u);
}

BOOST_AUTO_TEST_CASE(validator_digit_parsing_is_overflow_safe) {
    const std::string huge(500, '9');
    BOOST_CHECK_EQUAL(camo::detail::parse_digits("42"), 42);
    BOOST_CHECK_EQUAL(camo::detail::parse_digits("2147483647"), 2147483647);
    BOOST_CHECK_EQUAL(camo::detail::parse_digits("2147483648"), -1);
    BOOST_CHECK_EQUAL(camo::detail::parse_digits(huge), -1);
    BOOST_CHECK_EQUAL(camo::detail::parse_digits("12a"), -1);
    const auto trailing = std::string("31.12.") + huge;
    BOOST_CHECK(!camo::detail::validate_calendar_date(trailing, 0, trailing.size()));
    const auto leading = huge + ".12.2020";
    BOOST_CHECK(!camo::detail::validate_calendar_date(leading, 0, leading.size()));
}

BOOST_AUTO_TEST_CASE(calendar_date_rejects_future_and_token_fragments) {
    camo::Masking masking(
        camo::load_patterns(Json::parse(R"({"enabled":["calendar_date"]})")));
    const auto future_day = std::chrono::sys_days{
        std::chrono::floor<std::chrono::days>(std::chrono::system_clock::now())} + std::chrono::days{2};
    const std::chrono::year_month_day date{future_day};
    auto pad = [](int value) {
        return std::string(value < 10 ? "0" : "") + std::to_string(value);
    };
    const auto future = std::to_string(static_cast<int>(date.year())) + "-" +
        pad(static_cast<int>(static_cast<unsigned>(date.month()))) + "-" +
        pad(static_cast<int>(static_cast<unsigned>(date.day())));
    const auto future_text = "DOB: " + future + " stays untouched.";
    BOOST_CHECK_EQUAL(masking.mask(future_text), future_text);
    const auto far_future_text = "DOB: 2999-01-01 stays untouched.";
    BOOST_CHECK_EQUAL(masking.mask(far_future_text), far_future_text);
    const auto valid_text = "DOB: 1990-01-01 is masked.";
    BOOST_CHECK(masking.mask(valid_text) != valid_text);
    BOOST_CHECK_EQUAL(masking.mask("v1.2.2024"), "v1.2.2024");
    BOOST_CHECK_EQUAL(masking.mask("1999-01-01abc"), "1999-01-01abc");
    BOOST_CHECK_EQUAL(masking.mask("1990-01-019"), "1990-01-019");
    BOOST_CHECK_EQUAL(masking.mask("31.12.19909"), "31.12.19909");
    BOOST_CHECK_EQUAL(masking.mask("_1990-01-01"), "_1990-01-01");
    BOOST_CHECK_EQUAL(masking.mask("1990-01-01_"), "1990-01-01_");
    BOOST_CHECK_EQUAL(masking.mask("11990-01-01"), "11990-01-01");
    const auto suffixed = masking.mask("dob 01.01.1990r.");
    BOOST_CHECK(suffixed != "dob 01.01.1990r.");
    BOOST_CHECK(suffixed.ends_with("r."));

    // Scanner must stay linear on long digit runs rather than rescanning suffixes.
    auto elapsed_ms = [&](std::size_t digits) {
        const auto input = "1990-01-01 " + std::string(digits, '7');
        const auto begin = std::chrono::steady_clock::now();
        (void)masking.mask(input);
        return std::chrono::duration<double, std::milli>(
            std::chrono::steady_clock::now() - begin).count();
    };
    const auto small_ms = elapsed_ms(40'000);
    const auto large_ms = elapsed_ms(160'000);
    BOOST_CHECK_LT(large_ms, 1000.0);
    BOOST_CHECK_LT(large_ms, std::max(small_ms * 8.0, 50.0));
}

BOOST_AUTO_TEST_CASE(ner_extend_span_respects_digit_boundaries) {
    const std::string suffixed = "Kowalski123";
    camo::Detection trailing_digits{0, 8};
    camo::detail::extend_span(suffixed, trailing_digits);
    BOOST_CHECK_EQUAL(trailing_digits.start, 0u);
    BOOST_CHECK_EQUAL(trailing_digits.end, 8u);

    const std::string prefixed = "123Kowalski";
    camo::Detection leading_digits{3, 8};
    camo::detail::extend_span(prefixed, leading_digits);
    BOOST_CHECK_EQUAL(leading_digits.start, 3u);
    BOOST_CHECK_EQUAL(leading_digits.end, 11u);

    const std::string digits = "12345";
    camo::Detection partial_digits{0, 3};
    camo::detail::extend_span(digits, partial_digits);
    BOOST_CHECK_EQUAL(partial_digits.start, 0u);
    BOOST_CHECK_EQUAL(partial_digits.end, 5u);

    const std::string word = "Kowalski";
    camo::Detection partial_word{2, 5};
    camo::detail::extend_span(word, partial_word);
    BOOST_CHECK_EQUAL(partial_word.start, 0u);
    BOOST_CHECK_EQUAL(partial_word.end, 8u);

    const std::string decomposed = "e\xCC\x81\xCC\x82";
    camo::Detection inner_mark{3, 5};
    camo::detail::extend_span(decomposed, inner_mark);
    BOOST_CHECK_EQUAL(inner_mark.start, 0u);
    BOOST_CHECK_EQUAL(inner_mark.end, 5u);
}

BOOST_AUTO_TEST_CASE(window_cache_accounts_container_overhead) {
    camo::detail::WindowCache cache(8, 500);
    const std::string first(64, 'a');
    const std::string second(64, 'b');
    cache.store(first, {});
    cache.store(second, {});
    std::vector<camo::detail::WindowToken> tokens;
    BOOST_CHECK(!cache.find(first, tokens));
    BOOST_CHECK(cache.find(second, tokens));

    camo::detail::WindowCache lru(2, 1024 * 1024);
    const camo::detail::WindowToken token{1, 5, 2, true, 0.9, 0.1f};
    lru.store("a", {token});
    lru.store("b", {token});
    BOOST_CHECK(lru.find("a", tokens));
    BOOST_CHECK_EQUAL(tokens.size(), 1u);
    BOOST_CHECK_EQUAL(tokens.front().start, 1u);
    lru.store("c", {token});
    BOOST_CHECK(!lru.find("b", tokens));
    BOOST_CHECK(lru.find("a", tokens));
    BOOST_CHECK(lru.find("c", tokens));

    lru.store("a", {});
    BOOST_CHECK(lru.find("a", tokens));
    BOOST_CHECK_EQUAL(tokens.size(), 1u);
    lru.store("d", {token});
    BOOST_CHECK(!lru.find("c", tokens));
    BOOST_CHECK(lru.find("a", tokens));
    BOOST_CHECK(lru.find("d", tokens));

    camo::detail::WindowCache bounded(2, 500);
    bounded.store("keep", {});
    bounded.store(std::string(1024, 'x'), {});
    BOOST_CHECK(bounded.find("keep", tokens));
    BOOST_CHECK(!bounded.find(std::string(1024, 'x'), tokens));

    camo::detail::WindowCache zero_entries(0, 1024 * 1024);
    zero_entries.store("a", {});
    BOOST_CHECK(!zero_entries.find("a", tokens));

    camo::detail::WindowCache zero_bytes(8, 0);
    zero_bytes.store("a", {});
    BOOST_CHECK(!zero_bytes.find("a", tokens));
}

BOOST_AUTO_TEST_CASE(uuid_cookie_pair_masking) {
    camo::Masking masking;
    auto token_count = [](const std::string& text) {
        std::size_t count = 0;
        for (auto position = text.find("CAMO_"); position != std::string::npos;
             position = text.find("CAMO_", position + 5)) ++count;
        return count;
    };
    for (const auto& [text, value] : std::vector<std::pair<std::string, std::string>>{
             {"550e8400-e29b-41d4-a716-446655440000", "550e8400-e29b-41d4-a716-446655440000"},
             {"550E8400-E29B-41D4-A716-446655440000", "550E8400-E29B-41D4-A716-446655440000"},
             {"id=6f1d9c84-2a6e-4d31-9f0a-2b6c8d4e1f00; done", "6f1d9c84-2a6e-4d31-9f0a-2b6c8d4e1f00"}}) {
        const auto masked = masking.mask(text);
        BOOST_TEST_CONTEXT(text) {
            BOOST_CHECK_EQUAL(token_count(masked), 1u);
            BOOST_CHECK(!masked.contains(value));
            BOOST_CHECK_EQUAL(masking.restore(masked), text);
        }
    }
    for (const std::string text : {
             "00000000-0000-0000-0000-000000000000",
             "550e8400-e29b-91d4-a716-446655440000",
             "550e8400-e29b-41d4-0716-446655440000",
             "x550e8400-e29b-41d4-a716-446655440000",
             "-550e8400-e29b-41d4-a716-446655440000",
             "550e8400-e29b-41d4-a716-446655440000-dead"}) {
        BOOST_TEST_CONTEXT(text) {
            BOOST_CHECK_EQUAL(masking.mask(text), text);
        }
    }

    for (const auto& [text, value, attributes] : std::vector<std::tuple<
             std::string, std::string, std::vector<std::string>>>{
             {"sessionid=abc123; Path=/; HttpOnly", "abc123", {"Path=/", "HttpOnly"}},
             {"XSRF-TOKEN=tokval; Path=/", "tokval", {"Path=/"}},
             {"connect.sid=s%3A123; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Secure", "s%3A123",
              {"Expires=Wed, 21 Oct 2026 07:28:00 GMT", "Secure"}},
             {"JSESSIONID=ABC123; HttpOnly", "ABC123", {"HttpOnly"}},
             {"_session_id=abc; Max-Age=3600", "abc", {"Max-Age=3600"}},
             {"PHPSESSID=xyz; Path=/", "xyz", {"Path=/"}}}) {
        const auto masked = masking.mask(text);
        BOOST_TEST_CONTEXT(text) {
            BOOST_CHECK_EQUAL(token_count(masked), 1u);
            BOOST_CHECK(!masked.contains(value));
            for (const auto& attribute : attributes) BOOST_CHECK(masked.contains(attribute));
            BOOST_CHECK_EQUAL(masking.restore(masked), text);
        }
    }
    for (const std::string text : {
             "Set-Cookie: auth_token=xyz789; Domain=example.com; SameSite=Lax",
             "Cookie: sessionid=abc123; token=xyz789; prefs=dark"}) {
        const auto masked = masking.mask(text);
        BOOST_TEST_CONTEXT(text) {
            BOOST_CHECK_EQUAL(masked, "[REDACTED]");
            BOOST_CHECK_EQUAL(token_count(masked), 0u);
            BOOST_CHECK(!masked.contains("abc123"));
            BOOST_CHECK(!masked.contains("xyz789"));
            BOOST_CHECK_EQUAL(masking.restore(masked), masked);
        }
    }
    const std::string mixed =
        "id=550e8400-e29b-41d4-a716-446655440000 sessionid=abc123; Path=/; HttpOnly";
    const auto masked_mixed = masking.mask(mixed);
    BOOST_CHECK_EQUAL(token_count(masked_mixed), 2u);
    BOOST_CHECK(!masked_mixed.contains("550e8400-e29b-41d4-a716-446655440000"));
    BOOST_CHECK(!masked_mixed.contains("abc123"));
    BOOST_CHECK(masked_mixed.contains("Path=/"));
    BOOST_CHECK(masked_mixed.contains("HttpOnly"));
    BOOST_CHECK_EQUAL(masking.restore(masked_mixed), mixed);
    for (const std::string text : {
             "username=alice; Path=/",
             "president=yes; Path=/",
             "order_id=123; Expires=Wed",
             "sessionid=abc123; prefs=dark",
             "token=abc123; custom=value"}) {
        BOOST_TEST_CONTEXT(text) {
            BOOST_CHECK_EQUAL(masking.mask(text), text);
        }
    }
}
