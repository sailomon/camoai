// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "api/protocol.hpp"
#include "api/mcp.hpp"

#include <boost/test/unit_test.hpp>
#include <algorithm>
#include <cstdint>
#include <fstream>
#include <stdexcept>
#include <tuple>
#include <vector>

using camo::Json;

#ifdef CAMOAI_TEST_TESSERACT
namespace {

std::string base64_encode(std::string_view input) {
    static constexpr std::string_view alphabet =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string output;
    output.reserve((input.size() + 2) / 3 * 4);
    for (std::size_t i = 0; i < input.size(); i += 3) {
        const unsigned a = static_cast<unsigned char>(input[i]);
        const unsigned b = i + 1 < input.size() ? static_cast<unsigned char>(input[i + 1]) : 0;
        const unsigned c = i + 2 < input.size() ? static_cast<unsigned char>(input[i + 2]) : 0;
        output.push_back(alphabet[a >> 2]);
        output.push_back(alphabet[((a & 3) << 4) | (b >> 4)]);
        output.push_back(i + 1 < input.size() ? alphabet[((b & 15) << 2) | (c >> 6)] : '=');
        output.push_back(i + 2 < input.size() ? alphabet[c & 63] : '=');
    }
    return output;
}

std::string ocr_fixture_data_url(std::string_view name) {
    std::ifstream file(std::string(CAMOAI_TEST_FIXTURES_DIR) + "/" + std::string(name),
                       std::ios::binary);
    BOOST_REQUIRE_MESSAGE(file, "missing OCR fixture: " + std::string(name));
    const std::string bytes((std::istreambuf_iterator<char>(file)),
                            std::istreambuf_iterator<char>());
    BOOST_REQUIRE(!bytes.empty());
    return "data:image/jpeg;base64," + base64_encode(bytes);
}

} // namespace
#endif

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

    // Reject mode inspects sibling text before returning unsupported.
    auto rejected = request();
    camo::DetectionPolicy reject_policy{camo::default_patterns()};
    reject_policy.privacy.media = camo::PrivacySettings::Media::reject;
    camo::Masking reject_masking(reject_policy);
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
    camo::Masking native_reject(reject_policy);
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

BOOST_AUTO_TEST_CASE(multimodal_inspect_passes_and_redacts_text_media) {
    // Default inspect mode passes benign media-only and mixed requests.
    Json benign = camo::parse_json(R"({
        "model":"mock",
        "messages":[{"role":"user","content":[
            {"type":"image_url","image_url":{"url":"https://example.com/public.png","detail":"low"}}
        ]}]
    })");
    camo::Masking masking;
    BOOST_CHECK(!camo::mask_request(benign, masking));
    BOOST_CHECK(benign.dump().find("https://example.com/public.png") != std::string::npos);

    Json mixed = camo::parse_json(R"({
        "model":"mock",
        "messages":[{"role":"user","content":[
            {"type":"text","text":"Contact alice@example.org"},
            {"type":"image_url","image_url":{"url":"https://example.com/scan.png"}}
        ]}]
    })");
    BOOST_CHECK(!camo::mask_request(mixed, masking));
    BOOST_CHECK(mixed.dump().find("alice@example.org") == std::string::npos);
    BOOST_CHECK(mixed.dump().find("image_url") != std::string::npos);

    // Text payloads in data URLs and metadata are physically redacted in place.
    Json redacted = camo::parse_json(R"({
        "model":"mock",
        "messages":[{"role":"user","content":[
            {"type":"image_url","image_url":{"url":"data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciPjx0ZXh0PmFsaWNlQGV4YW1wbGUub3JnPC90ZXh0Pjwvc3ZnPg=="}},
            {"type":"input_file","filename":"alice@example.org.txt","file_data":"data:text/plain;base64,Q29udGFjdCBhbGljZUBleGFtcGxlLm9yZw=="}
        ]}]
    })");
    BOOST_CHECK(!camo::mask_request(redacted, masking));
    const auto redacted_dump = redacted.dump();
    BOOST_CHECK(redacted_dump.find("alice@example.org") == std::string::npos);
    BOOST_CHECK(redacted_dump.find("PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciPjx0ZXh0PmFsaWNl") == std::string::npos);
    BOOST_CHECK(redacted_dump.find("PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciPjx0ZXh0PltSRURBQ1RFRF08L3RleHQ+PC9zdmc+") != std::string::npos);
    BOOST_CHECK(redacted_dump.find("Q29udGFjdCBhbGljZUBleGFtcGxlLm9yZw==") == std::string::npos);
    BOOST_CHECK(redacted_dump.find("Q29udGFjdCBbUkVEQUNURURd") != std::string::npos);
    BOOST_CHECK(redacted_dump.find("\"filename\":\"[REDACTED]\"") != std::string::npos);

    // Sensitive binary attachments are removed when bytes cannot be rewritten.
    auto pdf = camo::parse_json(R"({
        "model":"mock",
        "messages":[{"role":"user","content":[
            {"type":"text","text":"summarize"},
            {"type":"input_file","filename":"report.pdf","file_data":"data:application/pdf;base64,JVBERi0xLjQKMSAwIG9iago8PCAvRmlsdGVyIC9GbGF0ZURlY29kZSA+PgpzdHJlYW0KeJxzClHQSMzJTE51SK1IzC3ISdXLL0rXVAjJUnANAQCHvQk/CmVuZHN0cmVhbQplbmRvYmoKJSVFT0YK"}
        ]}]
    })");
    BOOST_CHECK(!camo::mask_request(pdf, masking));
    BOOST_CHECK(pdf.dump().find("report.pdf") == std::string::npos);
    BOOST_CHECK(pdf.dump().find("summarize") != std::string::npos);

    auto office = camo::parse_json(R"({
        "model":"mock",
        "messages":[{"role":"user","content":[
            {"type":"input_file","filename":"contract.docx","file_data":"data:application/vnd.openxmlformats-officedocument.wordprocessingml.document;base64,UEsDBBQAAAAIANq4ll2tPf+6MwAAAD0AAAARAAAAd29yZC9kb2N1bWVudC54bWyzKbdKyU8uzU3NK7GzKbcqsXPOzytJTC5RSMzJTE51SK1IzC3ISdXLL0q30QdJg0i4BgBQSwECFAMUAAAACADauJZdrT3/ujMAAAA9AAAAEQAAAAAAAAAAAAAAgAEAAAAAd29yZC9kb2N1bWVudC54bWxQSwUGAAAAAAEAAQA/AAAAYgAAAAAA"}
        ]}]
    })");
    BOOST_CHECK_THROW(camo::mask_request(office, masking), std::invalid_argument);

    Json benign_pdf = camo::parse_json(R"({
        "model":"mock",
        "messages":[{"role":"user","content":[
            {"type":"text","text":"summarize"},
            {"type":"input_file","filename":"blank.pdf","file_data":"data:application/pdf;base64,JVBERi0xLjQKMSAwIG9iago8PD4+CnN0cmVhbQpCVCAoUHVibGljKSBUaiBFVAplbmRzdHJlYW0KZW5kb2JqCiUlRU9GCg=="}
        ]}]
    })");
    BOOST_CHECK(!camo::mask_request(benign_pdf, masking));
    BOOST_CHECK(benign_pdf.dump().find("blank.pdf") != std::string::npos);

    // Malformed or unreadable base64 data fails closed instead of forwarding.
    Json malformed = camo::parse_json(R"({
        "model":"mock",
        "messages":[{"role":"user","content":[
            {"type":"text","text":"keep"},
            {"type":"image_url","image_url":{"url":"data:image/png;base64,not-base64!!"}}
        ]}]
    })");
    BOOST_CHECK(!camo::mask_request(malformed, masking));
    BOOST_CHECK(malformed.dump().find("not-base64") == std::string::npos);

    // Unsupported binary containers and malformed encrypted/filtered PDFs fail closed.
    for (const auto* url : {
             "data:application/octet-stream;base64,AAECAwQFBgcICQoLDA0ODw==",
             "data:image/png;base64,AAAA=",
             "data:application/pdf;base64,JVBERi0xLjQKMSAwIG9iago8PCAvRW5jcnlwdCAxIDAgUiA+PgpzdHJlYW0KZW5kc3RyZWFtCmVuZG9iagolJUVPRgo=",
             "data:application/pdf;base64,JVBERi0xLjQKMSAwIG9iago8PCAvRmlsdGVyIC9BU0NJSTg1RGVjb2RlID4+CnN0cmVhbQphYmNhYmNhYmNhYmMKZW5kc3RyZWFtCmVuZG9iagolJUVPRgo="}) {
        Json blocked_media = camo::parse_json(std::string(
            R"({"model":"mock","messages":[{"role":"user","content":[)"
            R"({"type":"text","text":"keep"},{"type":"image_url","image_url":{"url":")") +
            url + R"("}}]}]})");
        BOOST_CHECK(!camo::mask_request(blocked_media, masking));
        BOOST_CHECK(blocked_media.dump().find("\"image_url\"") == std::string::npos);
        BOOST_CHECK(blocked_media.dump().find("keep") != std::string::npos);
    }

    // Percent-encoded sensitive URLs cannot pass through as opaque remote media.
    Json encoded_url = camo::parse_json(R"({
        "model":"mock",
        "messages":[{"role":"user","content":[
            {"type":"text","text":"keep"},
            {"type":"image_url","image_url":{"url":"https://example.com/%61lice%40example.org.png"}}
        ]}]
    })");
    BOOST_CHECK(!camo::mask_request(encoded_url, masking));
    BOOST_CHECK(encoded_url.dump().find("image_url") == std::string::npos);

    // A policy block inside media content still wins over inspect pass-through.
    const auto deny = camo::load_patterns(Json{{"patterns", {{"deny", {{"literal", "DENYMEDIA"}, {"action", "block"}}}}}});
    camo::Masking deny_masking(deny);
    Json media_block = camo::parse_json(R"({
        "model":"mock",
        "messages":[{"role":"user","content":[
            {"type":"image_url","image_url":{"url":"https://example.com/DENYMEDIA.png"}}
        ]}]
    })");
    BOOST_CHECK_THROW(camo::mask_request(media_block, deny_masking), camo::PolicyBlocked);

    const auto deny_pdf_policy = camo::load_patterns(Json{
        {"patterns", {{"deny_pdf", {{"literal", "DENYPDF"}, {"action", "block"}}}}}});
    camo::Masking deny_pdf_masking(deny_pdf_policy);
    Json pdf_block = camo::parse_json(R"({
        "model":"mock",
        "messages":[{"role":"user","content":[
            {"type":"text","text":"summarize"},
            {"type":"input_file","filename":"deny.pdf","file_data":"data:application/pdf;base64,JVBERi0xLjQKMSAwIG9iago8PCAvRmlsdGVyIC9GbGF0ZURlY29kZSA+PgpzdHJlYW0KeJxzClHQcHH1iwxwcVNIzs8rSUwu0VQIyVJwDQEAZLEHtQplbmRzdHJlYW0KZW5kb2JqCiUlRU9GCg=="}
        ]}]
    })");
    BOOST_CHECK_THROW(camo::mask_request(pdf_block, deny_pdf_masking), camo::PolicyBlocked);
}

BOOST_AUTO_TEST_CASE(multimodal_ocr_and_mcp_media_inspection) {
    // Optional OCR detects rendered text; sensitive OCR output removes raster media.
    camo::DetectionPolicy ocr_policy{camo::default_patterns()};
    ocr_policy.privacy.ocr_command = {"/bin/echo", "alice@example.org"};
    ocr_policy.privacy.ocr_timeout_ms = 2000;
    camo::Masking ocr_masking(ocr_policy);
    Json raster = camo::parse_json(R"({
        "model":"mock",
        "messages":[{"role":"user","content":[
            {"type":"text","text":"describe"},
            {"type":"image_url","image_url":{"url":"data:image/png;base64,iVBORw0KGgo="}}
        ]}]
    })");
    BOOST_CHECK(!camo::mask_request(raster, ocr_masking));
    BOOST_CHECK(raster.dump().find("image_url") == std::string::npos);
    BOOST_CHECK(raster.dump().find("describe") != std::string::npos);

    camo::DetectionPolicy benign_ocr_policy{camo::default_patterns()};
    benign_ocr_policy.privacy.ocr_command = {"/bin/echo", "approved scan"};
    benign_ocr_policy.privacy.ocr_timeout_ms = 2000;
    camo::Masking benign_ocr_masking(benign_ocr_policy);
    Json raster_keep = camo::parse_json(R"({
        "model":"mock",
        "messages":[{"role":"user","content":[
            {"type":"image_url","image_url":{"url":"data:image/png;base64,iVBORw0KGgo="}}
        ]}]
    })");
    BOOST_CHECK(!camo::mask_request(raster_keep, benign_ocr_masking));
    BOOST_CHECK(raster_keep.dump().find("image_url") != std::string::npos);

    // OCR stdout above the configured cap removes the media fail-closed.
    camo::DetectionPolicy limited_ocr_policy{camo::default_patterns()};
    limited_ocr_policy.privacy.ocr_command = {"/bin/echo", "approved scan"};
    limited_ocr_policy.privacy.ocr_timeout_ms = 2000;
    limited_ocr_policy.privacy.ocr_max_output_bytes = 4;
    camo::Masking limited_ocr_masking(limited_ocr_policy);
    Json raster_limited = camo::parse_json(R"({
        "model":"mock",
        "messages":[{"role":"user","content":[
            {"type":"text","text":"describe"},
            {"type":"image_url","image_url":{"url":"data:image/png;base64,iVBORw0KGgo="}}
        ]}]
    })");
    BOOST_CHECK(!camo::mask_request(raster_limited, limited_ocr_masking));
    BOOST_CHECK(raster_limited.dump().find("image_url") == std::string::npos);
    BOOST_CHECK(raster_limited.dump().find("describe") != std::string::npos);

    // OCR failures fail closed by removing the unverified media.
    camo::DetectionPolicy failing_ocr_policy{camo::default_patterns()};
    failing_ocr_policy.privacy.ocr_command = {"/usr/bin/false", "{input}"};
    failing_ocr_policy.privacy.ocr_timeout_ms = 500;
    camo::Masking failing_ocr_masking(failing_ocr_policy);
    Json raster_fail = camo::parse_json(R"({
        "model":"mock",
        "messages":[{"role":"user","content":[
            {"type":"text","text":"describe"},
            {"type":"image_url","image_url":{"url":"data:image/png;base64,iVBORw0KGgo="}}
        ]}]
    })");
    BOOST_CHECK(!camo::mask_request(raster_fail, failing_ocr_masking));
    BOOST_CHECK(raster_fail.dump().find("image_url") == std::string::npos);

    // MCP text blob payloads are physically redacted before forwarding.
    camo::Masking mcp_masking;
    Json mcp_result = camo::parse_json(R"({
        "jsonrpc":"2.0","id":1,"result":{"content":[
            {"type":"image","mimeType":"text/plain","data":"Q29udGFjdCBhbGljZUBleGFtcGxlLm9yZw=="}
        ]}
    })");
    camo::protect_mcp_result(mcp_result, mcp_masking, Json(1));
    const auto mcp_dump = mcp_result.dump();
    BOOST_CHECK(mcp_dump.find("Q29udGFjdCBhbGljZUBleGFtcGxlLm9yZw==") == std::string::npos);
    BOOST_CHECK(mcp_result.at("result").at("content").at(0).at("data") == "Q29udGFjdCBbUkVEQUNURURd");

    // Native Gemini inline text media redacts the decoded payload, including UTF-16/XML paths.
    Json gemini_inspect = camo::parse_json(R"({
        "contents":[{"role":"user","parts":[
            {"text":"summarize"},
            {"inlineData":{"mimeType":"text/plain","data":"Q29udGFjdCBhbGljZUBleGFtcGxlLm9yZw=="}}
        ]}]
    })");
    BOOST_CHECK(!camo::mask_native(gemini_inspect, mcp_masking, camo::Api::gemini));
    BOOST_CHECK(gemini_inspect.at("contents").at(0).at("parts").at(1).at("inlineData").at("data") ==
                "Q29udGFjdCBbUkVEQUNURURd");
    BOOST_CHECK(gemini_inspect.dump().find("alice@example.org") == std::string::npos);
    BOOST_CHECK(gemini_inspect.dump().find("CAMO_") == std::string::npos);
}

BOOST_AUTO_TEST_CASE(autoreview_round1_media_inspection_boundaries) {
    const auto encode = [](std::string_view input) {
        static constexpr std::string_view alphabet =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        std::string output;
        output.reserve((input.size() + 2) / 3 * 4);
        for (std::size_t i = 0; i < input.size(); i += 3) {
            const unsigned a = static_cast<unsigned char>(input[i]);
            const unsigned b = i + 1 < input.size() ? static_cast<unsigned char>(input[i + 1]) : 0;
            const unsigned c = i + 2 < input.size() ? static_cast<unsigned char>(input[i + 2]) : 0;
            output.push_back(alphabet[a >> 2]);
            output.push_back(alphabet[((a & 3) << 4) | (b >> 4)]);
            output.push_back(i + 1 < input.size() ? alphabet[((b & 15) << 2) | (c >> 6)] : '=');
            output.push_back(i + 2 < input.size() ? alphabet[c & 63] : '=');
        }
        return output;
    };
    const auto image_request = [](const std::string& url) {
        Json request = camo::parse_json(R"({
            "model":"mock",
            "messages":[{"role":"user","content":[
                {"type":"text","text":"keep"},
                {"type":"image_url","image_url":{"url":""}}
            ]}]
        })");
        request.at("messages").at(0).at("content").at(1).at("image_url").at("url") = url;
        return request;
    };
    const auto raster = [](std::string_view tail) {
        std::string bytes("\x89PNG\r\n\x1a\n", 8);
        bytes.push_back('\0');
        bytes.append(tail);
        return bytes;
    };
    const auto raster_url = [&](std::string_view tail) {
        return std::string("data:image/png;base64,") + encode(raster(tail));
    };

    // Short configured patterns in opaque binary runs are detected rather than
    // ignored by a hard-coded minimum run length.
    const auto tiny_patterns = camo::load_patterns(Json{
        {"patterns", {{"tiny", {{"literal", "XY"}, {"action", "redact"}}}}}});
    camo::Masking tiny_masking(tiny_patterns);
    Json tiny_hit = image_request(raster_url("XY"));
    BOOST_CHECK(!camo::mask_request(tiny_hit, tiny_masking));
    BOOST_CHECK(tiny_hit.dump().find("image_url") == std::string::npos);
    Json tiny_clean = image_request(raster_url("AB"));
    BOOST_CHECK(!camo::mask_request(tiny_clean, tiny_masking));
    BOOST_CHECK(tiny_clean.dump().find("image_url") != std::string::npos);

    // A match whose replacement equals the matched text still counts as a
    // detection when probing opaque payloads.
    const auto marker_patterns = camo::load_patterns(Json{
        {"patterns", {{"marker", {{"literal", "[REDACTED]"}, {"action", "redact"}}}}}});
    camo::Masking marker_masking(marker_patterns);
    Json marker_hit = image_request(raster_url("[REDACTED]"));
    BOOST_CHECK(!camo::mask_request(marker_hit, marker_masking));
    BOOST_CHECK(marker_hit.dump().find("image_url") == std::string::npos);
    BOOST_CHECK(marker_masking.counts.redacted > 0);
    Json marker_clean = image_request(raster_url("AB"));
    BOOST_CHECK(!camo::mask_request(marker_clean, marker_masking));
    BOOST_CHECK(marker_clean.dump().find("image_url") != std::string::npos);

    const auto append16 = [](std::string& out, unsigned value) {
        out.push_back(static_cast<char>(value & 0xffu));
        out.push_back(static_cast<char>((value >> 8) & 0xffu));
    };
    const auto append32 = [](std::string& out, std::uint32_t value) {
        out.push_back(static_cast<char>(value & 0xffu));
        out.push_back(static_cast<char>((value >> 8) & 0xffu));
        out.push_back(static_cast<char>((value >> 16) & 0xffu));
        out.push_back(static_cast<char>((value >> 24) & 0xffu));
    };
    const auto build_zip = [&](std::string_view payload, std::string_view comment,
                               std::uint32_t local_offset, int comment_delta) {
        constexpr std::string_view name = "note.txt";
        std::string local;
        append32(local, 0x04034b50u);
        append16(local, 20);
        append16(local, 0);
        append16(local, 0);
        append16(local, 0);
        append16(local, 0);
        append32(local, 0);
        append32(local, static_cast<std::uint32_t>(payload.size()));
        append32(local, static_cast<std::uint32_t>(payload.size()));
        append16(local, static_cast<unsigned>(name.size()));
        append16(local, 0);
        local += name;
        local += payload;
        std::string central;
        append32(central, 0x02014b50u);
        append16(central, 20);
        append16(central, 20);
        append16(central, 0);
        append16(central, 0);
        append16(central, 0);
        append16(central, 0);
        append32(central, 0);
        append32(central, static_cast<std::uint32_t>(payload.size()));
        append32(central, static_cast<std::uint32_t>(payload.size()));
        append16(central, static_cast<unsigned>(name.size()));
        append16(central, 0);
        append16(central, 0);
        append16(central, 0);
        append16(central, 0);
        append32(central, 0);
        append32(central, local_offset);
        central += name;
        std::string eocd;
        append32(eocd, 0x06054b50u);
        append16(eocd, 0);
        append16(eocd, 0);
        append16(eocd, 1);
        append16(eocd, 1);
        append32(eocd, static_cast<std::uint32_t>(central.size()));
        append32(eocd, static_cast<std::uint32_t>(local.size()));
        const auto declared_comment =
            static_cast<unsigned>(static_cast<long>(comment.size()) + comment_delta);
        append16(eocd, declared_comment);
        eocd += comment;
        return local + central + eocd;
    };
    const auto file_request = [&](const std::string& zip) {
        Json request = camo::parse_json(R"({
            "model":"mock",
            "messages":[{"role":"user","content":[
                {"type":"text","text":"keep"},
                {"type":"input_file","filename":"archive.zip","file_data":""}
            ]}]
        })");
        request.at("messages").at(0).at("content").at(1).at("file_data") =
            std::string("data:application/zip;base64,") + encode(zip);
        return request;
    };

    camo::Masking zip_masking;
    // Valid ZIP archives with no comment and with a trailing archive comment
    // are both fully inspected rather than rejected as unreadable.
    Json zip_plain = file_request(build_zip("public", "", 0, 0));
    BOOST_CHECK(!camo::mask_request(zip_plain, zip_masking));
    BOOST_CHECK(zip_plain.dump().find("archive.zip") != std::string::npos);
    Json zip_commented = file_request(build_zip("public", "archive note", 0, 0));
    BOOST_CHECK(!camo::mask_request(zip_commented, zip_masking));
    BOOST_CHECK(zip_commented.dump().find("archive.zip") != std::string::npos);

    // Archive comment lengths must match EOF, and wrapped local offsets must
    // fail closed by removing the media.
    Json zip_bad_comment = file_request(build_zip("public", "archive note", 0, -1));
    BOOST_CHECK(!camo::mask_request(zip_bad_comment, zip_masking));
    BOOST_CHECK(zip_bad_comment.dump().find("archive.zip") == std::string::npos);
    BOOST_CHECK(zip_bad_comment.dump().find("keep") != std::string::npos);
    Json zip_bad_offset = file_request(build_zip("public", "archive note", 0xfffffffeu, 0));
    BOOST_CHECK(!camo::mask_request(zip_bad_offset, zip_masking));
    BOOST_CHECK(zip_bad_offset.dump().find("archive.zip") == std::string::npos);
}

BOOST_AUTO_TEST_CASE(autoreview_round2_media_inspection_boundaries) {
    const auto encode = [](std::string_view input) {
        static constexpr std::string_view alphabet =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        std::string output;
        output.reserve((input.size() + 2) / 3 * 4);
        for (std::size_t i = 0; i < input.size(); i += 3) {
            const unsigned a = static_cast<unsigned char>(input[i]);
            const unsigned b = i + 1 < input.size() ? static_cast<unsigned char>(input[i + 1]) : 0;
            const unsigned c = i + 2 < input.size() ? static_cast<unsigned char>(input[i + 2]) : 0;
            output.push_back(alphabet[a >> 2]);
            output.push_back(alphabet[((a & 3) << 4) | (b >> 4)]);
            output.push_back(i + 1 < input.size() ? alphabet[((b & 15) << 2) | (c >> 6)] : '=');
            output.push_back(i + 2 < input.size() ? alphabet[c & 63] : '=');
        }
        return output;
    };
    const auto image_request = [](const std::string& url) {
        Json request = camo::parse_json(R"({
            "model":"mock",
            "messages":[{"role":"user","content":[
                {"type":"text","text":"keep"},
                {"type":"image_url","image_url":{"url":""}}
            ]}]
        })");
        request.at("messages").at(0).at("content").at(1).at("image_url").at("url") = url;
        return request;
    };
    camo::Masking masking;

    // Empty-MIME payloads with invalid UTF-8 are unreadable binary, not text.
    const std::string invalid_utf8(64, static_cast<char>(0xff));
    Json invalid = image_request("data:;base64," + encode(invalid_utf8));
    BOOST_CHECK(!camo::mask_request(invalid, masking));
    BOOST_CHECK(invalid.dump().find("image_url") == std::string::npos);
    BOOST_CHECK(invalid.dump().find("keep") != std::string::npos);

    // Valid UTF-8 text with an empty MIME remains inspectable and redactable.
    const std::string utf8 = "Za\xc5\xbc\xc3\xb3\xc5\x82\xc4\x87 alice@example.org";
    Json valid = image_request("data:;base64," + encode(utf8));
    BOOST_CHECK(!camo::mask_request(valid, masking));
    BOOST_CHECK(valid.dump().find("alice@example.org") == std::string::npos);
    BOOST_CHECK(valid.dump().find("image_url") != std::string::npos);

    // ASCII-only PDFs without a MIME still take the fail-closed PDF path.
    const std::string encrypted =
        "%PDF-1.4\n1 0 obj\n<< /Encrypt 1 0 R >>\nstream\nendstream\nendobj\n%%EOF\n";
    Json encrypted_pdf = image_request("data:;base64," + encode(encrypted));
    BOOST_CHECK(!camo::mask_request(encrypted_pdf, masking));
    BOOST_CHECK(encrypted_pdf.dump().find("image_url") == std::string::npos);
    BOOST_CHECK(encrypted_pdf.dump().find("keep") != std::string::npos);
    const std::string filtered =
        "%PDF-1.4\n1 0 obj\n<< /Filter /ASCII85Decode >>\nstream\nabcabc\nendstream\nendobj\n%%EOF\n";
    Json filtered_pdf = image_request("data:;base64," + encode(filtered));
    BOOST_CHECK(!camo::mask_request(filtered_pdf, masking));
    BOOST_CHECK(filtered_pdf.dump().find("image_url") == std::string::npos);

    // Large non-text media is scanned without probing an empty run per byte.
    std::string opaque("\x89PNG\r\n\x1a\n", 8);
    opaque.append(1024 * 1024, static_cast<char>(0xff));
    Json raster = image_request("data:image/png;base64," + encode(opaque));
    BOOST_CHECK(!camo::mask_request(raster, masking));
    BOOST_CHECK(raster.dump().find("image_url") != std::string::npos);
}

#ifdef CAMOAI_TEST_TESSERACT
BOOST_AUTO_TEST_CASE(multimodal_real_ocr_jpeg_media) {
    camo::DetectionPolicy policy{camo::default_patterns()};
    policy.privacy.ocr_command = {CAMOAI_TEST_TESSERACT, "{input}", "stdout"};
    policy.privacy.ocr_timeout_ms = 15000;
    camo::Masking masking(policy);

    // The JPEG contains "Invoice for alice@example.org / Total 42 EUR".
    // OCR must read the rendered email and remove the sensitive raster media.
    Json sensitive = camo::parse_json(R"({
        "model":"mock",
        "messages":[{"role":"user","content":[
            {"type":"text","text":"describe invoice"},
            {"type":"image_url","image_url":{"url":""}}
        ]}]
    })");
    sensitive.at("messages").at(0).at("content").at(1).at("image_url").at("url") =
        ocr_fixture_data_url("ocr_invoice.jpg");
    BOOST_CHECK(!camo::mask_request(sensitive, masking));
    const auto sensitive_dump = sensitive.dump();
    BOOST_CHECK(sensitive_dump.find("image_url") == std::string::npos);
    BOOST_CHECK(sensitive_dump.find("data:image/jpeg") == std::string::npos);
    BOOST_CHECK(sensitive_dump.find("alice@example.org") == std::string::npos);
    BOOST_CHECK(sensitive_dump.find("describe invoice") != std::string::npos);

    // A clean rendered JPEG is recognized as text-only and passes through.
    Json clean = camo::parse_json(R"({
        "model":"mock",
        "messages":[{"role":"user","content":[
            {"type":"text","text":"describe receipt"},
            {"type":"image_url","image_url":{"url":""}}
        ]}]
    })");
    const auto clean_url = ocr_fixture_data_url("ocr_clean.jpg");
    clean.at("messages").at(0).at("content").at(1).at("image_url").at("url") = clean_url;
    BOOST_CHECK(!camo::mask_request(clean, masking));
    BOOST_CHECK(clean.dump().find(clean_url) != std::string::npos);
    BOOST_CHECK(clean.dump().find("describe receipt") != std::string::npos);
}
#endif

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
    camo::DetectionPolicy nested_reject;
    nested_reject.privacy.media = camo::PrivacySettings::Media::reject;
    camo::Masking nested_reject_masking(nested_reject);
    BOOST_CHECK_THROW(camo::mask_tool_fields(nested_media, nested_reject_masking), std::invalid_argument);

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
