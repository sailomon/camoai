// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "integration_fixture.hpp"
#include "detection/detection_cache.hpp"
#include "ner/ner.hpp"
#include "ner/ner_context.hpp"
#include "masking/masking.hpp"

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <unistd.h>

namespace {
struct NerContractAssets {
    std::filesystem::path directory;
    NerContractAssets() {
        static std::atomic<unsigned> sequence{0};
        directory = std::filesystem::temp_directory_path() /
            ("camo-ner-contract-" + std::to_string(::getpid()) + "-" + std::to_string(sequence++));
        std::filesystem::create_directories(directory);
        static const std::string vocabulary =
            "[PAD]\n[UNK]\n[CLS]\n[SEP]\n[MASK]\nAlice\nLondon\nWarsaw\n";
        {
            std::ofstream output(directory / "vocab.txt");
            output << vocabulary;
        }
        const Json config = {
            {"model_type", "bert"},
            {"max_position_embeddings", 256u},
            {"pad_token_id", 0},
            {"id2label", {
                {"0", "O"}, {"1", "B-PER"}, {"2", "I-PER"}, {"3", "B-ORG"}, {"4", "I-ORG"},
                {"5", "B-LOC"}, {"6", "I-LOC"}, {"7", "B-MISC"}, {"8", "I-MISC"}
            }}
        };
        std::ofstream output(directory / "config.json");
        output << config.dump();
    }
    ~NerContractAssets() {
        std::error_code ec;
        std::filesystem::remove_all(directory, ec);
    }
    std::string path(const char* name) const { return (directory / name).string(); }
};

struct StubNerDetector final : camo::EntityDetector {
    enum class Mode { empty, unicode_boundary, failure } mode = Mode::empty;
    void detect(std::string_view text, std::vector<camo::Detection>& matches) const override {
        if (mode == Mode::failure) throw camo::InferenceFailed();
        if (mode != Mode::unicode_boundary) return;
        const auto position = text.find("Łódź");
        if (position != std::string_view::npos) {
            const auto end = text.find(' ', position);
            if (end != std::string_view::npos)
                matches.push_back({position, end, false, false, 0, 1.0f,
                                   camo::DetectionSource::ner, false, "LOC"});
        }
    }
};

std::string ner_failure_message(const Json& options) {
    const auto assets = NerContractAssets();
    auto resolved = options;
    if (!resolved.contains("model")) resolved["model"] = assets.path("missing.onnx");
    if (!resolved.contains("vocab")) resolved["vocab"] = assets.path("vocab.txt");
    if (!resolved.contains("config")) resolved["config"] = assets.path("config.json");
    try {
        camo::load_ner(resolved, "");
    } catch (const std::invalid_argument& error) {
        return error.what();
    } catch (const std::exception& error) {
        BOOST_FAIL(std::string("Unexpected exception type: ") + error.what());
    }
    BOOST_FAIL("Expected NER configuration failure");
    return {};
}

template <typename Function>
void expect_invalid_argument(Function&& function, std::string_view expected = {}) {
    try {
        function();
        BOOST_FAIL("Expected std::invalid_argument");
    } catch (const std::invalid_argument& error) {
        if (!expected.empty())
            BOOST_CHECK_MESSAGE(std::string(error.what()).contains(expected), error.what());
    } catch (const std::exception& error) {
        BOOST_FAIL(std::string("Unexpected exception type: ") + error.what());
    }
}
} // namespace

BOOST_AUTO_TEST_CASE(ner_contract_config_validation) {
    const Json base = {
        {"max_tokens", 32u}, {"threshold", 0.8}, {"intra_op_threads", 1},
        {"actions", {{"PER", "mask"}, {"ORG", "redact"}, {"LOC", "block"}, {"MISC", "allow"}}}
    };
    struct InvalidCase {
        Json change;
        std::string_view message;
    };
    BOOST_CHECK_EXCEPTION(camo::load_ner(Json::array(), ""), std::invalid_argument,
        [](const std::invalid_argument& error) {
            return std::string(error.what()).contains("Expected a ner object");
        });
    const std::vector<InvalidCase> common_cases = {
        {{{"unknown", true}}, "Unknown ner option: unknown"},
        {{{"backend", "gpu"}}, "Unsupported ner.backend: gpu"},
        {{{"backend", 1}}, "Expected ner.backend string"},
        {{{"backend", ""}}, "Unsupported ner.backend: "},
        {{{"fallback_model", ""}}, "Expected ner.fallback_model path"},
        {{{"fallback_model", 7}}, "Expected ner.fallback_model path"},
    };
    for (const auto& item : common_cases) {
        BOOST_TEST_CONTEXT(item.change.dump()) {
            auto options = base;
            options.update(item.change);
            const auto message = ner_failure_message(options);
            BOOST_CHECK_NE(message.find(item.message), std::string::npos);
        }
    }
#ifdef CAMOAI_WITH_ONNX
    const std::vector<InvalidCase> cases = {
        {{{"actions", {{"PER", "invalid"}}}}, "Unknown NER action"},
        {{{"actions", {{"UNKNOWN", "mask"}}}}, "Unknown NER label: UNKNOWN"},
        {{{"exceptions", {{"UNKNOWN", Json::array({"a"})}}}}, "Unknown NER exception category"},
        {{{"exceptions", {{"LOC", "a"}}}}, "Expected 1-1024 exceptions"},
        {{{"exceptions", {{"LOC", Json::array({"a b"})}}}}, "single words"},
        {{{"exceptions", {{"LOC", Json::array({"a", "a"})}}}}, "Invalid or duplicate NER exception"},
        {{{"exceptions", {{"MISC", Json::array({"a"})}}}}, "active NER category"},
        {{{"continuation_margin", -0.1}}, "continuation_margin between 0 and 1"},
        {{{"thresholds", {{"LOC", -0.1}}}}, "NER threshold between 0 and 1"},
        {{{"thresholds", {{"UNKNOWN", 0.8}}}}, "Unknown NER threshold category"},
        {{{"thresholds", Json::array()}}, "Expected ner.thresholds object"},
        {{{"max_tokens", 4u}}, "Invalid NER options"},
        {{{"max_tokens", 1.5}}, "Expected an integer ner.max_tokens"},
        {{{"threshold", 1.1}}, "Invalid NER options"},
        {{{"intra_op_threads", 0}}, "intra_op_threads from 1 to 64"},
        {{{"intra_op_threads", 65}}, "intra_op_threads from 1 to 64"},
        {{{"vocab", "missing.txt"}}, "Cannot open NER vocabulary"}
    };
    for (const auto& item : cases) {
        BOOST_TEST_CONTEXT(item.change.dump()) {
            auto options = base;
            options.update(item.change);
            const auto message = ner_failure_message(options);
            BOOST_TEST_CONTEXT(item.change.dump() << " actual=" << message)
            BOOST_CHECK_NE(message.find(item.message), std::string::npos);
        }
    }
    for (const auto& change : {Json{{"backend", "ane"}}, Json{{"fallback_model", "fallback.onnx"}}}) {
        BOOST_TEST_CONTEXT(change.dump()) {
            auto options = base;
            options.update(change);
            const auto message = ner_failure_message(options);
            BOOST_CHECK(!message.empty());
        }
    }
    {
        auto options = base;
        options["model"] = "missing.bin";
        const auto message = ner_failure_message(options);
        BOOST_CHECK_NE(message.find("Unsupported NER model type"), std::string::npos);
    }
    {
        auto options = base;
        options["max_tokens"] = 8u;
        const auto message = ner_failure_message(options);
        BOOST_CHECK_NE(message.find("Cannot load NER ONNX model"), std::string::npos);
        options["max_tokens"] = 512u;
        const auto message_upper = ner_failure_message(options);
        BOOST_CHECK_NE(message_upper.find("NER max_tokens exceeds model position limit"),
                       std::string::npos);
        options["max_tokens"] = 513u;
        const auto message_overflow = ner_failure_message(options);
        BOOST_CHECK_NE(message_overflow.find("Invalid NER options"), std::string::npos);
    }
#endif
}

BOOST_AUTO_TEST_CASE(ner_contract_stub_detector_paths) {
    camo::DetectionPolicy policy;
    policy.patterns.clear();
    auto detector = std::make_shared<StubNerDetector>();
    policy.detector = detector;
    camo::Masking masking(policy);

    detector->mode = StubNerDetector::Mode::empty;
    BOOST_CHECK_EQUAL(masking.mask("No entities here."), "No entities here.");
    BOOST_CHECK_EQUAL(masking.mask(""), "");
    BOOST_CHECK_EQUAL(masking.counts.ner, 0u);

    detector->mode = StubNerDetector::Mode::unicode_boundary;
    const std::string text = "🙂 Łódź — ok";
    const auto masked = masking.mask(text);
    BOOST_CHECK(masked.starts_with("🙂 "));
    BOOST_CHECK(masked.ends_with(" — ok"));
    BOOST_CHECK(!masked.contains("Łódź"));
    BOOST_CHECK_NE(masked.find("CAMO_"), std::string::npos);
    BOOST_CHECK_EQUAL(masking.restore(masked), text);
    std::vector<camo::Detection> detected;
    masking.mask(text, true, &detected);
    BOOST_REQUIRE(!detected.empty());
    for (const auto& span : detected) {
        BOOST_CHECK_LE(span.start, span.end);
        BOOST_CHECK_LE(span.end, text.size());
        if (span.start < text.size())
            BOOST_CHECK((static_cast<unsigned char>(text[span.start]) & 0xC0) != 0x80);
        if (span.end < text.size())
            BOOST_CHECK((static_cast<unsigned char>(text[span.end]) & 0xC0) != 0x80);
    }

    detector->mode = StubNerDetector::Mode::failure;
    BOOST_CHECK_THROW(masking.mask("Alice"), camo::InferenceFailed);
    BOOST_CHECK_EQUAL(masking.mask("Alice", false, nullptr), "Alice");
}

#ifdef CAMOAI_TEST_NER_DIR
BOOST_FIXTURE_TEST_CASE(ner_multilingual_verified_metrics, Fixture) {
    const std::string folder = CAMOAI_TEST_NER_DIR;
    std::ifstream samples_file(std::string(CAMOAI_TEST_FIXTURES_DIR) + "/multilingual_ner_samples.json");
    BOOST_REQUIRE(samples_file.good());
    const auto samples = Json::parse(samples_file);
    Json policy = {
        {"model", folder + "/model_quantized.onnx"}, {"vocab", folder + "/vocab.txt"},
        {"config", folder + "/config.json"}, {"threshold", 0.8}, {"max_tokens", 32},
        {"intra_op_threads", 1},
        {"actions", {{"PER", "mask"}, {"ORG", "mask"}, {"LOC", "mask"}, {"MISC", "allow"}}},
        {"verified_samples", samples}
    };
    const auto root = "http://127.0.0.1:" + std::to_string(listener.local_endpoint().port());
    test::ProxyProcess proxy_metrics;
    proxy_metrics.launch({{"management", {{"enabled", true}}}, {"ner", policy}}, root);
    endpoint = {net::ip::address_v4::loopback(), proxy_metrics.port()};
    const auto result = local(send({}, "/metrics", "", "application/json", http::verb::get)).body();
    BOOST_CHECK(result.contains("camoai_ner_verified_samples 29\n"));
    BOOST_CHECK(result.contains("camoai_ner_verified_true_positives 11\n"));
    BOOST_CHECK(result.contains("camoai_ner_verified_false_negatives 15\n"));
    BOOST_CHECK(result.contains("camoai_ner_verified_true_negatives 3\n"));
    BOOST_CHECK(result.contains("camoai_ner_verified_false_positives 0\n"));
    BOOST_CHECK(result.contains("camoai_ner_verified_false_negative_ratio 0.576923\n"));
    BOOST_CHECK(result.contains("camoai_ner_verified_samples{language=\"pl\",category=\"LOC\"} 6\n"));
    BOOST_CHECK(result.contains("camoai_ner_verified_false_negatives{language=\"pl\",category=\"LOC\"} 5\n"));
    BOOST_CHECK(result.contains("camoai_ner_verified_true_negatives{language=\"pl\",category=\"LOC\"} 1\n"));
    BOOST_CHECK(result.contains("camoai_ner_verified_false_negative_ratio{language=\"pl\",category=\"LOC\"} 1.000000\n"));
    BOOST_CHECK(result.contains("camoai_ner_verified_samples{language=\"en\",category=\"LOC\"} 3\n"));
    BOOST_CHECK(result.contains("camoai_ner_verified_true_positives{language=\"en\",category=\"LOC\"} 2\n"));
    BOOST_CHECK(result.contains("camoai_ner_verified_true_negatives{language=\"en\",category=\"LOC\"} 1\n"));
    BOOST_CHECK(result.contains("camoai_ner_verified_samples{language=\"mixed\",category=\"LOC\"} 3\n"));
    BOOST_CHECK(result.contains("camoai_ner_verified_false_negatives{language=\"mixed\",category=\"LOC\"} 3\n"));
    BOOST_CHECK(result.contains("camoai_ner_verified_true_positives{language=\"mixed\",category=\"ORG\"} 2\n"));
    BOOST_CHECK(result.contains("camoai_ner_verified_samples{language=\"pl\",category=\"PER\"} 3\n"));
    BOOST_CHECK(result.contains("camoai_ner_verified_true_positives{language=\"pl\",category=\"PER\"} 1\n"));
    BOOST_CHECK(result.contains("camoai_ner_verified_false_negatives{language=\"pl\",category=\"PER\"} 2\n"));
    BOOST_CHECK(result.contains("camoai_ner_verified_false_negative_ratio{language=\"pl\",category=\"PER\"} 0.666667\n"));
    BOOST_CHECK(result.contains("camoai_ner_verified_samples{language=\"fi\",category=\"PER\"} 2\n"));
    BOOST_CHECK(result.contains("camoai_ner_verified_true_positives{language=\"fi\",category=\"PER\"} 2\n"));
    BOOST_CHECK(result.contains("camoai_ner_verified_samples{language=\"fi\",category=\"LOC\"} 4\n"));
    BOOST_CHECK(result.contains("camoai_ner_verified_false_negatives{language=\"fi\",category=\"LOC\"} 3\n"));
    BOOST_CHECK(result.contains("camoai_ner_verified_true_negatives{language=\"fi\",category=\"LOC\"} 1\n"));
    BOOST_CHECK(result.contains("camoai_ner_verified_false_negative_ratio{language=\"fi\",category=\"LOC\"} 1.000000\n"));
    proxy_metrics.terminate_cleanly();
    for (const auto& language : {Json(""), Json("pl bad"), Json(std::string(33, 'a')), Json(7), Json("pl/en")}) {
        auto invalid = policy;
        Json sample = {{"text", "I live in London."}, {"word", "London"}, {"category", "LOC"},
                       {"expected", true}};
        if (language.is_string() && language.get<std::string>().empty())
            sample["language"] = "";
        else sample["language"] = language;
        invalid["verified_samples"] = Json::array({sample});
        test::ProxyProcess rejected;
        rejected.launch({{"ner", invalid}}, root);
        rejected.expect_failure();
    }
}

BOOST_AUTO_TEST_CASE(ner_multiple_models_overlapping_predictions_and_unicode) {
    const std::string folder = CAMOAI_TEST_NER_DIR;
    Json common = {
        {"model", folder + "/model_quantized.onnx"},
        {"tokenizer", {{"type", "wordpiece"}, {"vocab", folder + "/vocab.txt"}}},
        {"architecture", "bert"},
        {"labels", Json::array({"O", "B-MISC", "I-MISC", "B-PER", "I-PER", "B-ORG", "I-ORG", "B-LOC", "I-LOC"})},
        {"inputs", {{"input_ids", "input_ids"}, {"attention_mask", "attention_mask"}, {"token_type_ids", "token_type_ids"}}},
        {"output", "logits"},
        {"threshold", 0.8}, {"max_tokens", 64u}, {"intra_op_threads", 1}
    };
    Json masking_model = common;
    masking_model["actions"] = {{"PER", "mask"}, {"ORG", "mask"}, {"LOC", "mask"}, {"MISC", "allow"}};
    Json redacting_model = common;
    redacting_model["actions"] = {{"PER", "mask"}, {"ORG", "redact"}, {"LOC", "mask"}, {"MISC", "allow"}};
    auto detector = camo::load_ner(Json{{"models", {{"masking", masking_model}, {"redacting", redacting_model}}}}, folder);
    BOOST_CHECK_EQUAL(detector->active_rules(), 6u);
    const std::string text = "🙂 Café — dzień dobry. My name is Wolfgang and I work for Microsoft.";
    std::vector<camo::Detection> spans;
    detector->detect(text, spans);
    BOOST_CHECK(!spans.empty());
    for (const auto& span : spans) {
        BOOST_CHECK_LE(span.start, span.end);
        BOOST_CHECK_LE(span.end, text.size());
        if (span.start < text.size()) BOOST_CHECK((static_cast<unsigned char>(text[span.start]) & 0xC0) != 0x80);
        if (span.end < text.size()) BOOST_CHECK((static_cast<unsigned char>(text[span.end]) & 0xC0) != 0x80);
    }
    camo::DetectionPolicy policy;
    policy.patterns.clear();
    policy.detector = detector;
    camo::Masking masking(policy);
    const std::string simple = "🙂 — My name is Wolfgang and I work for Microsoft.";
    const auto masked = masking.mask(simple);
    BOOST_CHECK(masked.starts_with("🙂 — My name is "));
    BOOST_CHECK(masked.ends_with(" and I work for [REDACTED]."));
    BOOST_CHECK(!masked.contains("Wolfgang") && !masked.contains("Microsoft"));
    BOOST_CHECK(masked.contains("CAMO_"));
    BOOST_CHECK_EQUAL(masking.restore(masked), "🙂 — My name is Wolfgang and I work for [REDACTED].");
    const auto polish_masked = masking.mask("🙂 Café — dzień dobry. My name is Wolfgang and I work for Microsoft.");
    BOOST_CHECK_EQUAL(masking.restore(polish_masked), "🙂 Café — dzień dobry. My name is Wolfgang and I work for [REDACTED].");

    const std::vector<Json> invalid = {
        Json{{"architecture", "gliner"}},
        Json{{"output", "missing"}},
        Json{{"outputs", {{"logits", "logits"}}}, {"output", "logits"}},
        Json{{"inputs", {{"input_ids", "input_ids"}, {"attention_mask", "input_ids"}}}},
        Json{{"inputs", {{"input_ids", "input_ids"}}}},
        Json{{"labels", Json::array({"PER", "B-PER"})}},
        Json{{"labels", Json::array({"O", "O"})}},
        Json{{"labels", Json::array({"O"})}}
    };
    for (const auto& change : invalid) {
        auto options = common;
        options.update(change);
        BOOST_TEST_CONTEXT(change.dump()) BOOST_CHECK_THROW(camo::load_ner(options, folder), std::invalid_argument);
    }
    for (const auto& invalid_tokenizer : {
             Json{{"tokenizer", {{"type", "unknown"}, {"path", folder + "/vocab.txt"}}}},
             Json{{"tokenizer", 7}},
             Json{{"tokenizer", folder + "/missing.json"}}
         }) {
        auto options = common;
        options.update(invalid_tokenizer);
        BOOST_CHECK_THROW(camo::load_ner(options, folder), std::invalid_argument);
    }
    auto missing_model = common;
    missing_model.erase("tokenizer");
    BOOST_CHECK_THROW(camo::load_ner(missing_model, folder), std::invalid_argument);
}

BOOST_AUTO_TEST_CASE(ner_unigram_tokenizer_unicode_offsets) {
    const std::string folder = CAMOAI_TEST_NER_DIR;
    const auto directory = std::filesystem::temp_directory_path() /
        ("camo-ner-unigram-" + std::to_string(::getpid()));
    std::filesystem::create_directories(directory);
    struct Cleanup { std::filesystem::path path; ~Cleanup() { std::error_code ec; std::filesystem::remove_all(path, ec); } } cleanup{directory};
    Json tokenizer = {
        {"version", "1.0"},
        {"added_tokens", Json::array({
            {{"id", 0}, {"content", "<s>"}, {"special", true}},
            {{"id", 1}, {"content", "<pad>"}, {"special", true}},
            {{"id", 2}, {"content", "</s>"}, {"special", true}},
            {{"id", 3}, {"content", "<unk>"}, {"special", true}}
        })},
        {"normalizer", Json::object()},
        {"pre_tokenizer", {{"type", "Metaspace"}, {"replacement", "▁"}, {"prepend_scheme", "always"}}},
        {"model", {{"type", "Unigram"}, {"unk_id", 3}, {"byte_fallback", true}, {"vocab", Json::array({
            Json::array({"<s>", 0.0}), Json::array({"<pad>", 0.0}), Json::array({"</s>", 0.0}), Json::array({"<unk>", 0.0}),
            Json::array({"▁", -5.0}), Json::array({"▁Hello", -1.0}), Json::array({"▁Café", -1.0}), Json::array({"▁Warszawie", -1.0}),
            Json::array({",", -2.0}), Json::array({"!", -2.0}), Json::array({"🙂", -2.0}), Json::array({"é", -2.0})
        })}}}
    };
    {
        std::ofstream output(directory / "tokenizer.json");
        output << tokenizer.dump();
    }
    Json options = {
        {"model", folder + "/model_quantized.onnx"},
        {"config", folder + "/config.json"},
        {"tokenizer", {{"type", "unigram"}, {"path", (directory / "tokenizer.json").string()}}},
        {"threshold", 0.8}, {"max_tokens", 64u}, {"intra_op_threads", 1},
        {"actions", {{"PER", "mask"}, {"ORG", "mask"}, {"LOC", "mask"}, {"MISC", "mask"}}}
    };
    auto detector = camo::load_ner(options, folder);
    const std::string text = "🙂 Café, Hello Warszawie!";
    std::vector<camo::Detection> spans;
    detector->detect(text, spans);
    for (const auto& span : spans) {
        BOOST_CHECK_LE(span.start, span.end);
        BOOST_CHECK_LE(span.end, text.size());
        if (span.start < text.size()) BOOST_CHECK((static_cast<unsigned char>(text[span.start]) & 0xC0) != 0x80);
        if (span.end < text.size()) BOOST_CHECK((static_cast<unsigned char>(text[span.end]) & 0xC0) != 0x80);
    }
    Json unsupported = tokenizer;
    unsupported["model"]["type"] = "BPE";
    {
        std::ofstream output(directory / "bpe.json");
        output << unsupported.dump();
    }
    options["tokenizer"] = {{"type", "unigram"}, {"path", (directory / "bpe.json").string()}};
    expect_invalid_argument([&] { camo::load_ner(options, folder); }, "Unsupported NER tokenizer model");
}

BOOST_AUTO_TEST_CASE(ner_unigram_standalone_metaspace_offsets) {
    const auto directory = std::filesystem::temp_directory_path() /
        ("camo-ner-metaspace-" + std::to_string(::getpid()));
    std::filesystem::create_directories(directory);
    struct Cleanup { std::filesystem::path path; ~Cleanup() { std::error_code ec; std::filesystem::remove_all(path, ec); } } cleanup{directory};
    Json tokenizer = {
        {"version", "1.0"},
        {"added_tokens", Json::array({
            {{"id", 0}, {"content", "<s>"}, {"special", true}},
            {{"id", 1}, {"content", "<pad>"}, {"special", true}},
            {{"id", 2}, {"content", "</s>"}, {"special", true}},
            {{"id", 3}, {"content", "<unk>"}, {"special", true}}
        })},
        {"normalizer", Json::object()},
        {"pre_tokenizer", {{"type", "Metaspace"}, {"replacement", "▁"}, {"prepend_scheme", "always"}}},
        {"model", {{"type", "Unigram"}, {"unk_id", 3}, {"byte_fallback", true}, {"vocab", Json::array({
            Json::array({"<s>", 0.0}), Json::array({"<pad>", 0.0}), Json::array({"</s>", 0.0}), Json::array({"<unk>", 0.0}),
            Json::array({"▁", 0.0}), Json::array({"H", 0.0}), Json::array({"e", 0.0}), Json::array({"l", 0.0}), Json::array({"o", 0.0})
        })}}}
    };
    const auto path = directory / "tokenizer.json";
    {
        std::ofstream output(path);
        output << tokenizer.dump();
    }
    const auto pieces = camo::tokenize_ner_file(path, "Hello");
    BOOST_REQUIRE_EQUAL(pieces.size(), 6u);
    BOOST_CHECK_EQUAL(pieces.front().id, 4);
    BOOST_CHECK_EQUAL(pieces.front().start, 0u);
    BOOST_CHECK_EQUAL(pieces.front().end, 0u);
    std::size_t covered = 0;
    for (const auto& piece : pieces) {
        BOOST_CHECK_EQUAL(piece.start, covered);
        BOOST_CHECK_LE(piece.start, piece.end);
        covered = piece.end;
    }
    BOOST_CHECK_EQUAL(covered, 5u);
}

BOOST_AUTO_TEST_CASE(ner_window_cache_reuses_prefix_windows) {
    const std::string folder = CAMOAI_TEST_NER_DIR;
    Json options = {
        {"model", folder + "/model_quantized.onnx"}, {"vocab", folder + "/vocab.txt"},
        {"config", folder + "/config.json"}, {"threshold", 0.8}, {"max_tokens", 8u},
        {"intra_op_threads", 1}, {"default_action", "mask"},
        {"actions", {{"PER", "mask"}, {"ORG", "mask"}, {"LOC", "mask"}, {"MISC", "mask"}}}
    };
    auto cached = camo::load_ner(options, folder);
    auto fresh = camo::load_ner(options, folder);
    const std::string prefix =
        "Alice met Bob in Paris and Carol visited London then Berlin and Frankfurt ";
    const std::string first_text = prefix + "today";
    const std::string second_text = prefix + "tomorrow";
    std::vector<camo::Detection> first, second, baseline;
    cached->detect(first_text, first);
    const auto after_first = cached->inferences();
    BOOST_CHECK_GT(after_first, 0u);
    cached->detect(second_text, second);
    const auto after_second = cached->inferences();
    fresh->detect(second_text, baseline);
    const auto full_windows = fresh->inferences();
    BOOST_CHECK_GT(after_second, after_first);
    BOOST_CHECK_LT(after_second - after_first, full_windows);
    BOOST_CHECK(!second.empty());
    auto spans = [](const std::vector<camo::Detection>& detections) {
        std::vector<std::tuple<std::size_t, std::size_t, bool>> result;
        for (const auto& detection : detections)
            result.emplace_back(detection.start, detection.end, detection.redact);
        std::sort(result.begin(), result.end());
        return result;
    };
    BOOST_CHECK(spans(second) == spans(baseline));
}

BOOST_AUTO_TEST_CASE(ner_recheck_discards_fragment_past_deadline) {
    const std::string folder = CAMOAI_TEST_NER_DIR;
    Json options = {
        {"model", folder + "/model_quantized.onnx"}, {"vocab", folder + "/vocab.txt"},
        {"config", folder + "/config.json"}, {"threshold", 0.99}, {"max_tokens", 512u},
        {"intra_op_threads", 1}, {"default_action", "mask"},
        {"actions", {{"PER", "mask"}, {"ORG", "mask"}, {"LOC", "mask"}, {"MISC", "allow"}}},
        {"recheck", {{"enabled", true}, {"max_fragments", 1u}, {"context_chars", 2048u},
                     {"timeout_ms", 1u}, {"margin", 0.49}}}
    };
    auto detector = camo::load_ner(options, folder);
    std::string text =
        "Pani Anna Kowalska mieszka w Warszawie. Wczoraj rozmawiała z Anną Kowalską o projekcie. ";
    for (int i = 0; i < 30; ++i)
        text += "Quarterly planning notes contain routine status updates for the local record review. ";
    std::vector<camo::Detection> detections;
    detector->detect(text, detections);
    const auto metrics = detector->quality_metrics();
    auto metric = [&](std::string_view name) {
        const auto prefix = std::string(name) + " ";
        const auto pos = metrics.find(prefix);
        BOOST_REQUIRE(pos != std::string::npos);
        return std::stoull(metrics.substr(pos + prefix.size()));
    };
    BOOST_CHECK_EQUAL(metric("camoai_ner_recheck_fragments_total"), 1u);
    BOOST_CHECK_EQUAL(metric("camoai_ner_recheck_timeouts_total"), 1u);
    BOOST_CHECK_EQUAL(metric("camoai_ner_recheck_detections_total"), 0u);
}

BOOST_AUTO_TEST_CASE(ner_coreml_backend_validation_and_fallback) {
    const std::string folder = CAMOAI_TEST_NER_DIR;
    Json base = {
        {"model", folder + "/model_quantized.onnx"}, {"vocab", folder + "/vocab.txt"},
        {"config", folder + "/config.json"}, {"threshold", 0.8}, {"max_tokens", 64u},
        {"intra_op_threads", 1}, {"default_action", "mask"},
        {"actions", {{"PER", "mask"}, {"ORG", "mask"}, {"LOC", "mask"}, {"MISC", "allow"}}}
    };
    for (const auto& change : {
             Json{{"backend", "gpu"}}, Json{{"backend", 1}}, Json{{"backend", ""}},
             Json{{"fallback_model", ""}}, Json{{"fallback_model", 7}},
             Json{{"fallback_model", folder + "/model_quantized.onnx"}},
             Json{{"backend", "ane"}}, Json{{"model", folder + "/model.bin"}}
         }) {
        auto options = base;
        options.update(change);
        BOOST_TEST_CONTEXT(change.dump()) BOOST_CHECK_THROW(camo::load_ner(options, folder), std::invalid_argument);
    }
    {
        auto options = base;
        options["model"] = folder + "/missing.mlpackage";
        options["fallback_model"] = folder + "/model_quantized.onnx";
        options["max_tokens"] = 64u;
        auto detector = camo::load_ner(options, folder);
        const auto metrics = detector->quality_metrics();
        BOOST_CHECK(metrics.find("camoai_ner_backend_info{backend=\"onnx_fallback\"} 1\n") != std::string::npos);
        BOOST_CHECK(metrics.find("camoai_ner_backend_switches_total 1\n") != std::string::npos);
        std::vector<camo::Detection> spans;
        const std::string text = "My name is Wolfgang and I work for Microsoft.";
        detector->detect(text, spans);
        BOOST_CHECK(!spans.empty());
        detector->detect(text, spans);
        BOOST_CHECK(detector->quality_metrics().find("camoai_ner_backend_switches_total 1\n") !=
                    std::string::npos);
    }
    {
        auto options = base;
        options["model"] = folder + "/missing.mlpackage";
        options["fallback_model"] = folder + "/bad.bin";
        BOOST_CHECK_THROW(camo::load_ner(options, folder), std::invalid_argument);
        options.erase("fallback_model");
        BOOST_CHECK_THROW(camo::load_ner(options, folder), std::invalid_argument);
    }
    {
        auto options = base;
        options["backend"] = "cpu";
        auto detector = camo::load_ner(options, folder);
        const auto metrics = detector->quality_metrics();
        BOOST_CHECK(metrics.find("camoai_ner_backend_info{backend=\"onnx_cpu\"} 1\n") != std::string::npos);
        BOOST_CHECK(metrics.find("camoai_ner_backend_switches_total 0\n") != std::string::npos);
    }
}

#ifdef CAMOAI_TEST_HAS_COREML
BOOST_AUTO_TEST_CASE(ner_coreml_model_backends_and_shape) {
    const char* model_env = std::getenv("CAMOAI_TEST_COREML_MODEL");
    const char* folder_env = std::getenv("CAMOAI_TEST_PRIVAITE_DIR");
    BOOST_REQUIRE_MESSAGE(model_env && *model_env && folder_env && *folder_env,
        "CAMOAI_TEST_COREML_MODEL and CAMOAI_TEST_PRIVAITE_DIR must point to the pinned PrivAiTe assets");
    const std::string model = model_env;
    const std::string folder = folder_env;
    Json base = {
        {"model", model}, {"fallback_model", folder + "/model_int8.onnx"}, {"backend", "auto"},
        {"tokenizer", {{"type", "unigram"}, {"path", folder + "/tokenizer.json"}}},
        {"config", folder + "/config.json"}, {"architecture", "xlm-roberta"},
        {"max_tokens", 256u}, {"threshold", 0.5}, {"intra_op_threads", 4},
        {"default_action", "allow"},
        {"actions", {
            {"PERSON", "mask"}, {"ORGANIZATION", "redact"}, {"LOCATION", "mask"},
            {"CONTACT", "mask"}, {"ADDRESS", "mask"}, {"GOV_ID", "mask"},
            {"FINANCIAL", "mask"}, {"NETWORK_ID", "mask"}, {"RECORD_ID", "mask"},
            {"DATE_OF_BIRTH", "mask"}, {"SECRET", "redact"}, {"DATE", "allow"},
            {"AGE", "allow"}, {"DEMOGRAPHIC", "allow"}, {"OTHER", "allow"}
        }}
    };
    const std::string text =
        "My name is Anna Kowalska and I work for Microsoft in Warsaw. "
        "Contact me at anna.kowalska@example.com.";
    const bool expect_ane = [] {
#if defined(__APPLE__) && defined(__arm64__)
        if (__builtin_available(macOS 13.0, *)) return true;
#endif
        return false;
    }();
    const std::string expected_backend =
        expect_ane ? "coreml_ane" : "coreml_cpu";
    auto switch_count = [](const std::string& metrics) {
        const auto prefix = std::string("camoai_ner_backend_switches_total ");
        const auto pos = metrics.find(prefix);
        BOOST_REQUIRE(pos != std::string::npos);
        return metrics.substr(pos + prefix.size(), metrics.find('\n', pos) - pos - prefix.size());
    };
    {
        auto detector = camo::load_ner(base, "");
        const auto metrics = detector->quality_metrics();
        BOOST_CHECK_EQUAL(detector->uses_neural_engine(), expect_ane);
        BOOST_CHECK(metrics.find("camoai_ner_backend_info{backend=\"" + expected_backend + "\"} 1\n") !=
                    std::string::npos);
        BOOST_CHECK_EQUAL(switch_count(metrics), "0");
        const auto switches = switch_count(metrics);
        std::vector<camo::Detection> spans;
        detector->detect(text, spans);
        BOOST_CHECK(!spans.empty());
        detector->detect(text, spans);
        const auto after = detector->quality_metrics();
        BOOST_CHECK_EQUAL(switch_count(after), switches);
        BOOST_CHECK(after.find("camoai_ner_backend_info{backend=\"" + expected_backend + "\"} 1\n") !=
                    std::string::npos);
    }
    {
        auto options = base;
        options["backend"] = "cpu";
        auto detector = camo::load_ner(options, "");
        const auto metrics = detector->quality_metrics();
        BOOST_CHECK(!detector->uses_neural_engine());
        BOOST_CHECK(metrics.find("camoai_ner_backend_info{backend=\"coreml_cpu\"} 1\n") != std::string::npos);
        std::vector<camo::Detection> spans;
        detector->detect(text, spans);
        BOOST_CHECK(!spans.empty());
    }
    {
        auto options = base;
        options["backend"] = "ane";
        auto detector = camo::load_ner(options, "");
        const auto metrics = detector->quality_metrics();
        BOOST_CHECK_EQUAL(detector->uses_neural_engine(), expect_ane);
        BOOST_CHECK(metrics.find("camoai_ner_backend_info{backend=\"" + expected_backend + "\"} 1\n") !=
                    std::string::npos);
        BOOST_CHECK_EQUAL(switch_count(metrics), expect_ane ? "0" : "1");
    }
    {
        auto options = base;
        options["max_tokens"] = 128u;
        BOOST_CHECK_THROW(camo::load_ner(options, ""), std::invalid_argument);
    }
    {
        auto options = base;
        options["model"] = folder + "/missing.mlpackage";
        options["backend"] = "ane";
        auto detector = camo::load_ner(options, "");
        const auto metrics = detector->quality_metrics();
        BOOST_CHECK(!detector->uses_neural_engine());
        BOOST_CHECK(metrics.find("camoai_ner_backend_info{backend=\"onnx_fallback\"} 1\n") != std::string::npos);
        BOOST_CHECK(metrics.find("camoai_ner_backend_switches_total 1\n") != std::string::npos);
    }
    {
        const Json cache_options{{"min_fragment_bytes", 0}, {"shards", 1},
                                 {"max_entries", 32}, {"ttl_seconds", 60}};
        auto run = [&](const Json& options) {
            camo::DetectionPolicy policy;
            policy.patterns = camo::default_patterns();
            policy.detector = camo::load_ner(options, "");
            policy.cache = std::make_shared<camo::DetectionCache>(cache_options);
            camo::Masking masking(policy);
            std::vector<std::string> restored;
            for (const std::string& input : std::vector<std::string>{
                     text, "Anna Kowalska met Microsoft in Warsaw.",
                     "Again Anna Kowalska and anna.kowalska@example.com."}) {
                auto masked = masking.mask(input);
                restored.push_back(masking.restore(masked));
            }
            return std::tuple{restored, masking.counts.masked, masking.counts.redacted,
                              masking.counts.ner, masking.counts.types};
        };
        auto ane_options = base;
        auto cpu_options = base;
        cpu_options["backend"] = "cpu";
        BOOST_CHECK(run(ane_options) == run(cpu_options));
    }
}

namespace {
template <typename Action>
std::string capture_stderr(Action&& action) {
    std::fflush(stderr);
    FILE* file = std::tmpfile();
    BOOST_REQUIRE(file != nullptr);
    const int copy = dup(fileno(stderr));
    if (copy < 0) {
        std::fclose(file);
        BOOST_FAIL("Cannot duplicate stderr");
    }
    if (dup2(fileno(file), fileno(stderr)) < 0) {
        close(copy);
        std::fclose(file);
        BOOST_FAIL("Cannot redirect stderr");
    }
    try {
        action();
    } catch (...) {
        std::fflush(stderr);
        dup2(copy, fileno(stderr));
        close(copy);
        std::fclose(file);
        throw;
    }
    std::fflush(stderr);
    dup2(copy, fileno(stderr));
    close(copy);
    std::string output;
    if (std::fseek(file, 0, SEEK_END) == 0) {
        const long size = std::ftell(file);
        if (size > 0) {
            output.resize(static_cast<std::size_t>(size));
            std::fseek(file, 0, SEEK_SET);
            const auto read = std::fread(output.data(), 1, output.size(), file);
            output.resize(read);
        }
    }
    std::fclose(file);
    return output;
}

class ScopedCoreMlPredictFailure {
public:
    explicit ScopedCoreMlPredictFailure(const char* mode) {
        if (setenv("CAMOAI_TEST_COREML_FAIL_PREDICT", mode, 1) != 0)
            BOOST_FAIL("Cannot set Core ML failure test hook");
    }
    ~ScopedCoreMlPredictFailure() { unsetenv("CAMOAI_TEST_COREML_FAIL_PREDICT"); }
    ScopedCoreMlPredictFailure(const ScopedCoreMlPredictFailure&) = delete;
    ScopedCoreMlPredictFailure& operator=(const ScopedCoreMlPredictFailure&) = delete;
};
} // namespace

BOOST_AUTO_TEST_CASE(ner_coreml_runtime_failure_degrades_once) {
    const char* model_env = std::getenv("CAMOAI_TEST_COREML_MODEL");
    const char* folder_env = std::getenv("CAMOAI_TEST_PRIVAITE_DIR");
    BOOST_REQUIRE_MESSAGE(model_env && *model_env && folder_env && *folder_env,
        "CAMOAI_TEST_COREML_MODEL and CAMOAI_TEST_PRIVAITE_DIR must point to the pinned PrivAiTe assets");
    unsetenv("CAMOAI_TEST_COREML_FAIL_PREDICT");
    const std::string model = model_env;
    const std::string folder = folder_env;
    Json base = {
        {"model", model}, {"fallback_model", folder + "/model_int8.onnx"}, {"backend", "auto"},
        {"tokenizer", {{"type", "unigram"}, {"path", folder + "/tokenizer.json"}}},
        {"config", folder + "/config.json"}, {"architecture", "xlm-roberta"},
        {"max_tokens", 256u}, {"threshold", 0.5}, {"intra_op_threads", 4},
        {"default_action", "allow"},
        {"actions", {
            {"PERSON", "mask"}, {"ORGANIZATION", "redact"}, {"LOCATION", "mask"},
            {"CONTACT", "mask"}, {"ADDRESS", "mask"}, {"GOV_ID", "mask"},
            {"FINANCIAL", "mask"}, {"NETWORK_ID", "mask"}, {"RECORD_ID", "mask"},
            {"DATE_OF_BIRTH", "mask"}, {"SECRET", "redact"}, {"DATE", "allow"},
            {"AGE", "allow"}, {"DEMOGRAPHIC", "allow"}, {"OTHER", "allow"}
        }}
    };
    const std::string text =
        "My name is Anna Kowalska and I work for Microsoft in Warsaw. "
        "Contact me at anna.kowalska@example.com.";
    const bool expect_ane = [] {
#if defined(__APPLE__) && defined(__arm64__)
        if (__builtin_available(macOS 13.0, *)) return true;
#endif
        return false;
    }();
    const std::string initial_backend = expect_ane ? "coreml_ane" : "coreml_cpu";
    auto switch_count = [](const std::string& metrics) {
        const auto prefix = std::string("camoai_ner_backend_switches_total ");
        const auto pos = metrics.find(prefix);
        BOOST_REQUIRE(pos != std::string::npos);
        return metrics.substr(pos + prefix.size(), metrics.find('\n', pos) - pos - prefix.size());
    };
    auto backend_info = [](const std::string& metrics, const std::string& backend) {
        return metrics.find("camoai_ner_backend_info{backend=\"" + backend + "\"} 1\n") !=
               std::string::npos;
    };
    auto warning_count = [](const std::string& warnings, std::string_view needle) {
        std::size_t count = 0;
        std::size_t pos = 0;
        while ((pos = warnings.find(needle, pos)) != std::string::npos) {
            ++count;
            pos += needle.size();
        }
        return count;
    };
    {
        auto detector = camo::load_ner(base, "");
        auto metrics = detector->quality_metrics();
        BOOST_CHECK_EQUAL(detector->uses_neural_engine(), expect_ane);
        BOOST_CHECK(backend_info(metrics, initial_backend));
        BOOST_CHECK_EQUAL(switch_count(metrics), "0");
        std::vector<camo::Detection> spans;
        std::string warnings;
        {
            ScopedCoreMlPredictFailure hook("1");
            warnings = capture_stderr([&] { detector->detect(text, spans); });
        }
        BOOST_CHECK(!spans.empty());
        BOOST_CHECK(!detector->uses_neural_engine());
        BOOST_CHECK_EQUAL(warning_count(warnings, "injected Core ML prediction failure"), 1u);
        const std::string degraded = expect_ane ? "coreml_cpu" : "onnx_fallback";
        if (expect_ane) {
            BOOST_CHECK(warnings.find("Neural Engine inference failed") != std::string::npos);
            BOOST_CHECK(warnings.find("switched to CoreML CPUOnly") != std::string::npos);
        } else {
            BOOST_CHECK(warnings.find("switched to ONNX CPU fallback") != std::string::npos);
        }
        metrics = detector->quality_metrics();
        BOOST_CHECK(backend_info(metrics, degraded));
        BOOST_CHECK_EQUAL(switch_count(metrics), "1");
        std::vector<camo::Detection> next;
        const auto next_warnings = capture_stderr([&] { detector->detect(text, next); });
        BOOST_CHECK(!next.empty());
        BOOST_CHECK(next_warnings.find("NER Core ML") == std::string::npos);
        const auto stable = detector->quality_metrics();
        BOOST_CHECK(backend_info(stable, degraded));
        BOOST_CHECK_EQUAL(switch_count(stable), "1");
    }
    {
        auto detector = camo::load_ner(base, "");
        const std::string expected_switches = expect_ane ? "2" : "1";
        std::vector<camo::Detection> spans;
        std::string warnings;
        std::string next_warnings;
        {
            ScopedCoreMlPredictFailure hook("always");
            warnings = capture_stderr([&] { detector->detect(text, spans); });
            BOOST_CHECK(!spans.empty());
            BOOST_CHECK_EQUAL(warning_count(warnings, "injected Core ML prediction failure"),
                              static_cast<std::size_t>(expect_ane ? 2 : 1));
            BOOST_CHECK(warnings.find("switched to ONNX CPU fallback") != std::string::npos);
            if (expect_ane) {
                BOOST_CHECK(warnings.find("switched to CoreML CPUOnly") != std::string::npos);
            } else {
                BOOST_CHECK(warnings.find("switched to CoreML CPUOnly") == std::string::npos);
            }
            const auto degraded = detector->quality_metrics();
            BOOST_CHECK(backend_info(degraded, "onnx_fallback"));
            BOOST_CHECK_EQUAL(switch_count(degraded), expected_switches);
            std::vector<camo::Detection> next;
            next_warnings = capture_stderr([&] { detector->detect(text, next); });
            BOOST_CHECK(!next.empty());
            const auto stable = detector->quality_metrics();
            BOOST_CHECK(backend_info(stable, "onnx_fallback"));
            BOOST_CHECK_EQUAL(switch_count(stable), expected_switches);
        }
        BOOST_CHECK(next_warnings.find("NER Core ML") == std::string::npos);
    }
    {
        auto options = base;
        options.erase("fallback_model");
        auto detector = camo::load_ner(options, "");
        const std::string expected_switches = expect_ane ? "2" : "1";
        std::vector<camo::Detection> spans;
        std::string warnings;
        std::string next_warnings;
        {
            ScopedCoreMlPredictFailure hook("always");
            warnings = capture_stderr([&] {
                BOOST_CHECK_THROW(detector->detect(text, spans), camo::InferenceFailed);
            });
            BOOST_CHECK_EQUAL(warning_count(warnings, "injected Core ML prediction failure"),
                              static_cast<std::size_t>(expect_ane ? 2 : 1));
            BOOST_CHECK(warnings.find("no fallback backend is available") != std::string::npos);
            if (expect_ane)
                BOOST_CHECK(warnings.find("switched to CoreML CPUOnly") != std::string::npos);
            const auto failed = detector->quality_metrics();
            BOOST_CHECK(backend_info(failed, "failed"));
            BOOST_CHECK_EQUAL(switch_count(failed), expected_switches);
            next_warnings = capture_stderr([&] {
                BOOST_CHECK_THROW(detector->detect(text, spans), camo::InferenceFailed);
            });
            const auto stable = detector->quality_metrics();
            BOOST_CHECK(backend_info(stable, "failed"));
            BOOST_CHECK_EQUAL(switch_count(stable), expected_switches);
        }
        BOOST_CHECK(next_warnings.find("NER Core ML") == std::string::npos);
    }
}
#endif
#endif
