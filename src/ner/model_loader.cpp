// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "detail.hpp"
#ifdef CAMOAI_WITH_ONNX
#include "bert_detector.hpp"
#endif

#include <fstream>
#include <set>
#include <stdexcept>
#include <string>

namespace camo::detail {

void validate_ner_options(const Json& options) {
    if (!options.is_object()) throw std::invalid_argument("Expected a ner object");
    for (const auto& [key, value] : options.items()) {
        (void)value;
        if (!ner_option_keys.contains(key)) throw std::invalid_argument("Unknown ner option: " + key);
    }
    if (options.contains("backend")) {
        const auto& backend = options.at("backend");
        if (!backend.is_string()) throw std::invalid_argument("Expected ner.backend string");
        const auto value = backend.get_ref<const std::string&>();
        if (value != "auto" && value != "ane" && value != "cpu")
            throw std::invalid_argument("Unsupported ner.backend: " + value);
    }
    if (options.contains("fallback_model")) {
        const auto& fallback = options.at("fallback_model");
        if (!fallback.is_string() || fallback.get_ref<const std::string&>().empty())
            throw std::invalid_argument("Expected ner.fallback_model path");
    }
}

#ifdef CAMOAI_WITH_ONNX

std::vector<std::string> read_label_tags(const Json& options, const std::filesystem::path& directory,
                                         Json& metadata, bool& has_metadata) {
    has_metadata = false;
    if (options.contains("config")) {
        if (!options.at("config").is_string()) throw std::invalid_argument("Expected NER config path");
        std::ifstream input(directory / options.at("config").get<std::string>());
        if (!input) throw std::invalid_argument("Cannot open NER metadata");
        metadata = Json::parse(input);
        has_metadata = true;
        static const std::set<std::string_view> model_types{
            "bert", "xlm-roberta", "roberta", "deberta", "deberta-v2",
            "openai_privacy_filter", "modernbert"
        };
        if (!metadata.is_object() || !metadata.contains("model_type") ||
            !metadata.at("model_type").is_string() ||
            !model_types.contains(metadata.at("model_type").get_ref<const std::string&>()))
            throw std::invalid_argument("Unsupported NER model architecture metadata");
    }
    std::vector<std::string> tags;
    if (options.contains("labels")) {
        const auto& labels = options.at("labels");
        if (labels.is_array()) {
            for (const auto& entry : labels) {
                if (!entry.is_string()) throw std::invalid_argument("Expected NER label string");
                tags.push_back(entry.get<std::string>());
            }
        } else if (labels.is_object()) {
            const auto expected_keys = labels.size();
            for (std::size_t i = 0; i < expected_keys; ++i) {
                const auto key = std::to_string(i);
                if (!labels.contains(key) || !labels.at(key).is_string())
                    throw std::invalid_argument("Expected contiguous NER label ids");
                tags.push_back(labels.at(key).get<std::string>());
            }
        } else {
            throw std::invalid_argument("Expected NER labels array or id map");
        }
    } else if (has_metadata) {
        const auto& labels = metadata.at("id2label");
        if (!labels.is_object() || labels.size() < 2)
            throw std::invalid_argument("Expected token classification labels");
        const auto count = labels.size();
        for (std::size_t i = 0; i < count; ++i) {
            const auto key = std::to_string(i);
            if (!labels.contains(key) || !labels.at(key).is_string())
                throw std::invalid_argument("Expected contiguous id2label entries");
            tags.push_back(labels.at(key).get<std::string>());
        }
    } else {
        throw std::invalid_argument("Expected ner.labels or ner.config");
    }
    if (tags.size() < 2 || tags.size() > 1024)
        throw std::invalid_argument("Expected 2-1024 NER labels");
    std::set<std::string> seen;
    for (const auto& tag : tags) {
        if (!seen.insert(tag).second) throw std::invalid_argument("Duplicate NER label");
        if (tag == "O") continue;
        if (tag.size() < 3 || (tag[0] != 'B' && tag[0] != 'I' && tag[0] != 'E' && tag[0] != 'S') ||
            tag[1] != '-' || tag.substr(2).empty())
            throw std::invalid_argument("Expected BIO or BIOES labels");
    }
    return tags;
}

Detector load_single_model(const Json& options, const std::filesystem::path& directory,
                           std::shared_ptr<WorkSharing> workers, std::string_view profile) {
    if (options.contains("max_tokens") && !options.at("max_tokens").is_number_unsigned())
        throw std::invalid_argument("Expected an integer ner.max_tokens");
    if (options.contains("threshold") && !options.at("threshold").is_number())
        throw std::invalid_argument("Expected ner.threshold number");
    if (options.contains("model") && !options.at("model").is_string())
        throw std::invalid_argument("Expected ner.model path");
    if (options.contains("fallback_model") && !options.at("fallback_model").is_string())
        throw std::invalid_argument("Expected ner.fallback_model path");
    return std::make_shared<BertDetector>(options, directory, std::move(workers), profile);
}

#endif

} // namespace camo::detail
