// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "detail.hpp"
#include "ner/ner.hpp"

#include "core/json.hpp"

#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace camo {
using Json = camo::Json;

#ifdef CAMOAI_WITH_ONNX
namespace {

class CompositeDetector final : public EntityDetector {
    std::vector<Detector> detectors_;
public:
    explicit CompositeDetector(std::vector<Detector> detectors) : detectors_(std::move(detectors)) {}

    std::string quality_metrics() const override {
        std::string result;
        for (const auto& detector : detectors_) result += detector->quality_metrics();
        return result;
    }

    std::size_t active_rules() const override {
        std::size_t total = 0;
        for (const auto& detector : detectors_) total += detector->active_rules();
        return total;
    }

    std::size_t inferences() const override {
        std::size_t total = 0;
        for (const auto& detector : detectors_) total += detector->inferences();
        return total;
    }

    bool uses_neural_engine() const override {
        if (detectors_.empty()) return false;
        for (const auto& detector : detectors_)
            if (!detector->uses_neural_engine()) return false;
        return true;
    }

    void detect(std::string_view text, std::vector<Detection>& matches) const override {
        for (const auto& detector : detectors_) detector->detect(text, matches);
    }
};

} // namespace
#endif

Detector load_ner(const Json& options, const std::filesystem::path& directory,
                  std::shared_ptr<WorkSharing> workers, std::string_view profile) {
    if (!options.is_object()) throw std::invalid_argument("Expected a ner object");
    if (options.contains("models")) {
        if (options.size() != 1) throw std::invalid_argument("ner.models cannot be combined with other ner options");
        const auto& models = options.at("models");
        if (!models.is_object() || models.empty() || models.size() > 16)
            throw std::invalid_argument("Expected 1-16 named NER models");
        for (const auto& [name, spec] : models.items()) {
            if (name.empty() || name.size() > 64 ||
                name.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-") != std::string::npos)
                throw std::invalid_argument("Invalid NER model name");
            detail::validate_ner_options(spec);
            if (spec.contains("models")) throw std::invalid_argument("Nested ner.models are not supported");
        }
#ifdef CAMOAI_WITH_ONNX
        std::vector<Detector> detectors;
        detectors.reserve(models.size());
        for (const auto& [name, spec] : models.items()) {
            (void)name;
            detectors.push_back(detail::load_single_model(spec, directory, workers, profile));
        }
        if (detectors.size() == 1) return detectors.front();
        return std::make_shared<CompositeDetector>(std::move(detectors));
#else
        throw std::runtime_error("NER requires a build with CAMOAI_ONNXRUNTIME_ROOT");
#endif
    }
    detail::validate_ner_options(options);
#ifdef CAMOAI_WITH_ONNX
    return detail::load_single_model(options, directory, std::move(workers), profile);
#else
    throw std::runtime_error("NER requires a build with CAMOAI_ONNXRUNTIME_ROOT");
#endif
}

std::vector<NerToken> tokenize_ner_file(const std::filesystem::path& tokenizer_path,
                                        std::string_view text) {
#ifdef CAMOAI_WITH_ONNX
    std::unique_ptr<detail::Tokenizer> tokenizer;
    if (tokenizer_path.extension() == ".json") tokenizer = std::make_unique<detail::UnigramTokenizer>(tokenizer_path);
    else tokenizer = std::make_unique<detail::WordPiece>(tokenizer_path);
    std::vector<NerToken> result;
    for (const auto& piece : tokenizer->tokenize(text))
        result.push_back({piece.id, piece.start, piece.end});
    return result;
#else
    (void)tokenizer_path;
    (void)text;
    throw std::runtime_error("NER requires a build with CAMOAI_ONNXRUNTIME_ROOT");
#endif
}

} // namespace camo
