// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <filesystem>
#include <cctype>
#include <cstdint>
#include <map>
#include <string>
#include <memory>
#include "core/json.hpp"
#include <stdexcept>
#include <string_view>
#include <vector>

namespace camo {

class WorkSharing;

struct DetectionCounts {
    std::map<std::string, std::size_t> types;
    std::size_t hits{}, misses{}, waits{}, regex{}, ner{}, masked{}, redacted{};
    std::size_t flagged{};
    std::size_t would_masked{}, would_redacted{}, would_blocked{}, would_routed{}, would_flagged{}, shadow_errors{};
};

enum class DetectionSource : unsigned char {
    regex = 0,
    validator = 1,
    context = 2,
    ner = 3,
    repeated = 4
};

inline std::string canonical_detection_label(std::string_view category) {
    if (category == "PER" || category == "PERSON" || category == "NAME") return "person";
    std::string label;
    label.reserve(category.size());
    for (const unsigned char c : category)
        label.push_back(static_cast<char>(std::tolower(c)));
    return label;
}

struct Detection {
    std::size_t start;
    std::size_t end;
    bool redact = false;
    bool block = false;
    unsigned group = 0;
    float confidence = 1.0f;
    DetectionSource source = DetectionSource::regex;
    bool flag = false;
    std::string label;
};

struct PolicyBlocked : std::runtime_error {
    PolicyBlocked() : std::runtime_error("Request blocked by local policy") {}
};

struct ProtectedField : PolicyBlocked {
    enum class Kind { key, signed_history, opaque, encoded, identifier };
    Kind kind;
    explicit ProtectedField(Kind reason) : kind(reason) {}
};

struct InferenceFailed : std::runtime_error {
    InferenceFailed() : std::runtime_error("Local NER inference failed") {}
};

class EntityDetector {
public:
    virtual ~EntityDetector() = default;
    virtual std::string quality_metrics() const { return {}; }
    virtual std::size_t active_rules() const { return 0; }
    virtual std::size_t inferences() const { return 0; }
    // True only when inference runs on Apple Neural Engine (Core ML CPUAndNeuralEngine).
    virtual bool uses_neural_engine() const { return false; }
    virtual void detect(std::string_view text, std::vector<Detection>& matches) const = 0;
};

using Detector = std::shared_ptr<const EntityDetector>;
Detector load_ner(const camo::Json& options, const std::filesystem::path& directory,
                  std::shared_ptr<WorkSharing> workers = {}, std::string_view profile = {});

struct NerToken {
    std::int64_t id;
    std::size_t start;
    std::size_t end;
};
std::vector<NerToken> tokenize_ner_file(const std::filesystem::path& tokenizer,
                                        std::string_view text);

} // namespace camo
