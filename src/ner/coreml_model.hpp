// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#pragma once

#ifdef CAMOAI_WITH_COREML

#include <cstdint>
#include <filesystem>
#include <memory>
#include <string>
#include <vector>

namespace camo::detail {

enum class CoreMlError {
    none,
    unavailable,
    incompatible
};

// Opaque Objective-C++ wrapper for a fixed-shape token classification Core ML
// model. Inputs are padded to the model sequence length by the caller/wrapper;
// logits are returned as float32 in [sequence, labels] row-major order.
class CoreMlModel {
public:
    ~CoreMlModel();
    CoreMlModel(const CoreMlModel&) = delete;
    CoreMlModel& operator=(const CoreMlModel&) = delete;

    // Compiles/loads the model and validates its input/output shapes and label
    // count. `prefer_ane` requests CPU+NeuralEngine when available on macOS
    // ARM64; `used_ane` reports whether that compute unit configuration was
    // selected. Incompatible model shapes/features are reported distinctly from
    // unavailable/load failures so callers can decide whether to fall back.
    static std::unique_ptr<CoreMlModel> load(const std::filesystem::path& path,
                                             bool prefer_ane,
                                             std::size_t expected_tokens,
                                             std::size_t expected_labels,
                                             bool& used_ane,
                                             CoreMlError& error_kind,
                                             std::string& error);

    std::size_t sequence_length() const;
    std::size_t label_count() const;

    // `ids` and `mask` must contain exactly sequence_length() entries.
    bool predict(const std::vector<int64_t>& ids, const std::vector<int64_t>& mask,
                 std::vector<float>& logits, std::string& error);

    // True when this platform can request Core ML CPU+NeuralEngine compute.
    static bool ane_available();

private:
    struct Impl;
    explicit CoreMlModel(std::unique_ptr<Impl> impl);
    std::unique_ptr<Impl> impl_;
};

} // namespace camo::detail

#endif
