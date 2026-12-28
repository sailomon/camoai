// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#pragma once

#ifdef CAMOAI_WITH_ONNX

#include "detail.hpp"
#include "ner/ner.hpp"
#ifdef CAMOAI_WITH_COREML
#include "ner/coreml_model.hpp"
#endif

#include <onnxruntime_cxx_api.h>

#include <array>
#include <atomic>
#include <cstddef>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace camo::detail {

class BertDetector final : public EntityDetector {
    mutable Ort::Env env_{ORT_LOGGING_LEVEL_FATAL, "CamoAI"};
    struct InputBinding {
        enum class Role { ids, mask, types } role;
        std::string name;
    };
    struct OnnxRuntime {
        std::unique_ptr<Ort::Session> session;
        std::vector<InputBinding> inputs;
        std::string output_name;
    };
    enum class BackendKind { onnx, coreml_ane, coreml_cpu, onnx_fallback, failed };
    std::unique_ptr<Tokenizer> tokenizer_;
    std::vector<Label> labels_;
    std::size_t window_;
    double threshold_;
    double continuation_margin_ = 0;
    std::shared_ptr<WorkSharing> workers_;
    Json options_;
    std::filesystem::path model_path_;
    std::filesystem::path fallback_model_path_;
    bool has_fallback_model_ = false;
    std::string backend_setting_ = "auto";
    unsigned intra_threads_ = 1;
    int64_t pad_token_id_ = 0;
    mutable std::mutex backend_mutex_;
    mutable BackendKind backend_kind_ = BackendKind::onnx;
    mutable std::shared_ptr<OnnxRuntime> onnx_primary_;
    mutable std::shared_ptr<OnnxRuntime> onnx_fallback_;
#ifdef CAMOAI_WITH_COREML
    mutable std::shared_ptr<CoreMlModel> coreml_;
    mutable std::shared_ptr<CoreMlModel> coreml_cpu_fallback_;
#endif
    mutable std::atomic_size_t backend_switches_{0};
    mutable std::atomic_size_t inferences_{0};
    mutable WindowCache window_cache_;
    bool record_id_active_ = false;
    std::size_t record_id_label_ = 0;
    bool recheck_enabled_ = true;
    std::size_t recheck_max_fragments_ = 4;
    std::size_t recheck_context_chars_ = 128;
    unsigned recheck_timeout_ms_ = 50;
    double recheck_margin_ = 0.1;
    mutable std::atomic_size_t recheck_fragments_{0};
    mutable std::atomic_size_t recheck_timeouts_{0};
    mutable std::atomic_size_t recheck_detections_{0};

    struct Probe {
        std::size_t start, end;
        std::string_view category;
        bool detected = false;
    };
    std::string quality_;

    std::shared_ptr<OnnxRuntime> load_onnx_runtime(const std::filesystem::path& file,
                                                   const Json& options) const;
    void initialize_backend(const Json& options, const std::filesystem::path& directory);
    bool degrade_coreml(const void* failed_model, std::string_view reason) const;
    void emit_warning(std::string_view message) const;
    void run_window(const std::vector<Piece>& pieces, std::size_t begin, std::size_t end,
                    std::vector<WindowToken>& tokens, Probe* probe) const;
    void evaluate(const Json& samples);
    void recheck(std::string_view text, const std::vector<WindowToken>& stitched,
                 std::vector<Detection>& decoded) const;
    void detect_person_isolated(std::string_view context, std::size_t focus_start,
                                std::size_t focus_end, std::vector<Detection>& out) const;

public:
    BertDetector(const Json& options, const std::filesystem::path& directory,
                 std::shared_ptr<WorkSharing> workers, std::string_view profile);

    std::string quality_metrics() const override;
    std::size_t active_rules() const override;
    std::size_t inferences() const override;
    bool uses_neural_engine() const override;

    static bool is_word_char(uint32_t cp);
    static std::size_t previous_char_start(std::string_view text, std::size_t position);
    static void extend_span(std::string_view text, Detection& span);

    void detect(std::string_view text, std::vector<Detection>& matches) const override;
};

} // namespace camo::detail

#endif
