// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#ifdef CAMOAI_WITH_ONNX
#include "bert_detector.hpp"

#include "core/json.hpp"

#include <algorithm>
#include <cstdio>
#include <fstream>
#include <memory>
#include <set>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace camo::detail {

BertDetector::BertDetector(const Json& options, const std::filesystem::path& directory,
                           std::shared_ptr<WorkSharing> workers, std::string_view profile)
    : tokenizer_(load_tokenizer(options, directory)),
      window_(options.value("max_tokens", std::size_t{512})), threshold_(options.value("threshold", 0.85)),
      workers_(std::move(workers)) {
    static const std::set<std::string_view> profiles{"balanced", "strict", "maximum"};
    if (!profile.empty() && !profiles.contains(profile))
        throw std::invalid_argument("Unknown privacy profile");
    auto category_kind = [](std::string_view category) {
        if (category == "PERSON" || category == "PER" || category == "CONTACT" ||
            category == "ADDRESS" || category == "GOV_ID" || category == "FINANCIAL" ||
            category == "NETWORK_ID" || category == "RECORD_ID" || category == "DATE_OF_BIRTH" ||
            category == "SECRET") return 1;
        if (category == "ORGANIZATION" || category == "ORGANISATION" || category == "ORG" ||
            category == "LOCATION" || category == "LOC" || category == "DATE" ||
            category == "AGE" || category == "DEMOGRAPHIC" || category == "OTHER" ||
            category == "MISC") return 2;
        return 0;
    };
    const auto actions = options.value("actions", Json::object());
    if (!actions.is_object() || window_ < 8 || window_ > 512 || threshold_ < 0 || threshold_ > 1) {
        throw std::invalid_argument("Invalid NER options");
    }
    if (options.contains("recheck")) {
        const auto& recheck = options.at("recheck");
        if (!recheck.is_object()) throw std::invalid_argument("Expected ner.recheck object");
        for (const auto& [key, value] : recheck.items()) {
            (void)value;
            if (key != "enabled" && key != "max_fragments" && key != "context_chars" &&
                key != "timeout_ms" && key != "margin")
                throw std::invalid_argument("Unknown ner.recheck setting: " + key);
        }
        if (recheck.contains("enabled")) {
            if (!recheck.at("enabled").is_boolean())
                throw std::invalid_argument("Expected ner.recheck.enabled boolean");
            recheck_enabled_ = recheck.at("enabled").get<bool>();
        }
        auto read_size = [&](const char* name, std::size_t fallback, std::size_t minimum, std::size_t maximum) {
            if (!recheck.contains(name)) return fallback;
            const auto& value = recheck.at(name);
            if (!value.is_number_unsigned() || value < minimum || value > maximum)
                throw std::invalid_argument(std::string("Invalid ner.recheck.") + name);
            return value.get<std::size_t>();
        };
        recheck_max_fragments_ = read_size("max_fragments", 4, 0, 64);
        recheck_context_chars_ = read_size("context_chars", 128, 16, 2048);
        recheck_timeout_ms_ = static_cast<unsigned>(read_size("timeout_ms", 50, 1, 5000));
        if (recheck.contains("margin")) {
            const auto& value = recheck.at("margin");
            if (!value.is_number() || value <= 0 || value > 0.5)
                throw std::invalid_argument("Expected ner.recheck.margin between 0 and 0.5");
            recheck_margin_ = value.get<double>();
        }
    }
    static const std::set<std::string_view> architectures{
        "token_classification", "bert", "bert_token_classification",
        "xlmr", "xlm-r", "xlm-roberta", "roberta", "deberta", "deberta-v2",
        "openai_privacy_filter"
    };
    if (options.contains("architecture")) {
        if (!options.at("architecture").is_string() ||
            !architectures.contains(options.at("architecture").get_ref<const std::string&>()))
            throw std::invalid_argument("Unsupported NER architecture");
    }
    Action profile_fallback = profile == "strict" || profile == "maximum" ? Action::mask : Action::allow;
    const auto fallback = options.contains("default_action")
        ? parse_action(options.value("default_action", "mask"))
        : (profile.empty() ? Action::mask : profile_fallback);
    Json metadata;
    bool has_metadata = false;
    const auto tags = read_label_tags(options, directory, metadata, has_metadata);
    if (has_metadata) {
        const auto configured_window = metadata.value("max_position_embeddings", std::size_t{512});
        if (window_ > configured_window)
            throw std::invalid_argument("NER max_tokens exceeds model position limit");
    }
    if (options.contains("continuation_margin")) {
        const auto& margin = options.at("continuation_margin");
        if (!margin.is_number() || !(margin >= 0 && margin <= 1))
            throw std::invalid_argument("Expected ner.continuation_margin between 0 and 1");
        continuation_margin_ = margin.get<double>();
    }
    auto thresholds = options.value("thresholds", Json::object());
    if (!thresholds.is_object()) throw std::invalid_argument("Expected ner.thresholds object");
    auto exceptions = options.value("exceptions", Json::object());
    if (!exceptions.is_object()) throw std::invalid_argument("Expected ner.exceptions object");
    auto unused = actions;
    for (std::size_t i = 0; i < tags.size(); ++i) {
        const auto& tag = tags[i];
        if (tag == "O") {
            labels_.push_back({tag, Action::allow});
            continue;
        }
        const auto category = tag.substr(2);
        const auto overrides = options.find("thresholds");
        double cutoff = threshold_;
        if (overrides != options.end() && overrides->contains(category)) {
            const auto& value = overrides->at(category);
            if (!value.is_number() || !(value >= 0 && value <= 1))
                throw std::invalid_argument("Expected NER threshold between 0 and 1");
            cutoff = value.get<double>();
            thresholds.erase(category);
        }
        unused.erase(category);
        Action action = fallback;
        if (actions.contains(category)) {
            action = parse_action(actions.at(category).get<std::string>());
        } else if (!profile.empty()) {
            const auto kind = category_kind(category);
            if (profile == "balanced") {
                if (kind == 1) action = category == "SECRET" ? Action::redact : Action::mask;
                else if (kind == 2) action = Action::allow;
            } else if (profile == "strict") {
                if (category == "SECRET") action = Action::redact;
                else if (kind == 1) action = Action::mask;
                else if (kind == 2) action = category == "OTHER" || category == "MISC" ? Action::allow : Action::mask;
            } else if (profile == "maximum") {
                if (category == "SECRET") action = Action::redact;
                else if (kind == 1 || kind == 2) action = Action::mask;
            }
        }
        labels_.push_back({tag, action, cutoff});
        if (options.contains("exceptions") && options.at("exceptions").contains(category)) {
            const auto& words = options.at("exceptions").at(category);
            if (!words.is_array() || words.empty() || words.size() > 1024 || labels_.back().action == Action::allow)
                throw std::invalid_argument("Expected 1-1024 exceptions for an active NER category");
            for (const auto& entry : words) {
                const auto& word = entry.get_ref<const std::string&>();
                if (word.empty() || word.size() > 256 || !labels_.back().exceptions.insert(word).second)
                    throw std::invalid_argument("Invalid or duplicate NER exception");
                const auto pieces = tokenizer_->tokenize(word);
                if (pieces.empty() || pieces.front().word != word)
                    throw std::invalid_argument("NER exceptions must be single words");
            }
            exceptions.erase(category);
        }
    }
    if (!exceptions.empty()) throw std::invalid_argument("Unknown NER exception category");
    if (!thresholds.empty()) throw std::invalid_argument("Unknown NER threshold category");
    if (!unused.empty()) throw std::invalid_argument("Unknown NER label: " + unused.begin().key());
    for (std::size_t i = 0; i < labels_.size(); ++i) {
        const auto& label = labels_[i];
        if (label.action == Action::allow) continue;
        const std::string_view tag = label.tag;
        if (tag.size() > 2 && tag.substr(2) == "RECORD_ID") {
            record_id_active_ = true;
            record_id_label_ = i;
            break;
        }
    }
    unsigned intra = std::clamp(std::thread::hardware_concurrency(), 1u, 4u);
    if (options.contains("intra_op_threads")) {
        const auto& value = options.at("intra_op_threads");
        if (!value.is_number_integer() || value < 1 || value > 64)
            throw std::invalid_argument("Expected an integer ner.intra_op_threads from 1 to 64");
        intra = value.get<unsigned>();
    }
    intra_threads_ = intra;
    if (has_metadata && metadata.contains("pad_token_id")) {
        const auto& pad = metadata.at("pad_token_id");
        if (!pad.is_number_integer() || pad.get<int64_t>() < 0)
            throw std::invalid_argument("Invalid NER metadata pad_token_id");
        pad_token_id_ = pad.get<int64_t>();
    }
    if (!options.contains("model") || !options.at("model").is_string() ||
        options.at("model").get_ref<const std::string&>().empty())
        throw std::invalid_argument("Missing NER model path");
    options_ = options;
    initialize_backend(options, directory);
    std::vector<WindowToken> warmup;
    run_window({}, 0, 0, warmup, nullptr);
    if (options.contains("verified_samples")) evaluate(options.at("verified_samples"));
}

std::shared_ptr<BertDetector::OnnxRuntime> BertDetector::load_onnx_runtime(
    const std::filesystem::path& file, const Json& options) const {
    auto runtime = std::make_shared<OnnxRuntime>();
    Ort::SessionOptions settings;
    settings.SetIntraOpNumThreads(static_cast<int>(intra_threads_));
    settings.SetInterOpNumThreads(1);
    try {
        runtime->session = std::make_unique<Ort::Session>(env_, file.c_str(), settings);
    } catch (const Ort::Exception& error) {
        throw std::invalid_argument("Cannot load NER ONNX model: " + std::string(error.what()));
    }
    Ort::AllocatorWithDefaultOptions allocator;
    std::vector<std::string> model_inputs;
    for (std::size_t i = 0; i < runtime->session->GetInputCount(); ++i)
        model_inputs.push_back(runtime->session->GetInputNameAllocated(i, allocator).get());
    std::set<std::string> input_names;
    Json input_config;
    if (options.contains("inputs")) {
        input_config = options.at("inputs");
        if (!input_config.is_object())
            throw std::invalid_argument("Expected ner.inputs object");
        for (const auto& [role, name] : input_config.items()) {
            if (role != "input_ids" && role != "attention_mask" && role != "token_type_ids")
                throw std::invalid_argument("Unknown NER input role: " + role);
            if (!name.is_string() || name.get_ref<const std::string&>().empty())
                throw std::invalid_argument("Expected NER input tensor name");
            if (!input_names.insert(name.get<std::string>()).second)
                throw std::invalid_argument("Duplicate NER input tensor name");
        }
        if (input_config.size() != input_names.size())
            throw std::invalid_argument("Duplicate NER input tensor name");
    }
    auto bind = [&](const char* role, InputBinding::Role kind, bool required) {
        std::string name = role;
        if (input_config.is_object() && input_config.contains(role)) {
            name = input_config.at(role).get<std::string>();
        } else if (input_config.is_object()) {
            if (std::find(model_inputs.begin(), model_inputs.end(), name) == model_inputs.end()) {
                if (required) throw std::invalid_argument(std::string("Missing NER model input: ") + name);
                return;
            }
        }
        if (std::find(model_inputs.begin(), model_inputs.end(), name) == model_inputs.end()) {
            if (required) throw std::invalid_argument(std::string("Missing NER model input: ") + name);
            return;
        }
        runtime->inputs.push_back({kind, name});
    };
    if (input_config.is_object()) {
        bind("input_ids", InputBinding::Role::ids, true);
        if (input_config.contains("attention_mask")) bind("attention_mask", InputBinding::Role::mask, false);
        if (input_config.contains("token_type_ids")) bind("token_type_ids", InputBinding::Role::types, false);
        for (const auto& name : model_inputs) {
            const auto bound = std::ranges::any_of(runtime->inputs,
                [&](const auto& binding) { return binding.name == name; });
            if (!bound) throw std::invalid_argument("Unmapped NER model input: " + name);
        }
    } else {
        bind("input_ids", InputBinding::Role::ids, true);
        bind("attention_mask", InputBinding::Role::mask, false);
        bind("token_type_ids", InputBinding::Role::types, false);
        for (const auto& name : model_inputs) {
            const auto bound = std::ranges::any_of(runtime->inputs,
                [&](const auto& binding) { return binding.name == name; });
            if (!bound) throw std::invalid_argument("Unsupported NER model input: " + name);
        }
    }
    std::vector<std::string> model_outputs;
    for (std::size_t i = 0; i < runtime->session->GetOutputCount(); ++i)
        model_outputs.push_back(runtime->session->GetOutputNameAllocated(i, allocator).get());
    if (model_outputs.empty()) throw std::invalid_argument("NER model has no outputs");
    std::string configured_output;
    if (options.contains("output")) {
        if (!options.at("output").is_string())
            throw std::invalid_argument("Expected NER output tensor name");
        configured_output = options.at("output").get<std::string>();
    }
    if (options.contains("outputs")) {
        const auto& outputs = options.at("outputs");
        if (!outputs.is_object() || outputs.size() != outputs.count("logits") ||
            !outputs.at("logits").is_string())
            throw std::invalid_argument("Expected ner.outputs.logits");
        if (!configured_output.empty()) throw std::invalid_argument("Specify only one NER output");
        configured_output = outputs.at("logits").get<std::string>();
    }
    if (configured_output.empty()) {
        runtime->output_name = model_outputs.front();
    } else {
        if (std::find(model_outputs.begin(), model_outputs.end(), configured_output) == model_outputs.end())
            throw std::invalid_argument("Unknown NER output tensor: " + configured_output);
        runtime->output_name = configured_output;
    }
    return runtime;
}

void BertDetector::emit_warning(std::string_view message) const {
    std::fprintf(stderr, "CamoAI: %.*s\n", static_cast<int>(message.size()), message.data());
    std::fflush(stderr);
}

void BertDetector::initialize_backend(const Json& options, const std::filesystem::path& directory) {
    backend_setting_ = options.value("backend", std::string("auto"));
    if (backend_setting_ != "auto" && backend_setting_ != "ane" && backend_setting_ != "cpu")
        throw std::invalid_argument("Unsupported ner.backend: " + backend_setting_);
    model_path_ = directory / options.at("model").get<std::string>();
    const auto extension = model_path_.extension().string();
    const bool coreml_model = extension == ".mlpackage" || extension == ".mlmodelc";
    const bool onnx_model = extension == ".onnx";
    if (!coreml_model && !onnx_model)
        throw std::invalid_argument("Unsupported NER model type: " + extension);
    if (backend_setting_ == "ane" && !coreml_model)
        throw std::invalid_argument("ner.backend=ane requires a Core ML model");
    if (options.contains("fallback_model")) {
        if (!options.at("fallback_model").is_string() ||
            options.at("fallback_model").get_ref<const std::string&>().empty())
            throw std::invalid_argument("Expected ner.fallback_model path");
        if (!coreml_model)
            throw std::invalid_argument("ner.fallback_model requires a Core ML model");
        fallback_model_path_ = directory / options.at("fallback_model").get<std::string>();
        if (fallback_model_path_.extension() != ".onnx")
            throw std::invalid_argument("ner.fallback_model must be an ONNX model");
        has_fallback_model_ = true;
    }
    if (coreml_model) {
        if (options.contains("inputs")) {
            const auto& inputs = options.at("inputs");
            if (!inputs.is_object()) throw std::invalid_argument("Expected ner.inputs object");
            for (const auto& [role, name] : inputs.items()) {
                if (role != "input_ids" && role != "attention_mask" && role != "token_type_ids")
                    throw std::invalid_argument("Unknown NER input role: " + role);
                if (!name.is_string() || name.get_ref<const std::string&>() != role)
                    throw std::invalid_argument("NER Core ML input must be named " + role);
            }
        }
        if (options.contains("output")) {
            if (!options.at("output").is_string() || options.at("output").get_ref<const std::string&>() != "logits")
                throw std::invalid_argument("NER Core ML output must be logits");
        }
        if (options.contains("outputs")) {
            const auto& outputs = options.at("outputs");
            if (!outputs.is_object() || outputs.size() != outputs.count("logits") ||
                !outputs.at("logits").is_string() ||
                outputs.at("logits").get_ref<const std::string&>() != "logits")
                throw std::invalid_argument("NER Core ML output must be logits");
            if (options.contains("output"))
                throw std::invalid_argument("Specify only one NER output");
        }
    }
    auto load_fallback = [&]() {
        try {
            return load_onnx_runtime(fallback_model_path_, options);
        } catch (const std::exception& error) {
            throw std::invalid_argument("Cannot load NER fallback model: " + std::string(error.what()));
        }
    };
    if (onnx_model) {
        onnx_primary_ = load_onnx_runtime(model_path_, options);
        backend_kind_ = BackendKind::onnx;
        return;
    }
#ifdef CAMOAI_WITH_COREML
    const bool prefer_ane = backend_setting_ == "ane" ||
                            (backend_setting_ == "auto" && CoreMlModel::ane_available());
#else
    const bool prefer_ane = false;
#endif
#ifdef CAMOAI_WITH_COREML
    if (!std::filesystem::exists(model_path_)) {
        if (has_fallback_model_) {
            onnx_fallback_ = load_fallback();
            backend_kind_ = BackendKind::onnx_fallback;
            ++backend_switches_;
            emit_warning("NER Core ML model not found; using ONNX fallback");
            return;
        }
        throw std::invalid_argument("Cannot load NER Core ML model: model file not found");
    }
    bool used_ane = false;
    CoreMlError error_kind = CoreMlError::unavailable;
    std::string load_error;
    auto coreml = CoreMlModel::load(model_path_, prefer_ane, window_, labels_.size(),
                                    used_ane, error_kind, load_error);
    if (!coreml && error_kind == CoreMlError::unavailable && prefer_ane) {
        const std::string first_error = load_error;
        bool cpu_used_ane = false;
        CoreMlError cpu_error_kind = CoreMlError::unavailable;
        std::string cpu_error;
        auto cpu = CoreMlModel::load(model_path_, false, window_, labels_.size(),
                                     cpu_used_ane, cpu_error_kind, cpu_error);
        if (cpu) {
            coreml_cpu_fallback_ = std::move(cpu);
            coreml_ = coreml_cpu_fallback_;
            backend_kind_ = BackendKind::coreml_cpu;
            ++backend_switches_;
            emit_warning("NER Core ML Neural Engine unavailable (" + first_error +
                         "); using CoreML CPUOnly");
        } else if (cpu_error_kind == CoreMlError::incompatible) {
            throw std::invalid_argument("Invalid NER Core ML model: " + cpu_error);
        } else {
            error_kind = cpu_error_kind;
            load_error = cpu_error;
        }
    }
    if (coreml) {
        if (used_ane) {
            coreml_ = std::move(coreml);
            coreml_cpu_fallback_.reset();
            backend_kind_ = BackendKind::coreml_ane;
        } else {
            coreml_cpu_fallback_ = std::move(coreml);
            coreml_ = coreml_cpu_fallback_;
            backend_kind_ = BackendKind::coreml_cpu;
            if (prefer_ane) {
                ++backend_switches_;
                emit_warning("NER Neural Engine unavailable; using CoreML CPUOnly");
            }
        }
        return;
    }
    if (backend_kind_ == BackendKind::coreml_cpu) return;
    if (error_kind == CoreMlError::incompatible)
        throw std::invalid_argument("Invalid NER Core ML model: " + load_error);
    if (has_fallback_model_) {
        onnx_fallback_ = load_fallback();
        backend_kind_ = BackendKind::onnx_fallback;
        ++backend_switches_;
        emit_warning("NER Core ML model unavailable (" + load_error + "); using ONNX fallback");
        return;
    }
    throw std::invalid_argument("Cannot load NER Core ML model: " + load_error);
#else
    (void)prefer_ane;
    if (has_fallback_model_) {
        onnx_fallback_ = load_fallback();
        backend_kind_ = BackendKind::onnx_fallback;
        ++backend_switches_;
        emit_warning("NER Core ML support is unavailable in this build; using ONNX fallback");
        return;
    }
    throw std::invalid_argument("NER Core ML model requires an Apple Core ML build");
#endif
}

bool BertDetector::degrade_coreml(const void* failed_model, std::string_view reason) const {
    std::lock_guard lock(backend_mutex_);
    if (backend_kind_ == BackendKind::failed) return false;
    if (backend_kind_ == BackendKind::onnx || backend_kind_ == BackendKind::onnx_fallback) return true;
#ifdef CAMOAI_WITH_COREML
    if (!coreml_ || failed_model != coreml_.get()) return true;
#else
    (void)failed_model;
#endif
#ifdef CAMOAI_WITH_COREML
    if (backend_kind_ == BackendKind::coreml_ane) {
        bool used_ane = false;
        CoreMlError error_kind = CoreMlError::unavailable;
        std::string error;
        auto cpu = CoreMlModel::load(model_path_, false, window_, labels_.size(),
                                     used_ane, error_kind, error);
        if (cpu) {
            coreml_cpu_fallback_ = std::move(cpu);
            coreml_ = coreml_cpu_fallback_;
            backend_kind_ = BackendKind::coreml_cpu;
            ++backend_switches_;
            emit_warning("NER Core ML Neural Engine inference failed (" + std::string(reason) +
                         "); switched to CoreML CPUOnly");
            return true;
        }
    }
#endif
    if (!onnx_fallback_ && has_fallback_model_) {
        try {
            onnx_fallback_ = load_onnx_runtime(fallback_model_path_, options_);
        } catch (...) {
            onnx_fallback_.reset();
        }
    }
    if (onnx_fallback_) {
#ifdef CAMOAI_WITH_COREML
        coreml_.reset();
        coreml_cpu_fallback_.reset();
#endif
        backend_kind_ = BackendKind::onnx_fallback;
        ++backend_switches_;
        emit_warning("NER Core ML inference failed (" + std::string(reason) +
                     "); switched to ONNX CPU fallback");
        return true;
    }
#ifdef CAMOAI_WITH_COREML
    coreml_.reset();
    coreml_cpu_fallback_.reset();
#endif
    backend_kind_ = BackendKind::failed;
    ++backend_switches_;
    emit_warning("NER Core ML inference failed (" + std::string(reason) +
                 "); no fallback backend is available");
    return false;
}

std::string BertDetector::quality_metrics() const {
    std::string backend;
    {
        std::lock_guard lock(backend_mutex_);
        switch (backend_kind_) {
            case BackendKind::onnx: backend = "onnx_cpu"; break;
            case BackendKind::coreml_ane: backend = "coreml_ane"; break;
            case BackendKind::coreml_cpu: backend = "coreml_cpu"; break;
            case BackendKind::onnx_fallback: backend = "onnx_fallback"; break;
            case BackendKind::failed: backend = "failed"; break;
        }
    }
    return quality_ +
        "camoai_ner_backend_info{backend=\"" + backend + "\"} 1\n" +
        "camoai_ner_backend_switches_total " + std::to_string(backend_switches_.load()) + "\n" +
        "camoai_ner_recheck_fragments_total " + std::to_string(recheck_fragments_.load()) + "\n" +
        "camoai_ner_recheck_timeouts_total " + std::to_string(recheck_timeouts_.load()) + "\n" +
        "camoai_ner_recheck_detections_total " + std::to_string(recheck_detections_.load()) + "\n";
}

std::size_t BertDetector::active_rules() const {
    std::set<std::string> categories;
    for (const auto& label : labels_) {
        if (label.action != Action::allow) categories.insert(label.tag.substr(2));
    }
    return categories.size();
}

std::size_t BertDetector::inferences() const { return inferences_; }

bool BertDetector::uses_neural_engine() const {
    std::lock_guard lock(backend_mutex_);
    return backend_kind_ == BackendKind::coreml_ane;
}

} // namespace camo::detail
#endif
