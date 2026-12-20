#ifdef CAMOAI_WITH_ONNX
#include "bert_detector.hpp"
#include "ner_context.hpp"
#include "work_sharing.hpp"

#ifdef CAMOAI_TEST_NER_TRACE
#include <iomanip>
#include <iostream>
#endif

#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <cmath>
#include <fstream>
#include <map>
#include <memory>
#include <set>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace camo::detail {

void BertDetector::run_window(const std::vector<Piece>& pieces, std::size_t begin, std::size_t end,
                              std::vector<WindowToken>& tokens, Probe* probe) const {
    const auto count = end - begin + 2;
    std::vector<int64_t> ids{tokenizer_->cls()};
    ids.reserve(count);
    for (auto i = begin; i < end; ++i) ids.push_back(pieces[i].id);
    ids.push_back(tokenizer_->sep());
    std::vector<int64_t> attention(count, 1);
    std::vector<int64_t> segments(count, 0);
    const std::array<int64_t, 2> shape{1, static_cast<int64_t>(count)};
    auto memory = Ort::MemoryInfo::CreateCpu(OrtArenaAllocator, OrtMemTypeDefault);
    std::vector<Ort::Value> tensors;
    std::vector<const char*> names;
    for (const auto& binding : inputs_) {
        names.push_back(binding.name.c_str());
        auto& data = binding.role == InputBinding::Role::ids ? ids :
            binding.role == InputBinding::Role::mask ? attention : segments;
        tensors.push_back(Ort::Value::CreateTensor<int64_t>(memory, data.data(), count, shape.data(), shape.size()));
    }
    const char* output = output_name_.c_str();
    auto result = session_.Run(Ort::RunOptions{nullptr}, names.data(), tensors.data(), names.size(), &output, 1);
    const auto info = result.front().GetTensorTypeAndShapeInfo();
    const auto dims = info.GetShape();
    if (info.GetElementType() != ONNX_TENSOR_ELEMENT_DATA_TYPE_FLOAT || dims.size() != 3 ||
        dims[0] != 1 || dims[1] != static_cast<int64_t>(count) ||
        dims[2] != static_cast<int64_t>(labels_.size())) throw InferenceFailed();
    const auto* logits = result.front().GetTensorData<float>();
    ::camoai::detail::ContinuationContext context;
    for (auto i = begin; i < end; ++i) {
        const auto* scores = logits + (i - begin + 1) * labels_.size();
        const auto* best = std::max_element(scores, scores + labels_.size());
        double sum = 0;
        for (std::size_t j = 0; j < labels_.size(); ++j) sum += std::exp(scores[j] - *best);
        if (!std::isfinite(sum)) throw InferenceFailed();
        const auto label_index = static_cast<std::size_t>(best - scores);
        const auto& label = labels_[label_index];
        const double probability = 1.0 / sum;
#ifdef CAMOAI_TEST_NER_TRACE
        if (!probe) std::cout << begin << ' ' << i << ' ' << label_index << ' '
                              << std::setprecision(17) << probability << '\n';
#endif
        const bool eligible = label.action != Action::allow && !label.exceptions.contains(pieces[i].word);
        const bool active = continuation_margin_ == 0 ? eligible && probability >= label.threshold :
            context.accept(label.tag, probability, label.threshold, continuation_margin_, eligible,
                           pieces[i].start < pieces[i].end);
        if (probe) {
            if (active && pieces[i].start < probe->end && pieces[i].end > probe->start &&
                std::string_view(label.tag).substr(2) == probe->category)
                probe->detected = true;
            continue;
        }
        if (active && label.action == Action::block) throw PolicyBlocked();
        if (pieces[i].start == pieces[i].end) continue;
        tokens.push_back({pieces[i].start, pieces[i].end, label_index, active, probability});
    }
}

// Evaluate one reviewed word/category pair per sample, outside live traffic.
void BertDetector::evaluate(const Json& samples) {
    if (!samples.is_array() || samples.empty() || samples.size() > 128)
        throw std::invalid_argument("Expected 1-128 verified NER samples");
    struct Stats { std::size_t tp = 0, fp = 0, tn = 0, fn = 0; };
    std::size_t tp = 0, fp = 0, tn = 0, fn = 0;
    std::map<std::pair<std::string, std::string>, Stats> groups;
    std::set<std::array<std::string,3>> seen;
    for (const auto& sample : samples) {
        if (!sample.is_object() || !sample.contains("text") || !sample.contains("word") ||
            !sample.contains("category") || !sample.contains("expected"))
            throw std::invalid_argument("Invalid or duplicate verified NER sample");
        std::string language = "unspecified";
        if (sample.contains("language")) {
            if (!sample.at("language").is_string())
                throw std::invalid_argument("Expected verified NER sample language string");
            language = sample.at("language").get<std::string>();
            if (language.empty() || language.size() > 32 ||
                language.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-") != std::string::npos)
                throw std::invalid_argument("Invalid verified NER sample language");
        }
        const auto text = sample.at("text").get<std::string>();
        const auto word = sample.at("word").get<std::string>();
        const auto category = sample.at("category").get<std::string>();
        const auto allowed_size = sample.contains("language") ? 5u : 4u;
        if (sample.size()!=allowed_size || !sample.at("expected").is_boolean() || text.size()>2048 || word.empty() ||
            !seen.insert({text,word,category}).second ||
            std::none_of(labels_.begin(),labels_.end(),[&](const auto& label) {
                return label.action != Action::allow && label.tag.substr(2)==category;
            })) throw std::invalid_argument("Invalid or duplicate verified NER sample");
        const auto pieces = tokenizer_->tokenize(text);
        std::size_t occurrence = std::string::npos;
        std::size_t occurrences = 0;
        for (auto position = text.find(word); position != std::string::npos;
             position = text.find(word, position + 1)) {
            const auto end = position + word.size();
            if (position) {
                const auto previous = previous_char_start(text, position);
                if (is_word_char(decode_utf8(text, previous).first)) continue;
            }
            if (end < text.size() && is_word_char(decode_utf8(text, end).first)) continue;
            occurrence = position;
            ++occurrences;
        }
        if (occurrences != 1 || pieces.size()>window_-2)
            throw std::invalid_argument("Expected one unique review word in a single NER window");
        Probe probe{occurrence, occurrence + word.size(), category};
        std::vector<WindowToken> unused;
        run_window(pieces,0,pieces.size(),unused,&probe);
        auto& group = groups[{language, category}];
        if (sample.at("expected").get<bool>()) {
            if (probe.detected) { ++tp; ++group.tp; } else { ++fn; ++group.fn; }
        } else {
            if (probe.detected) { ++fp; ++group.fp; } else { ++tn; ++group.tn; }
        }
    }
    quality_ = "camoai_ner_verified_samples " + std::to_string(samples.size()) + "\n" +
        "camoai_ner_verified_false_positives " + std::to_string(fp) + "\n" +
        "camoai_ner_verified_true_negatives " + std::to_string(tn) + "\n" +
        "camoai_ner_verified_true_positives " + std::to_string(tp) + "\n" +
        "camoai_ner_verified_false_negatives " + std::to_string(fn) + "\n";
    if (fp+tn) quality_ += "camoai_ner_verified_false_positive_ratio " +
        std::to_string(static_cast<double>(fp)/(fp+tn)) + "\n";
    if (tp+fn) quality_ += "camoai_ner_verified_false_negative_ratio " +
        std::to_string(static_cast<double>(fn)/(tp+fn)) + "\n";
    for (const auto& [key, stats] : groups) {
        const auto suffix = "{language=\"" + key.first + "\",category=\"" + key.second + "\"}";
        const auto count = stats.tp + stats.fn + stats.fp + stats.tn;
        quality_ += "camoai_ner_verified_samples" + suffix + " " + std::to_string(count) + "\n" +
            "camoai_ner_verified_false_positives" + suffix + " " + std::to_string(stats.fp) + "\n" +
            "camoai_ner_verified_true_negatives" + suffix + " " + std::to_string(stats.tn) + "\n" +
            "camoai_ner_verified_true_positives" + suffix + " " + std::to_string(stats.tp) + "\n" +
            "camoai_ner_verified_false_negatives" + suffix + " " + std::to_string(stats.fn) + "\n";
        if (stats.fp + stats.tn) quality_ += "camoai_ner_verified_false_positive_ratio" + suffix + " " +
            std::to_string(static_cast<double>(stats.fp)/(stats.fp+stats.tn)) + "\n";
        if (stats.tp + stats.fn) quality_ += "camoai_ner_verified_false_negative_ratio" + suffix + " " +
            std::to_string(static_cast<double>(stats.fn)/(stats.tp+stats.fn)) + "\n";
    }
}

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
    Ort::SessionOptions settings;
    auto intra = std::clamp(std::thread::hardware_concurrency(), 1u, 4u);
    if (options.contains("intra_op_threads")) {
        const auto& value = options.at("intra_op_threads");
        if (!value.is_number_integer() || value < 1 || value > 64)
            throw std::invalid_argument("Expected an integer ner.intra_op_threads from 1 to 64");
        intra = value.get<unsigned>();
    }
    settings.SetIntraOpNumThreads(static_cast<int>(intra));
    settings.SetInterOpNumThreads(1);
    if (!options.contains("model") || !options.at("model").is_string())
        throw std::invalid_argument("Missing NER model path");
    const auto file = directory / options.at("model").get<std::string>();
    session_ = Ort::Session(env_, file.c_str(), settings);
    Ort::AllocatorWithDefaultOptions allocator;
    std::vector<std::string> model_inputs;
    std::set<std::string> input_names;
    for (std::size_t i = 0; i < session_.GetInputCount(); ++i) {
        const std::string name = session_.GetInputNameAllocated(i, allocator).get();
        model_inputs.push_back(name);
    }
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
        inputs_.push_back({kind, name});
    };
    if (input_config.is_object()) {
        bind("input_ids", InputBinding::Role::ids, true);
        if (input_config.contains("attention_mask")) bind("attention_mask", InputBinding::Role::mask, false);
        if (input_config.contains("token_type_ids")) bind("token_type_ids", InputBinding::Role::types, false);
        for (const auto& name : model_inputs) {
            const auto bound = std::ranges::any_of(inputs_, [&](const auto& binding) { return binding.name == name; });
            if (!bound) throw std::invalid_argument("Unmapped NER model input: " + name);
        }
    } else {
        bind("input_ids", InputBinding::Role::ids, true);
        bind("attention_mask", InputBinding::Role::mask, false);
        bind("token_type_ids", InputBinding::Role::types, false);
        for (const auto& name : model_inputs) {
            const auto bound = std::ranges::any_of(inputs_, [&](const auto& binding) { return binding.name == name; });
            if (!bound) throw std::invalid_argument("Unsupported NER model input: " + name);
        }
    }
    Ort::AllocatorWithDefaultOptions output_allocator;
    std::vector<std::string> model_outputs;
    for (std::size_t i = 0; i < session_.GetOutputCount(); ++i)
        model_outputs.push_back(session_.GetOutputNameAllocated(i, output_allocator).get());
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
        output_name_ = model_outputs.front();
    } else {
        if (std::find(model_outputs.begin(), model_outputs.end(), configured_output) == model_outputs.end())
            throw std::invalid_argument("Unknown NER output tensor: " + configured_output);
        output_name_ = configured_output;
    }
    std::vector<WindowToken> warmup;
    run_window({}, 0, 0, warmup, nullptr);
    if (options.contains("verified_samples")) evaluate(options.at("verified_samples"));
}

std::string BertDetector::quality_metrics() const {
    return quality_ +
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

bool BertDetector::is_word_char(uint32_t cp) {
    if (cp < 0x80) return std::isalnum(static_cast<unsigned char>(cp)) != 0;
    if (is_unicode_space(cp) || is_combining_mark(cp)) return !is_unicode_space(cp);
    if ((cp >= 0x80 && cp <= 0xBF) || cp == 0xD7 || cp == 0xF7) return false;
    if (cp >= 0x2000 && cp <= 0x2BFF) return false;
    if (cp >= 0x3000 && cp <= 0x303F) return false;
    if (cp >= 0xFF01 && cp <= 0xFF0F) return false;
    if (cp >= 0xFF1A && cp <= 0xFF20) return false;
    if (cp >= 0xFF3B && cp <= 0xFF40) return false;
    if (cp >= 0xFF5B && cp <= 0xFF65) return false;
    return true;
}

std::size_t BertDetector::previous_char_start(std::string_view text, std::size_t position) {
    auto start = position;
    while (start > 0 && (static_cast<unsigned char>(text[start - 1]) & 0xC0) == 0x80) --start;
    if (start > 0) --start;
    return start;
}

void BertDetector::extend_span(std::string_view text, Detection& span) {
    while (span.end < text.size()) {
        const auto [cp, length] = decode_utf8(text, span.end);
        if (cp < 0x300 || cp == 0x200D || (cp >= 0x1F3FB && cp <= 0x1F3FF) ||
            !is_combining_mark(cp)) break;
        span.end += length;
    }
    auto count_chars = [](std::string_view value, std::size_t begin, std::size_t end) {
        std::size_t count = 0;
        while (begin < end) {
            ++count;
            begin += decode_utf8(value, begin).second;
        }
        return count;
    };
    if (span.start > 0 && span.start < text.size()) {
        const auto previous = previous_char_start(text, span.start);
        if (is_word_char(decode_utf8(text, previous).first) &&
            is_word_char(decode_utf8(text, span.start).first)) {
            auto candidate = span.start;
            while (candidate > 0) {
                const auto start = previous_char_start(text, candidate);
                if (!is_word_char(decode_utf8(text, start).first)) break;
                candidate = start;
            }
            if (count_chars(text, candidate, span.start) <= 64) span.start = candidate;
        }
    }
    if (span.end > 0 && span.end < text.size()) {
        const auto previous = previous_char_start(text, span.end);
        if (is_word_char(decode_utf8(text, previous).first) &&
            is_word_char(decode_utf8(text, span.end).first)) {
            auto candidate = span.end;
            while (candidate < text.size()) {
                const auto [cp, length] = decode_utf8(text, candidate);
                if (!is_word_char(cp)) break;
                candidate += length;
            }
            if (count_chars(text, span.end, candidate) <= 64) span.end = candidate;
        }
    }
}

void BertDetector::detect(std::string_view text, std::vector<Detection>& matches) const {
    const auto pieces = tokenizer_->tokenize(text);
    const auto capacity = window_ - 2;
    // Mirror the reference geometry: a 256-token window shares 64 tokens.
    const auto overlap = std::min<std::size_t>(window_ / 4, capacity / 2);
    if (pieces.empty()) return;
    const auto stride = capacity - overlap;
    const auto count = pieces.size() <= capacity ? 1 : 1 + (pieces.size() - capacity + stride - 1) / stride;
    try {
        std::vector<std::vector<WindowToken>> windows(count);
        const bool use_cache = count > 1;
        auto word_boundary = [&](std::size_t position) {
            if (position == 0 || position >= text.size()) return true;
            const auto previous = previous_char_start(text, position);
            return !(is_word_char(decode_utf8(text, previous).first) &&
                     is_word_char(decode_utf8(text, position).first));
        };
        auto process = [&](std::size_t i) {
            const auto begin = i * stride;
            const auto end = std::min(pieces.size(), begin + capacity);
            const auto base = pieces[begin].start;
            const auto stop = pieces[end - 1].end;
            const bool aligned = use_cache && stop - base <= 64 * 1024 &&
                (begin == 0 || (pieces[begin - 1].start != pieces[begin].start &&
                                word_boundary(pieces[begin].start))) &&
                (end == pieces.size() || (pieces[end].start != pieces[end - 1].start &&
                                          word_boundary(stop)));
            if (!aligned) {
                ++inferences_;
                run_window(pieces, begin, end, windows[i], nullptr);
                return;
            }
            std::string key(text.substr(base, stop - base));
            std::vector<WindowToken> cached;
            if (window_cache_.find(key, cached)) {
                for (auto token : cached) {
                    token.start += base;
                    token.end += base;
                    windows[i].push_back(token);
                }
                return;
            }
            ++inferences_;
            run_window(pieces, begin, end, windows[i], nullptr);
            std::vector<WindowToken> relative;
            relative.reserve(windows[i].size());
            for (const auto& token : windows[i])
                relative.push_back({token.start - base, token.end - base, token.label,
                                    token.active, token.probability});
            try { window_cache_.store(std::move(key), std::move(relative)); } catch (...) {}
        };
        if (workers_) workers_->run(count, text.size(), true, process);
        else for (std::size_t i = 0; i < count; ++i) process(i);
        auto same_offsets = [](const WindowToken& a, const WindowToken& b) {
            return a.start == b.start && a.end == b.end;
        };
        auto shared_run = [&](const std::vector<WindowToken>& previous,
                              const std::vector<WindowToken>& current, std::size_t expected) {
            const auto limit = std::min(previous.size(), current.size());
            expected = std::min(expected, limit);
            if (expected) {
                bool equal = true;
                for (std::size_t i = 0; i < expected; ++i)
                    if (!same_offsets(previous[previous.size() - expected + i], current[i])) {
                        equal = false;
                        break;
                    }
                if (equal) return expected;
            }
            for (std::size_t run = limit; run > 0; --run) {
                bool equal = true;
                for (std::size_t i = 0; i < run; ++i)
                    if (!same_offsets(previous[previous.size() - run + i], current[i])) {
                        equal = false;
                        break;
                    }
                if (equal) return run;
            }
            return std::size_t{0};
        };
        std::vector<WindowToken> stitched;
        if (windows.size() == 1) {
            stitched = windows.front();
        } else if (!windows.empty()) {
            std::vector<std::size_t> shared(windows.size() - 1);
            for (std::size_t r = 0; r + 1 < windows.size(); ++r)
                shared[r] = shared_run(windows[r], windows[r + 1], overlap);
            for (std::size_t r = 0; r < windows.size(); ++r) {
                const auto head = r > 0 ? shared[r - 1] / 2 : 0;
                auto tail = windows[r].size();
                if (r + 1 < windows.size()) tail -= shared[r] - shared[r] / 2;
                if (head < tail)
                    stitched.insert(stitched.end(), windows[r].begin() + head, windows[r].begin() + tail);
            }
        }
        std::vector<Detection> decoded;
        bool open = false;
        std::string_view category;
        std::size_t span_start = 0, span_end = 0;
        bool span_redact = false;
        float span_confidence = 0;
        auto flush = [&]() {
            if (!open) return;
            decoded.push_back({span_start, span_end, span_redact, false, 0,
                               span_confidence, DetectionSource::ner});
            open = false;
            span_confidence = 0;
        };
        for (const auto& token : stitched) {
            if (!token.active) { flush(); continue; }
            const auto& label = labels_[token.label];
            if (label.action == Action::allow) { flush(); continue; }
            if (label.action == Action::block) throw PolicyBlocked();
            const auto prefix = label.tag[0];
            const auto entity = std::string_view(label.tag).substr(2);
            const bool redact = label.action == Action::redact;
            if (prefix == 'S') {
                flush();
                decoded.push_back({token.start, token.end, redact, false, 0,
                                   static_cast<float>(token.probability), DetectionSource::ner});
                continue;
            }
            if (prefix == 'B') {
                flush();
                open = true;
                category = entity;
                span_start = token.start;
                span_end = token.end;
                span_redact = redact;
                span_confidence = static_cast<float>(token.probability);
                continue;
            }
            if (open && category == entity) {
                span_start = std::min(span_start, token.start);
                span_end = std::max(span_end, token.end);
                span_redact = span_redact || redact;
                span_confidence = std::max(span_confidence, static_cast<float>(token.probability));
                if (prefix == 'E') flush();
            } else {
                flush();
                open = true;
                category = entity;
                span_start = token.start;
                span_end = token.end;
                span_redact = redact;
                span_confidence = static_cast<float>(token.probability);
            }
        }
        flush();
        for (auto& span : decoded) extend_span(text, span);
        if (recheck_enabled_ && recheck_max_fragments_ > 0) recheck(text, stitched, decoded);
        std::sort(decoded.begin(), decoded.end(), [](const Detection& a, const Detection& b) {
            return a.start < b.start || (a.start == b.start && a.end < b.end);
        });
        std::vector<Detection> merged;
        for (auto span : decoded) {
            if (span.start >= span.end) continue;
            if (!merged.empty() && span.start < merged.back().end) {
                merged.back().end = std::max(merged.back().end, span.end);
                merged.back().redact = merged.back().redact || span.redact;
                merged.back().block = merged.back().block || span.block;
            } else {
                merged.push_back(span);
            }
        }
        matches.insert(matches.end(), merged.begin(), merged.end());
    } catch (const Ort::Exception&) {
        throw InferenceFailed();
    }
}

} // namespace camo::detail
#endif
