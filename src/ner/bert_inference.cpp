// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#ifdef CAMOAI_WITH_ONNX
#include "bert_detector.hpp"
#ifdef CAMOAI_TEST_NER_DISTRIBUTION
#include <cstdio>
#endif
#include "ner/ner_context.hpp"
#include "detection/work_sharing.hpp"

#ifdef CAMOAI_TEST_NER_TRACE
#include <iomanip>
#include <iostream>
#endif

#include "core/json.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cmath>
#include <map>
#include <memory>
#include <set>
#include <stdexcept>
#include <string>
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
    std::vector<Ort::Value> onnx_result;
    std::vector<float> coreml_logits;
    const float* logits = nullptr;
    for (int attempt = 0; attempt < 3 && !logits; ++attempt) {
        BackendKind kind = BackendKind::failed;
        std::shared_ptr<OnnxRuntime> onnx;
#ifdef CAMOAI_WITH_COREML
        std::shared_ptr<CoreMlModel> coreml;
#endif
        {
            std::lock_guard lock(backend_mutex_);
            kind = backend_kind_;
            if (kind == BackendKind::onnx) onnx = onnx_primary_;
            else if (kind == BackendKind::onnx_fallback) onnx = onnx_fallback_;
#ifdef CAMOAI_WITH_COREML
            else if (kind == BackendKind::coreml_ane || kind == BackendKind::coreml_cpu)
                coreml = coreml_;
#endif
        }
        if (kind == BackendKind::failed) throw InferenceFailed();
#ifdef CAMOAI_WITH_COREML
        if (coreml) {
            const auto sequence = coreml->sequence_length();
            if (count > sequence) throw InferenceFailed();
            std::vector<int64_t> padded_ids(sequence, pad_token_id_);
            std::vector<int64_t> padded_mask(sequence, 0);
            std::copy(ids.begin(), ids.end(), padded_ids.begin());
            std::fill(padded_mask.begin(), padded_mask.begin() + static_cast<std::ptrdiff_t>(count), 1);
            std::string error;
            if (!coreml->predict(padded_ids, padded_mask, coreml_logits, error)) {
                if (degrade_coreml(coreml.get(), error)) continue;
                throw InferenceFailed();
            }
            if (coreml_logits.size() < sequence * labels_.size()) {
                coreml_logits.clear();
                if (degrade_coreml(coreml.get(), "invalid output shape")) continue;
                throw InferenceFailed();
            }
            logits = coreml_logits.data();
            break;
        }
#endif
        if (!onnx) throw InferenceFailed();
        const std::array<int64_t, 2> shape{1, static_cast<int64_t>(count)};
        auto memory = Ort::MemoryInfo::CreateCpu(OrtArenaAllocator, OrtMemTypeDefault);
        std::vector<Ort::Value> tensors;
        std::vector<const char*> names;
        for (const auto& binding : onnx->inputs) {
            names.push_back(binding.name.c_str());
            auto& data = binding.role == InputBinding::Role::ids ? ids :
                binding.role == InputBinding::Role::mask ? attention : segments;
            tensors.push_back(Ort::Value::CreateTensor<int64_t>(memory, data.data(), count, shape.data(), shape.size()));
        }
        const char* output = onnx->output_name.c_str();
        try {
            onnx_result = onnx->session->Run(Ort::RunOptions{nullptr}, names.data(), tensors.data(),
                                             names.size(), &output, 1);
        } catch (const Ort::Exception&) {
            throw InferenceFailed();
        }
        const auto info = onnx_result.front().GetTensorTypeAndShapeInfo();
        const auto dims = info.GetShape();
        if (info.GetElementType() != ONNX_TENSOR_ELEMENT_DATA_TYPE_FLOAT || dims.size() != 3 ||
            dims[0] != 1 || dims[1] != static_cast<int64_t>(count) ||
            dims[2] != static_cast<int64_t>(labels_.size())) throw InferenceFailed();
        logits = onnx_result.front().GetTensorData<float>();
        break;
    }
    if (!logits) throw InferenceFailed();
    std::vector<std::size_t> person_labels;
    for (std::size_t j = 0; j < labels_.size(); ++j) {
        const auto& label = labels_[j];
        if (label.action == Action::allow || label.action == Action::block) continue;
        const auto tag = std::string_view(label.tag);
        if (tag.ends_with("-PERSON") || tag.ends_with("-PER")) person_labels.push_back(j);
    }
    ::camoai::detail::ContinuationContext context;
    for (auto i = begin; i < end; ++i) {
        const auto* scores = logits + (i - begin + 1) * labels_.size();
        const auto* best = std::max_element(scores, scores + labels_.size());
        double sum = 0;
        for (std::size_t j = 0; j < labels_.size(); ++j) sum += std::exp(scores[j] - *best);
        if (!std::isfinite(sum)) throw InferenceFailed();
        const auto label_index = static_cast<std::size_t>(best - scores);
        const auto& label = labels_[label_index];
        double probability = 1.0 / sum;
#ifdef CAMOAI_EXPERIMENT_ID_MASS
        // Preserve the winning category and boundary. Pool only subthreshold
        // evidence for the same action, never an exception or a block decision.
        const std::string_view tag = label.tag;
        if (probability < label.threshold && (label.action == Action::mask || label.action == Action::redact) &&
            !label.exceptions.contains(pieces[i].word) && tag.size() > 2 && tag[1] == '-' &&
            std::string_view("BIES").find(tag.front()) != std::string_view::npos &&
            (tag.substr(2) == "RECORD_ID" || tag.substr(2) == "GOV_ID")) {
            const auto other = tag.substr(2) == "RECORD_ID" ? "GOV_ID" : "RECORD_ID";
            for (std::size_t j = 0; j < labels_.size(); ++j) {
                const auto& peer = labels_[j];
                const std::string_view candidate = peer.tag;
                if (!candidate.starts_with(tag.substr(0, 2)) || candidate.substr(2) != other) continue;
                if (peer.action == label.action && peer.threshold == label.threshold &&
                    !peer.exceptions.contains(pieces[i].word))
                    probability += std::exp(scores[j] - *best) / sum;
                break;
            }
        }
#endif
#ifdef CAMOAI_TEST_NER_DISTRIBUTION
        if (!probe) {
            std::string row = std::to_string(pieces.size()) + " " + std::to_string(begin) + " " +
                std::to_string(i) + " " + std::to_string(pieces[i].start) + " " + std::to_string(pieces[i].end);
            for (std::size_t j = 0; j < labels_.size(); ++j)
                row += " " + labels_[j].tag + "=" + std::to_string(std::exp(scores[j] - *best) / sum);
            std::fprintf(stderr, "%s\n", row.c_str());
        }
#endif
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
        // Preserve competing PERSON mass even when O wins. A conflicting
        // category or an explicit exception vetoes recovery of the word.
        double person = 0;
        if (label.tag == "O") {
            for (auto j : person_labels) {
                if (labels_[j].exceptions.contains(pieces[i].word)) { person = 0; break; }
                person += std::exp(scores[j] - *best) / sum;
            }
        }
        tokens.push_back({pieces[i].start, pieces[i].end, label_index, active, probability,
                          static_cast<float>(person)});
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

void BertDetector::detect_person_isolated(std::string_view context,
                                          std::size_t focus_start,
                                          std::size_t focus_end,
                                          std::vector<Detection>& out) const {
    if (focus_start >= focus_end || focus_end > context.size()) return;
    const auto pieces = tokenizer_->tokenize(context);
    if (pieces.empty()) return;
    const auto capacity = window_ > 2 ? window_ - 2 : 0;
    if (capacity == 0 || pieces.size() > capacity) return;
    std::vector<WindowToken> tokens;
    ++inferences_;
    run_window(pieces, 0, pieces.size(), tokens, nullptr);
    struct OpenSpan {
        bool open = false;
        std::size_t start = 0;
        std::size_t end = 0;
        std::string_view entity;
        bool redact = false;
        float confidence = 0;
    } open_span;
    std::vector<Detection> raw;
    auto flush = [&]() {
        if (!open_span.open) return;
        const auto start = std::max(open_span.start, focus_start);
        const auto end = std::min(open_span.end, focus_end);
        if (start < end) {
            raw.push_back({start, end, open_span.redact, false, 0,
                           open_span.confidence, DetectionSource::ner});
            raw.back().label = canonical_detection_label(open_span.entity);
        }
        open_span = {};
    };
    for (const auto& token : tokens) {
        if (!token.active) { flush(); continue; }
        const auto& label = labels_[token.label];
        if (label.action == Action::allow || label.action == Action::block) {
            flush();
            continue;
        }
        const auto tag = std::string_view(label.tag);
        if (!tag.ends_with("-PERSON") && !tag.ends_with("-PER")) {
            flush();
            continue;
        }
        const auto redact = label.action == Action::redact;
        const auto probability = static_cast<float>(token.probability);
        const auto entity = tag.substr(2);
        if (!tag.empty() && tag[0] == 'S') {
            flush();
            const auto start = std::max(token.start, focus_start);
            const auto end = std::min(token.end, focus_end);
            if (start < end) {
                raw.push_back({start, end, redact, false, 0, probability, DetectionSource::ner});
                raw.back().label = canonical_detection_label(entity);
            }
            continue;
        }
        if (!tag.empty() && tag[0] == 'B') {
            flush();
            open_span = {true, token.start, token.end, entity, redact, probability};
            continue;
        }
        if (open_span.open && open_span.entity == entity) {
            open_span.start = std::min(open_span.start, token.start);
            open_span.end = std::max(open_span.end, token.end);
            open_span.redact = open_span.redact || redact;
            open_span.confidence = std::max(open_span.confidence, probability);
            if (!tag.empty() && tag[0] == 'E') flush();
        } else {
            flush();
            open_span = {true, token.start, token.end, entity, redact, probability};
        }
    }
    flush();
    for (const auto& span : raw) {
        if (!out.empty() && out.back().end <= span.start) {
            const auto gap = context.substr(out.back().end, span.start - out.back().end);
            if (std::all_of(gap.begin(), gap.end(), [](unsigned char c) {
                    return std::isspace(c);
                })) {
                out.back().end = std::max(out.back().end, span.end);
                out.back().redact = out.back().redact || span.redact;
                out.back().confidence = std::max(out.back().confidence, span.confidence);
                continue;
            }
        }
        out.push_back(span);
    }
}

} // namespace camo::detail
#endif
