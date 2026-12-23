// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "entity_boundaries.hpp"
#include "person_evidence.hpp"
#include "record_id_recovery.hpp"
#include "structured_recovery.hpp"
#include <re2/re2.h>
#include <algorithm>

namespace camo::detail {

std::string_view PersonEvidence::surname(std::string_view name) {
    static const RE2 shape(R"((?:\p{Lu}[\p{Ll}\p{M}]+ )*(\p{Lu}[\p{Ll}\p{M}]{3,}))");
    std::string_view last;
    return RE2::FullMatch(name, shape, &last) ? last : std::string_view{};
}

bool PersonEvidence::next_word(std::string_view& remaining, std::string_view& word) {
    static const RE2 words(R"(([\p{L}\p{M}\p{N}_’'\-]+))");
    return RE2::FindAndConsume(&remaining, words, &word);
}

// A capitalized neighbor alone may be another person. Require explicit connectors.
void expand_entity(std::string_view text, std::string_view category, Detection& span) {
    if (!(span.confidence >= 0.90f) || span.start >= span.end || span.end > text.size()) return;
    const auto width = std::min<std::size_t>(span.start, 128);
    const auto left = text.substr(span.start - width, width);
    const auto right = text.substr(span.end, 128);
    const auto seed = text.substr(span.start, span.end - span.start);
    if (seed.size() > 128) return;
    std::string_view extra;
    if (category == "PER" || category == "PERSON" || category == "NAME") {
        static const RE2 name(R"(^\p{Lu}[\p{L}\p{M} .’'‐-]*$)");
        if (!RE2::FullMatch(seed, name)) return;
        // Inverted names often leave the comma and initials outside the BIO run.
        // Require a field boundary so the next person's given name stays separate.
        static const RE2 surname(R"(\p{Lu}[\p{Ll}\p{M}]{2,})");
        static const RE2 initials(R"(^(, \p{Lu}\.(?: \p{Lu}\.){0,2})(?:[;\r\n\t]|$))");
        static const RE2 field(R"(:[ \t]{0,4}$)");
        if (RE2::PartialMatch(left, field) && RE2::FullMatch(seed, surname) &&
            RE2::PartialMatch(text.substr(span.end), initials, &extra)) {
            span.end += extra.size();
            return;
        }
        if (span.start > 0 && text[span.start - 1] == '[' &&
            span.end < text.size() && text[span.end] == ']') {
            static const RE2 proper(R"(^\p{Lu}[\p{L}\p{M}'’.‐-]*(?: \p{Lu}[\p{L}\p{M}'’.‐-]*)*$)");
            if (RE2::FullMatch(seed, proper)) {
                --span.start;
                ++span.end;
            }
            return;
        }
        static const RE2 prefix(R"((?:^|[\s(,])((?:(?:\p{Lu}|med|dr|prof|dipl|ing|mag)\. ){0,4}(?:(?:van der|van|von|de la|de|del|da|di|du) )?(?:\p{Lu}[\p{Ll}\p{M}]+[-‐]|[ODL]['’])?)$)");
        static const RE2 suffix(R"(^((?:[-‐'’]| (?:van der|van|von|de la|de|del|da|di|du) | (?:\p{Lu}\. ){1,3})\p{Lu}[\p{Ll}\p{M}]+)(?:[\s.,;:!?)]|$))");
        if (RE2::PartialMatch(left, prefix, &extra) && extra.size() <= 96)
            span.start -= extra.size();
        if (RE2::PartialMatch(right, suffix, &extra) && extra.size() <= 96)
            span.end += extra.size();
    } else if (category == "ADDRESS" || category == "ADDR" || category == "STREET_ADDRESS") {
        static const RE2 street(R"(^\p{Lu}[\p{L} .-]+ (?:Street|Road|Lane|Avenue|Drive|Boulevard)$)");
        static const RE2 number(R"((?:^|[\s(,])([1-9][0-9]{0,4}[A-Z]? )$)");
        static const RE2 unit(R"(^(,? (?:Apt\.?|Unit|Suite) [0-9]{1,4}[A-Z]?)(?:[\s.,;:!?)]|$))");
        if (RE2::FullMatch(seed, street) && RE2::PartialMatch(left, number, &extra))
            span.start -= extra.size();
        if (RE2::PartialMatch(right, unit, &extra)) span.end += extra.size();
    }
}

} // namespace camo::detail

#ifdef CAMOAI_WITH_ONNX
#include "bert_detector.hpp"
#include "ner/ner_context.hpp"
#include "detection/work_sharing.hpp"

#ifdef CAMOAI_TEST_NER_TRACE
#include <iomanip>
#include <iostream>
#endif

#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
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
        if (start < end)
            raw.push_back({start, end, open_span.redact, false, 0,
                           open_span.confidence, DetectionSource::ner});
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
            if (start < end)
                raw.push_back({start, end, redact, false, 0, probability, DetectionSource::ner});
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
                                    token.active, token.probability, token.person_score});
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
        PersonEvidence evidence;
        std::vector<Detection> decoded;
        auto confirm = [&](std::string_view kind) {
            if (kind != "PERSON" && kind != "PER") return;
            const auto& d = decoded.back();
            evidence.confirm(text.substr(d.start, d.end - d.start), d.confidence, d.redact);
        };
        bool open = false;
        std::string_view category;
        std::size_t span_start = 0, span_end = 0;
        bool span_redact = false;
        float span_confidence = 0;
        auto flush = [&]() {
            if (!open) return;
            decoded.push_back({span_start, span_end, span_redact, false, 0,
                               span_confidence, DetectionSource::ner});
            extend_span(text, decoded.back());
            expand_entity(text, category, decoded.back());
            confirm(category);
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
                extend_span(text, decoded.back());
                expand_entity(text, entity, decoded.back());
                confirm(entity);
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
        evidence.recover(text, stitched, merged);

        auto structured = plan_structured_candidates(text);
        std::map<std::string, std::pair<bool, float>> repeat_seeds;
        auto repeatable_name = [](std::string_view value) {
            std::size_t words = 0, letters = 0;
            bool in_word = false;
            for (unsigned char c : value) {
                if (c == ' ' || c == '\t') {
                    in_word = false;
                    continue;
                }
                if ((c & 0xC0) == 0x80) continue;
                ++letters;
                if (c != '.' && c != '-' && c != '\'') {
                    if (!in_word) ++words;
                    in_word = true;
                }
            }
            return words >= 2 && letters >= 5;
        };
        for (const auto& candidate : structured) {
            std::vector<Detection> isolated;
            detect_person_isolated(candidate.context, candidate.focus_start,
                                   candidate.focus_end, isolated);
            for (const auto& detection : isolated) {
                const auto start = candidate.value_start +
                    (detection.start - candidate.focus_start);
                const auto end = candidate.value_start +
                    (detection.end - candidate.focus_start);
                if (start >= end || end > text.size()) continue;
                const auto surface = text.substr(start, end - start);
                if (repeatable_name(surface)) {
                    auto& seed = repeat_seeds[std::string(surface)];
                    seed.first = seed.first || detection.redact;
                    seed.second = std::max(seed.second, detection.confidence);
                }
                const bool covered = std::any_of(merged.begin(), merged.end(),
                    [&](const Detection& span) {
                        return span.start <= start && span.end >= end;
                    });
                if (covered) continue;
                merged.push_back({start, end, detection.redact, false, 0,
                                  detection.confidence, DetectionSource::ner});
            }
        }
        for (const auto& [name, seed] : repeat_seeds) {
            std::size_t occurrence = 0;
            for (auto position = text.find(name); position != std::string_view::npos &&
                 occurrence < 64; position = text.find(name, position + 1)) {
                const auto end = position + name.size();
                auto repeatable_boundary = [](uint32_t cp) {
                    return !is_word_char(cp) || (cp >= '0' && cp <= '9');
                };
                if (position > 0) {
                    const auto previous = previous_char_start(text, position);
                    if (!repeatable_boundary(decode_utf8(text, previous).first)) continue;
                }
                if (end < text.size() &&
                    !repeatable_boundary(decode_utf8(text, end).first)) continue;
                const bool covered = std::any_of(merged.begin(), merged.end(),
                    [&](const Detection& span) {
                        return span.start <= position && span.end >= end;
                    });
                if (covered) continue;
                merged.push_back({position, end, seed.first, false, 0,
                                  seed.second, DetectionSource::repeated});
                ++occurrence;
            }
        }

        if (record_id_active_) {
            const auto& label = labels_[record_id_label_];
            RecordIdRecoveryOptions options;
            options.redact = label.action == Action::redact;
            options.block = label.action == Action::block;
            options.confidence = static_cast<float>(label.threshold);
            options.exceptions = &label.exceptions;
            recover_record_ids(text, options, merged);
        }

        std::sort(merged.begin(), merged.end(), [](const Detection& a, const Detection& b) {
            return a.start < b.start || (a.start == b.start && a.end < b.end);
        });
        std::vector<Detection> resolved;
        for (auto span : merged) {
            if (span.start >= span.end) continue;
            if (!resolved.empty() && span.start < resolved.back().end) {
                resolved.back().end = std::max(resolved.back().end, span.end);
                resolved.back().redact = resolved.back().redact || span.redact;
                resolved.back().block = resolved.back().block || span.block;
                resolved.back().confidence = std::max(resolved.back().confidence, span.confidence);
            } else {
                resolved.push_back(span);
            }
        }
        matches.insert(matches.end(), resolved.begin(), resolved.end());
    } catch (const Ort::Exception&) {
        throw InferenceFailed();
    }
}

} // namespace camo::detail
#endif
