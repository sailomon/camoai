// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#ifdef CAMOAI_WITH_ONNX
#include "bert_detector.hpp"
#include "ner/ner.hpp"

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

namespace camo::detail {

// Bounded second pass for low-confidence fragments near the active
// threshold. Only a limited number of fragments are re-evaluated
// with surrounding context and the deadline stops additional work;
// timeout keeps the first-pass decision instead of failing the request.
void BertDetector::recheck(std::string_view text, const std::vector<WindowToken>& stitched,
                           std::vector<Detection>& decoded) const {
    struct Fragment {
        std::size_t start = 0;
        std::size_t end = 0;
        std::string_view category;
    };
    std::vector<Fragment> fragments;
    for (const auto& token : stitched) {
        if (fragments.size() >= recheck_max_fragments_) break;
        if (token.active) continue;
        const auto& label = labels_[token.label];
        if (label.action == Action::allow) continue;
        const auto probability = token.probability;
        if (probability < label.threshold - recheck_margin_ ||
            probability >= label.threshold) continue;
        if (!label.exceptions.empty()) {
            const auto surface = text.substr(token.start, token.end - token.start);
            if (label.exceptions.contains(surface)) continue;
        }
        const auto entity = std::string_view(label.tag).substr(2);
        if (!fragments.empty() && token.start <= fragments.back().end + 2 &&
            fragments.back().category == entity) {
            fragments.back().end = std::max(fragments.back().end, token.end);
        } else {
            fragments.push_back({token.start, token.end, entity});
        }
    }
    const auto deadline = std::chrono::steady_clock::now() +
        std::chrono::milliseconds(recheck_timeout_ms_);
    const auto expired = [&] { return std::chrono::steady_clock::now() >= deadline; };
    for (const auto& fragment : fragments) {
        if (expired()) {
            ++recheck_timeouts_;
            break;
        }
        ++recheck_fragments_;
        std::size_t context_start = fragment.start;
        for (std::size_t count = 0; count < recheck_context_chars_ && context_start > 0; ++count) {
            --context_start;
            while (context_start > 0 &&
                   (static_cast<unsigned char>(text[context_start]) & 0xC0) == 0x80)
                --context_start;
        }
        std::size_t context_end = fragment.end;
        for (std::size_t count = 0; count < recheck_context_chars_ && context_end < text.size(); ++count) {
            const auto [cp, length] = decode_utf8(text, context_end);
            (void)cp;
            context_end += std::max<std::size_t>(1, length);
        }
        const auto context = text.substr(context_start, context_end - context_start);
        const auto context_pieces = tokenizer_->tokenize(context);
        if (context_pieces.empty()) continue;
        const auto frag_start = fragment.start - context_start;
        const auto frag_end = fragment.end - context_start;
        std::size_t first = 0;
        while (first < context_pieces.size() && context_pieces[first].end <= frag_start) ++first;
        std::size_t last = first;
        while (last < context_pieces.size() && context_pieces[last].start < frag_end) ++last;
        if (first >= last) continue;
        const auto capacity = window_ - 2;
        if (last - first > capacity) {
            const auto center = (first + last) / 2;
            first = center > capacity / 2 ? center - capacity / 2 : 0;
            if (first + capacity > context_pieces.size())
                first = context_pieces.size() > capacity ? context_pieces.size() - capacity : 0;
            last = std::min(context_pieces.size(), first + capacity);
        }
        if (expired()) {
            ++recheck_timeouts_;
            break;
        }
        std::vector<WindowToken> rechecked;
        ++inferences_;
        run_window(context_pieces, first, last, rechecked, nullptr);
        if (expired()) {
            ++recheck_timeouts_;
            break;
        }
        bool added = false;
        for (const auto& token : rechecked) {
            if (!token.active) continue;
            const auto start = token.start + context_start;
            const auto end = token.end + context_start;
            if (start >= fragment.end || end <= fragment.start) continue;
            const auto& label = labels_[token.label];
            if (label.action == Action::allow || label.action == Action::block) continue;
            Detection detection{start, end, label.action == Action::redact, false, 0,
                                static_cast<float>(token.probability), DetectionSource::ner};
            detection.label = canonical_detection_label(std::string_view(label.tag).substr(2));
            extend_span(text, detection);
            decoded.push_back(detection);
            added = true;
        }
        if (added) ++recheck_detections_;
    }
}

} // namespace camo::detail
#endif
