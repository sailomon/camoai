// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#ifdef CAMOAI_WITH_ONNX
#include "bert_detector.hpp"
#include "entity_boundaries.hpp"
#include "person_evidence.hpp"
#include "structured_recovery.hpp"
#include "detection/work_sharing.hpp"

#include <re2/re2.h>
#include <algorithm>
#include <map>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace camo::detail {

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
        if (workers_) {
            std::vector<std::size_t> costs;
            if (workers_->parallel_strategy() != ParallelStrategy::serial) {
                costs.resize(count);
                for (std::size_t i = 0; i < count; ++i) {
                    const auto begin = i * stride;
                    const auto end = std::min(pieces.size(), begin + capacity);
                    costs[i] = end > begin ? end - begin : 1;
                }
            }
            workers_->run(count, text.size(), true, process, costs);
        } else for (std::size_t i = 0; i < count; ++i) process(i);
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
        std::vector<std::size_t> shared;
        if (windows.size() == 1) {
            stitched = windows.front();
        } else if (!windows.empty()) {
            shared.resize(windows.size() - 1);
            for (std::size_t r = 0; r + 1 < windows.size(); ++r)
                shared[r] = shared_run(windows[r], windows[r + 1], overlap);
#ifdef CAMOAI_EXPERIMENT_ENTITY_MERGE
            auto cuts = shared;
            for (auto& cut : cuts) cut /= 2;
            // Move a seam only across matching offsets. Never drop an active
            // token or change its category to gain coverage elsewhere.
            auto inside = [&](const auto& tokens, std::size_t i) {
                if (!i || i == tokens.size()) return false;
                const auto& a = tokens[i - 1];
                const auto& b = tokens[i];
                if (!a.active || !b.active) return false;
                const std::string_view x = labels_[a.label].tag, y = labels_[b.label].tag;
                return (x.front() == 'B' || x.front() == 'I') &&
                       (y.front() == 'I' || y.front() == 'E') && x.substr(2) == y.substr(2);
            };
            for (std::size_t r = 0; r < shared.size(); ++r) {
                const auto& left = windows[r];
                const auto& right = windows[r + 1];
                const auto n = shared[r], start = left.size() - n, mid = n / 2;
                int best = inside(left, start + mid) || inside(right, mid) ? -1 : 0;
                for (int direction : {-1, 1}) {
                    int gain = 0;
                    for (auto cut = mid; direction < 0 ? cut > 0 : cut < n;) {
                        const auto i = direction < 0 ? --cut : cut++;
                        const auto& old = direction < 0 ? left[start + i] : right[i];
                        const auto& next = direction < 0 ? right[i] : left[start + i];
                        if (old.active && (!next.active || old.label != next.label)) break;
                        gain += next.active && !old.active;
                        if (gain <= best || inside(left, start + cut) || inside(right, cut)) continue;
                        // At an outer edge the other half of an entity is unobservable.
                        if ((!cut && right.front().active) || (cut == n && left.back().active)) continue;
                        cuts[r] = cut;
                        best = gain;
                    }
                }
            }
            auto seam = [&](std::size_t r) { return cuts[r]; };
#else
            auto seam = [&](std::size_t r) { return shared[r] / 2; };
#endif
            for (std::size_t r = 0; r < windows.size(); ++r) {
                const auto head = r > 0 ? seam(r - 1) : 0;
                auto tail = windows[r].size();
                if (r + 1 < windows.size()) tail -= shared[r] - seam(r);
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
            decoded.back().label = canonical_detection_label(category);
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
                decoded.back().label = canonical_detection_label(entity);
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
        // Long windows can suppress an entire record ID. Retry compact fields
        // in isolation, requiring model evidence across the full value.
        if (count > 1 && text.find(':') != std::string_view::npos) {
            static const RE2 field(
                R"((?:^|\s)((?i:numer pacjenta|nr pacjenta|id pacjenta|patient id|record id):[ \t]{0,8}([A-Za-z0-9][A-Za-z0-9-]{4,30}[A-Za-z0-9])\.?)(?:$|[\s,;]))");
            std::string_view remaining = text, context, value;
            // Bound both the coverage checks and additional model calls.
            for (unsigned i = 0; i < 8 && RE2::FindAndConsume(&remaining, field, &context, &value); ++i) {
                // The separator can also introduce the next field.
                const auto base = static_cast<std::size_t>(context.data() - text.data());
                remaining = text.substr(base + context.size());
                const auto start = static_cast<std::size_t>(value.data() - text.data());
                const auto end = start + value.size();
                if (value.find_first_of("0123456789") == value.npos ||
                    std::any_of(decoded.begin(), decoded.end(), [&](const Detection& d) {
                        return d.start <= start && end <= d.end && d.label == "record_id";
                    })) continue;
                const auto isolated = tokenizer_->tokenize(context);
                if (isolated.empty() || isolated.size() > capacity) continue;
                ++inferences_;
                std::vector<WindowToken> tokens;
                run_window(isolated, 0, isolated.size(), tokens, nullptr);
                auto covered = start;
                bool redact = false;
                float confidence = 1;
                for (const auto& token : tokens) {
                    if (base + token.end <= start || base + token.start >= end) continue;
                    if (!token.active || base + token.start > covered) break;
                    const auto& label = labels_[token.label];
                    if (!std::string_view(label.tag).ends_with("-RECORD_ID") ||
                        label.action == Action::allow) break;
                    if (label.action == Action::block) throw PolicyBlocked();
                    redact |= label.action == Action::redact;
                    confidence = std::min(confidence, static_cast<float>(token.probability));
                    covered = base + token.end;
                }
                if (covered >= end) {
                    decoded.push_back({start, end, redact, false, 0, confidence, DetectionSource::ner});
                    decoded.back().label = "record_id";
                }
            }
        }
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
                merged.back().label = "person";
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
                merged.back().label = "person";
                ++occurrence;
            }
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
#ifdef CAMOAI_EXPERIMENT_OVERLAP_SPANS
#ifdef CAMOAI_EXPERIMENT_ENTITY_MERGE
#error Select only one overlap experiment
#endif
        // Freeze baseline decoding, recheck and recovery. Only consider complete
        // predictions from the discarded side of a matching overlap. Do not
        // expand their boundaries or use them as evidence for other mentions.
        const auto baseline = resolved.size();
        constexpr double min_probability = 0.65;
        auto collect = [&](const auto& source, std::size_t offset, const auto& other,
                           std::size_t peer, std::size_t n, bool left) {
            for (std::size_t i = 1; i + 1 < n; ++i) {
                const auto& first = source[offset + i];
                if (!first.active || !word_boundary(first.start)) continue;
                const auto& label = labels_[first.label];
                const std::string_view tag = label.tag;
                if ((tag.front() != 'B' && tag.front() != 'S') ||
                    (label.action != Action::mask && label.action != Action::redact)) continue;
                const auto kind = tag.substr(2);
                auto end = first.end;
                auto confidence = first.probability;
                auto j = i + 1;
                for (; j < n && source[offset + j].active; ++j) {
                    const auto& token = source[offset + j];
                    const auto& next = labels_[token.label];
                    const std::string_view part = next.tag;
                    if (tag.front() == 'S' || part.front() != 'I' || part.substr(2) != kind ||
                        next.action != label.action) break;
                    end = std::max(end, token.end);
                    confidence = std::min(confidence, token.probability);
                }
                // Require visible context on both sides and an unambiguous end.
                if (j == n || source[offset + j].active || confidence < min_probability ||
                    first.start >= end || !word_boundary(end)) continue;
                if (left ? j <= n / 2 : i >= n / 2) continue;
                bool compatible = true;
                for (auto k = i; k < j; ++k) {
                    const auto& alternate = other[peer + k];
                    if (alternate.active && alternate.label != source[offset + k].label) {
                        compatible = false;
                        break;
                    }
                }
                if (!compatible) continue;
                const auto limit = resolved.begin() + baseline;
                const auto hit = std::lower_bound(resolved.begin(), limit, first.start,
                    [](const Detection& d, std::size_t start) { return d.end <= start; });
                if (hit != limit && hit->start < end) continue;
                if (resolved.size() > baseline && resolved.back().end > first.start) continue;
                resolved.push_back({first.start, end, label.action == Action::redact, false, 0,
                                    static_cast<float>(confidence), DetectionSource::ner});
                resolved.back().label = canonical_detection_label(kind);
            }
        };
        for (std::size_t r = 1; r < windows.size(); ++r) {
            const auto& left = windows[r - 1];
            const auto& right = windows[r];
            const auto n = shared[r - 1];
            collect(right, 0, left, left.size() - n, n, false);
            collect(left, left.size() - n, right, 0, n, true);
        }
        if (resolved.size() > baseline)
            std::inplace_merge(resolved.begin(), resolved.begin() + baseline, resolved.end(),
                [](const Detection& a, const Detection& b) { return a.start < b.start; });
#endif
        matches.insert(matches.end(), resolved.begin(), resolved.end());
    } catch (const Ort::Exception&) {
        throw InferenceFailed();
    }
}

} // namespace camo::detail
#endif
