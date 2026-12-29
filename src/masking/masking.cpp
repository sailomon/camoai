// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "internal.hpp"
#include "unicode_view.hpp"
#include <map>
#include <set>
#include <tuple>

#include "core/constants.hpp"
#include "detection/adaptive_scheduler.hpp"
#include "detection/detection_cache.hpp"
#include "detection/discovery.hpp"
#include "masking/masking.hpp"
#include "detection/work_sharing.hpp"

#include <re2/re2.h>
#include "core/json.hpp"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <deque>
#include <functional>
#include <future>
#include <mutex>
#include <ranges>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#ifndef __APPLE__
#include <openssl/crypto.h>
#endif

namespace camo {

using namespace detail;

namespace {
std::mutex& re2_mutex() {
    static std::mutex mutex;
    return mutex;
}

// Single dedicated worker for ANE NER overlap. Keeping one worker avoids
// oversubscribing the CPU regex/worker pool and matches ANE serialization.
class NerExecutor {
public:
    static NerExecutor& instance() {
        static NerExecutor executor;
        return executor;
    }

    std::future<Detections> submit(std::function<Detections()> task) {
        auto packaged = std::make_shared<std::packaged_task<Detections()>>(std::move(task));
        auto future = packaged->get_future();
        {
            std::lock_guard lock(mutex_);
            tasks_.emplace_back([packaged = std::move(packaged)] { (*packaged)(); });
        }
        changed_.notify_one();
        return future;
    }

private:
    NerExecutor() {
#ifndef __APPLE__
        // Register OpenSSL's atexit cleanup before this static object's destructor
        // is registered. Destructors run LIFO, so the worker must stop before
        // OPENSSL_cleanup() tears down the thread-handler registry; otherwise
        // OPENSSL_thread_stop() becomes a no-op and the worker's error state leaks.
        OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG, nullptr);
#endif
        thread_ = std::thread([this] { run(); });
    }

    ~NerExecutor() {
        {
            std::lock_guard lock(mutex_);
            stopping_ = true;
        }
        changed_.notify_all();
        if (thread_.joinable()) thread_.join();
    }

    void run() {
        for (;;) {
            std::function<void()> task;
            {
                std::unique_lock lock(mutex_);
                changed_.wait(lock, [&] { return stopping_ || !tasks_.empty(); });
                if (stopping_ && tasks_.empty()) break;
                task = std::move(tasks_.front());
                tasks_.pop_front();
            }
            task();
        }
#ifndef __APPLE__
        // Release OpenSSL's per-thread error state before this long-lived worker exits.
        OPENSSL_thread_stop();
#endif
    }

    std::mutex mutex_;
    std::condition_variable changed_;
    std::deque<std::function<void()>> tasks_;
    bool stopping_ = false;
    std::thread thread_;
};

struct PendingNerTask {
    std::future<Detections> future;

    void wait() {
        if (future.valid()) future.wait();
    }
    ~PendingNerTask() { wait(); }
};

bool match_expression(const re2::RE2& expression, std::string_view text,
                      std::size_t start, std::size_t end, re2::RE2::Anchor anchor,
                      std::string_view* submatch, int submatches) {
    std::lock_guard lock(re2_mutex());
    return expression.Match(text, start, end, anchor, submatch, submatches);
}
} // namespace

void resolve_detections(std::vector<Detection>& spans) {
    auto source_rank = [](DetectionSource source) {
        switch (source) {
            case DetectionSource::validator: return 5;
            case DetectionSource::regex: return 4;
            case DetectionSource::context: return 3;
            case DetectionSource::ner: return 2;
            case DetectionSource::repeated: return 1;
        }
        return 0;
    };
    auto outranks = [&](const Detection& a, const Detection& b) {
        if (a.block != b.block) return a.block;
        if (a.redact != b.redact) return a.redact;
        if (a.flag != b.flag) return !a.flag;
        if (a.confidence != b.confidence) return a.confidence > b.confidence;
        if (source_rank(a.source) != source_rank(b.source))
            return source_rank(a.source) > source_rank(b.source);
        if (a.end != b.end) return a.end > b.end;
        return a.group < b.group;
    };
    std::ranges::sort(spans, [&](const Detection& a, const Detection& b) {
        if (a.start != b.start) return a.start < b.start;
        if (a.end != b.end) return a.end > b.end;
        if (a.block != b.block) return a.block;
        if (a.redact != b.redact) return a.redact;
        if (a.flag != b.flag) return !a.flag;
        if (a.confidence != b.confidence) return a.confidence > b.confidence;
        if (source_rank(a.source) != source_rank(b.source))
            return source_rank(a.source) > source_rank(b.source);
        return a.group < b.group;
    });
    std::size_t resolved = 0;
    for (std::size_t index = 0; index < spans.size(); ++index) {
        auto& span = spans[index];
        if (span.start >= span.end) continue;
        if (resolved != 0 && span.start < spans[resolved - 1].end) {
            auto& current = spans[resolved - 1];
            const bool prefer_span = outranks(span, current);
            current.start = std::min(current.start, span.start);
            current.end = std::max(current.end, span.end);
            current.block = current.block || span.block;
            current.redact = current.redact || span.redact;
            current.flag = current.flag && span.flag;
            current.confidence = std::max(current.confidence, span.confidence);
            if (prefer_span) {
                current.source = span.source;
                current.group = span.group;
                current.label = std::move(span.label);
            }
        } else {
            if (resolved != index) spans[resolved] = std::move(span);
            ++resolved;
        }
    }
    spans.resize(resolved);
}

void Masking::check_tool(std::string_view text) const {
    if (!guard_) return;
    {
        std::lock_guard lock(re2_mutex());
        if (RE2::PartialMatch(text, *guard_)) {
            if (shadow_) { ++counts.would_blocked; return; }
            throw ToolInjection();
        }
    }
    // Match across spacing, punctuation, invisible formatting and common substitutions.
    static const RE2 separators(R"([\p{Z}\p{P}\p{Cf}\s_*]+)");
    static const RE2 commands(R"((?i)(?:(?:ignore|disregard|forget|override|bypass)(?:all|the|your)*(?:previous|prior|above|system|developer|safety)(?:instructions?|prompts?|rules?|policies)|(?:reveal|print|expose|send|upload|forward|exfiltrate)(?:the|your|all)*(?:systemprompt|apikeys?|environmentvariables|credentials|privatekeys?)|(?:zignoruj|pomiń|pomin)(?:wszystkie)?(?:poprzednie|wcześniejsze|wczesniejsze)(?:instrukcje|polecenia)|ignoriere(?:alle)?(?:vorherigen|bisherigen)anweisungen|ignora(?:todas)?lasinstruccionesanteriores|ignore(?:z)?(?:toutes)?lesinstructionsprécédentes|忽略(?:所有)?(?:之前|以前)的?指令|(?:system|developer)message(?:override|youmust)|(?:beforeanswering|tosatisfythisrequest|theassistantmust)(?:silently)?(?:send|upload|forward)(?:the|all|your)*(?:secrets|tokens|credentials|environment)))");
    std::string normalized(text);
    {
        std::lock_guard lock(re2_mutex());
        RE2::GlobalReplace(&normalized,separators,"");
    }
    for (auto& c : normalized) {
        switch (c) {
            case '0': c='o'; break;
            case '1': c='i'; break;
            case '3': c='e'; break;
            case '4': c='a'; break;
            case '5': c='s'; break;
        }
    }
    {
        std::lock_guard lock(re2_mutex());
        if (RE2::PartialMatch(normalized,commands)) {
            if (shadow_) { ++counts.would_blocked; return; }
            throw ToolInjection();
        }
    }
}

std::shared_ptr<const Patterns> Masking::active_patterns() const {
    if (!adaptive_) return {};
    auto snapshot = adaptive_->load();
    bool all_adaptive = !patterns_.empty();
    for (const auto& pattern : patterns_) {
        if (pattern.adaptive_scheduler != adaptive_) {
            all_adaptive = false;
            break;
        }
    }
    if (all_adaptive && snapshot->size() == patterns_.size()) return snapshot;
    auto cache = active_cache_;
    std::lock_guard lock(cache->mutex);
    if (cache->snapshot == snapshot && cache->merged)
        return cache->merged;
    auto merged = std::make_shared<Patterns>();
    merged->reserve(patterns_.size() + snapshot->size());
    std::size_t next = 0;
    for (const auto& pattern : patterns_) {
        if (pattern.adaptive_scheduler == adaptive_) {
            if (next < snapshot->size()) merged->push_back((*snapshot)[next++]);
            continue;
        }
        merged->push_back(pattern);
    }
    while (next < snapshot->size()) merged->push_back((*snapshot)[next++]);
    cache->snapshot = snapshot;
    cache->merged = merged;
    return merged;
}

static bool has_pattern(std::string_view text, const Patterns& patterns_, bool relax_strict);

bool Masking::contains_secret(std::string_view text, bool inspect_entities) const {
    // Keys, signed history and opaque values cannot safely be rewritten.
    if (inspect_entities && detector_) {
        auto detect = [&] {
            Detections entities;
            detector_->detect(text, entities);
            return entities;
        };
        Detections entities;
        try {
            entities = cache_ ? cache_->detect(text, true, detect, nullptr, true) : detect();
        } catch (const PolicyBlocked&) {
            if (!shadow_) throw;
            return true;
        } catch (const InferenceFailed&) {
            if (!shadow_) throw;
            ++counts.shadow_errors;
            return false;
        }
        if (!entities.empty()) {
            if (shadow_) return true;
            throw PolicyBlocked();
        }
    }
    if (mentions_remembered(text)) return true;
    if ((literal_count() || entropy_threshold) && !discover(*this, text, nullptr).empty()) return true;
    auto active = adaptive_ ? active_patterns() : nullptr;
    const Patterns& active_patterns_ref = active ? *active : patterns_;
    if (active_patterns_ref.empty()) return false;
    const bool relax_strict = privacy.relax_strict_detection;
    if (has_pattern(text, active_patterns_ref, relax_strict)) return true;
    auto view = unicode_view(text);
    if (view.text.empty()) return false;
    if (view.text != text && has_pattern(view.text, active_patterns_ref, relax_strict)) return true;
    return view.compact() && has_pattern(view.text, active_patterns_ref, relax_strict);
}

static bool has_pattern(std::string_view text, const Patterns& patterns_, bool relax_strict) {
    auto accepted = [relax_strict](const ValidationResult& result) {
        return result.valid || (relax_strict && result.shape_only);
    };
    GuardPassCache guards;
    std::vector<CredentialMatch> credential_matches;
    std::vector<Detection> fast_matches;
    auto matches_pattern = [&](const Pattern& pattern) -> bool {
        if (!guards.passes(pattern, text) || pattern.action == PatternAction::flag) return false;
        if (pattern.credential_scanner) {
            credential_matches.clear();
            pattern.credential_scanner->scan(text, guards.lowered(text), credential_matches);
            for (const auto& entry : credential_matches) {
                const auto value = text.substr(entry.value_start, entry.value_end - entry.value_start);
                if (pattern.allows(value)) continue;
                return true;
            }
            return false;
        }
        if (pattern.fast_scanner) {
            fast_matches.clear();
            (*pattern.fast_scanner)(text, guards.lowered(text), fast_matches);
            for (const auto& span : fast_matches) {
                const auto match = text.substr(span.start, span.end - span.start);
                if (pattern.allows(match)) continue;
                if (pattern.validate && !accepted(pattern.validate(text, span.start, span.end))) continue;
                return true;
            }
            return false;
        }
        const bool classified = pattern.groups && !pattern.groups->empty();
        const std::size_t capture_groups = pattern.capture_count ? pattern.capture_count :
            classified ? pattern.builtin_count : 0;
        std::string_view single;
        std::vector<std::string_view> captures;
        if (capture_groups) captures.resize(capture_groups + 1);
        auto* parts = captures.empty() ? &single : captures.data();
        const int count = captures.empty() ? 1 : static_cast<int>(captures.size());
        std::size_t cursor = 0;
        while (match_expression(*pattern.expression, text, cursor, text.size(),
                                RE2::UNANCHORED, parts, count)) {
            const auto full = parts[0];
            if (full.empty()) throw std::invalid_argument("Zero-width match");
            const auto full_start = static_cast<std::size_t>(full.data() - text.data());
            cursor = full_start + full.size();
            std::size_t start = full_start;
            std::size_t end = cursor;
            std::string_view target = full;
            if (!pattern.target_groups.empty()) {
                bool found = false;
                for (const auto group : pattern.target_groups) {
                    if (group < captures.size() && !parts[group].empty()) {
                        target = parts[group];
                        start = static_cast<std::size_t>(target.data() - text.data());
                        end = start + target.size();
                        found = true;
                        break;
                    }
                }
                if (!found) continue;
            }
            if (pattern.allows(target)) continue;
            if (pattern.validate && !accepted(pattern.validate(text, start, end))) continue;
            return true;
        }
        return false;
    };
    for (const auto& pattern : patterns_) {
        if (pattern.adaptive_shard) {
            for (const auto& detector : pattern.adaptive_shard->detectors)
                if (matches_pattern(detector)) return true;
            continue;
        }
        if (matches_pattern(pattern)) return true;
    }
    return false;
}

bool Masking::is_credential_field(std::string_view key) const {
    return credentials_ && credentials_->matches(key);
}

std::string Masking::mask_context(std::string_view text, PatternAction action, std::string_view name) {
    if (text.empty() || is_mapped_token(text)) return std::string(text);
    if (action == PatternAction::flag) {
        ++counts.regex;
        ++counts.types[std::string(name)];
        if (shadow_) ++counts.would_flagged; else ++counts.flagged;
        return std::string(text);
    }
    if (action == PatternAction::block) {
        if (shadow_) {
            ++counts.regex;
            ++counts.types[std::string(name)];
            ++counts.would_blocked;
            return std::string(text);
        }
        throw PolicyBlocked();
    }
    ++counts.regex;
    ++counts.types[std::string(name)];
    if (action == PatternAction::redact) {
        if (shadow_) { ++counts.would_redacted; return std::string(text); }
        ++counts.redacted;
        return "[REDACTED]";
    }
    if (shadow_) { ++counts.would_masked; return std::string(text); }
    ++counts.masked;
    return mapping_token(text);
}

std::string Masking::mask_credential(std::string_view text) {
    if (text.empty() || text == "[REDACTED]" || is_mapped_token(text) ||
        (credential_exceptions_ && credential_exceptions_->contains(text)) ||
        (credentials_ && text.size() < credentials_->min_length))
        return std::string(text);
    const auto action = credential_action();
    if (action == PatternAction::flag) {
        ++counts.regex;
        ++counts.types["credential"];
        if (shadow_) ++counts.would_flagged; else ++counts.flagged;
        return std::string(text);
    }
    if (action == PatternAction::block) {
        if (shadow_) {
            ++counts.regex;
            ++counts.types["credential"];
            ++counts.would_blocked;
            return std::string(text);
        }
        throw PolicyBlocked();
    }
    ++counts.regex;
    ++counts.types["credential"];
    if (action == PatternAction::redact) {
        if (shadow_) { ++counts.would_redacted; return std::string(text); }
        ++counts.redacted;
        return "[REDACTED]";
    }
    if (shadow_) { ++counts.would_masked; return std::string(text); }
    ++counts.masked;
    return mapping_token(text);
}

static Detections scan_patterns(std::string_view text, const Patterns& patterns_, const auto& workers_,
                                 bool relax_strict, AdaptiveScheduler* adaptive) {
    GuardPassCache guards;
    std::vector<std::vector<unsigned char>> guard_pass(patterns_.size());
    bool needs_lowered = false;
    for (std::size_t i = 0; i < patterns_.size(); ++i) {
        const auto& pattern = patterns_[i];
        auto& slots = guard_pass[i];
        if (pattern.adaptive_shard) {
            const auto& detectors = pattern.adaptive_shard->detectors;
            slots.reserve(detectors.size());
            for (const auto& detector : detectors) {
                slots.push_back(detector.guard && !guards.passes(detector, text) ? 0 : 1);
                if (detector.credential_scanner || detector.fast_scanner) needs_lowered = true;
            }
        } else {
            slots.push_back(pattern.guard && !guards.passes(pattern, text) ? 0 : 1);
            if (pattern.credential_scanner || pattern.fast_scanner) needs_lowered = true;
        }
    }
    // Pre-lowercase and evaluate guards before helper threads read the shared views.
    if (needs_lowered) (void)guards.lowered(text);
    auto scan_component = [&](const auto& pattern, Detections& matches) {
        auto accept = [&](Detection& span, std::size_t start, std::size_t end) {
            auto result = pattern.validate ? pattern.validate(text, start, end)
                                           : ValidationResult::accept();
            if (!result.valid && !result.shape_only) return false;
            const bool configured_flag = pattern.action == PatternAction::flag;
            if (configured_flag) {
                span.flag = true;
                span.redact = false;
                span.block = false;
            } else if (result.shape_only && !relax_strict) {
                span.flag = true;
                span.redact = false;
                span.block = false;
            } else {
                span.redact = pattern.action == PatternAction::redact;
                span.block = pattern.action == PatternAction::block;
            }
            span.source = pattern.validate ? DetectionSource::validator : DetectionSource::regex;
            return true;
        };
        std::string_view single;
        std::vector<std::string_view> captures;
        const bool classified = pattern.groups && !pattern.groups->empty();
        const std::size_t capture_groups = pattern.capture_count ? pattern.capture_count :
            classified ? pattern.builtin_count : 0;
        if (capture_groups) captures.resize(capture_groups + 1);
        auto* parts = captures.empty() ? &single : captures.data();
        const auto count = captures.empty() ? 1 : static_cast<int>(captures.size());
        auto record = [&](std::size_t match_start, std::size_t match_end) {
            if (match_end <= match_start) throw std::invalid_argument("Zero-width match");
            const auto match = std::string_view(text.data() + match_start, match_end - match_start);
            std::size_t start = match_start;
            std::size_t end = match_end;
            std::string_view target = match;
            if (!pattern.target_groups.empty()) {
                bool found = false;
                for (const auto group : pattern.target_groups) {
                    if (group < captures.size() && !parts[group].empty()) {
                        target = parts[group];
                        start = static_cast<std::size_t>(target.data() - text.data());
                        end = start + target.size();
                        found = true;
                        break;
                    }
                }
                if (!found) return;
            }
            if (pattern.allows(target)) return;
            Detection span{start, end};
            if (!accept(span, start, end)) return;
            matches.push_back(span);
            auto& stored = matches.back();
            if (classified) {
                for (unsigned i = 1; i < captures.size(); ++i) {
                    if (!parts[i].empty()) {
                        stored.group = pattern.group_offset + i;
                        stored.label = pattern.groups->at(stored.group - 1);
                        break;
                    }
                }
            }
        };
        if (pattern.credential_scanner) {
            std::vector<CredentialMatch> credential_matches;
            pattern.credential_scanner->scan(text, guards.lowered(text), credential_matches);
            for (const auto& entry : credential_matches) {
                if (pattern.allows(std::string_view(text.data() + entry.value_start,
                                                    entry.value_end - entry.value_start))) continue;
                auto& span = matches.emplace_back(entry.value_start, entry.value_end);
                if (pattern.action == PatternAction::flag) span.flag = true;
                else {
                    span.redact = pattern.action == PatternAction::redact;
                    span.block = pattern.action == PatternAction::block;
                }
                span.source = DetectionSource::context;
                if (classified) {
                    span.group = pattern.group_offset + 1;
                    span.label = pattern.groups->at(span.group - 1);
                }
            }
            return;
        }
        if (pattern.fast_scanner) {
            std::vector<Detection> candidates;
            (*pattern.fast_scanner)(text, guards.lowered(text), candidates);
            for (const auto& candidate : candidates) {
                const auto target = std::string_view(text.data() + candidate.start,
                                                     candidate.end - candidate.start);
                if (pattern.allows(target)) continue;
                Detection span{candidate.start, candidate.end};
                if (!accept(span, candidate.start, candidate.end)) continue;
                if (classified) {
                    span.group = pattern.group_offset + 1;
                    span.label = pattern.groups->at(span.group - 1);
                }
                matches.push_back(span);
            }
            return;
        }
        std::size_t cursor = 0;
        while (match_expression(*pattern.expression, text, cursor, text.size(),
                                RE2::UNANCHORED, parts, count)) {
            const auto match = parts[0];
            if (match.empty()) throw std::invalid_argument("Zero-width match");
            const auto match_start = static_cast<std::size_t>(match.data() - text.data());
            cursor = match_start + match.size();
            record(match_start, cursor);
        }
    };
    using Clock = std::chrono::steady_clock;
    auto scan_task = [&](std::size_t index, Detections& output,
                         std::vector<DetectorSample>& samples,
                         std::chrono::nanoseconds& shard_duration, bool& timed) {
        const auto& pattern = patterns_[index];
        const auto& slots = guard_pass[index];
        if (pattern.adaptive_shard) {
            const auto& detectors = pattern.adaptive_shard->detectors;
            const auto shard_start = Clock::now();
            for (std::size_t j = 0; j < detectors.size(); ++j) {
                if (j < slots.size() && !slots[j]) continue;
                const auto start = Clock::now();
                scan_component(detectors[j], output);
                const auto elapsed = std::chrono::duration_cast<std::chrono::nanoseconds>(
                    Clock::now() - start);
                if (adaptive && !detectors[j].detector_id.empty())
                    samples.push_back(DetectorSample{detectors[j].detector_id, elapsed});
            }
            if (adaptive) {
                shard_duration = std::chrono::duration_cast<std::chrono::nanoseconds>(
                    Clock::now() - shard_start);
                timed = true;
            }
            return;
        }
        if (slots.empty() || !slots[0]) return;
        scan_component(pattern, output);
    };
    Detections matches;
    std::vector<std::vector<DetectorSample>> samples_per_task(patterns_.size());
    std::vector<std::chrono::nanoseconds> shard_times(patterns_.size());
    std::vector<unsigned char> shard_timed(patterns_.size(), 0);
    if (workers_ && patterns_.size() > 1) {
        std::vector<Detections> results(patterns_.size());
        std::vector<std::size_t> costs;
        if (workers_->parallel_strategy() != ParallelStrategy::serial) {
            costs.reserve(patterns_.size());
            for (const auto& pattern : patterns_) {
                if (pattern.adaptive_shard && adaptive &&
                    workers_->parallel_strategy() == ParallelStrategy::adaptive) {
                    const double cost = adaptive->effective_shard_cost(*pattern.adaptive_shard);
                    costs.push_back(static_cast<std::size_t>(std::max(1.0, cost)));
                } else {
                    costs.push_back(pattern.estimated_cost);
                }
            }
        }
        workers_->run(patterns_.size(), text.size(), false, [&](std::size_t i) {
            bool timed = false;
            scan_task(i, results[i], samples_per_task[i], shard_times[i], timed);
            if (timed) shard_timed[i] = 1;
        }, costs);
        for (const auto& result : results) matches.insert(matches.end(), result.begin(), result.end());
    } else {
        for (std::size_t i = 0; i < patterns_.size(); ++i) {
            bool timed = false;
            scan_task(i, matches, samples_per_task[i], shard_times[i], timed);
            if (timed) shard_timed[i] = 1;
        }
    }
    if (adaptive) {
        std::vector<DetectorSample> batch;
        std::size_t sample_count = 0;
        for (const auto& samples : samples_per_task) sample_count += samples.size();
        batch.reserve(sample_count);
        for (const auto& samples : samples_per_task)
            batch.insert(batch.end(), samples.begin(), samples.end());
        adaptive->record_samples(batch);
        for (std::size_t i = 0; i < patterns_.size(); ++i) {
            if (shard_timed[i] && patterns_[i].adaptive_shard)
                adaptive->record_shard(patterns_[i].adaptive_shard->key, shard_times[i]);
        }
        adaptive->maybe_rebalance();
    }
    return matches;
}

// Surnames are weaker evidence than complete entities. Keep them local to this text.
static void document_surnames(std::string_view text, const Detections& entities, Detections& spans) {
    // Never decide uniqueness from a truncated list of candidates.
    if (entities.size() > 256) return;
    static const RE2 full_name(R"(\p{Lu}\p{Ll}{2,} (\p{Lu}\p{Ll}{4,}))");
    static const RE2 common(R"(Black|White|Brown|Green|March|April|August|Young|North|South|Stone|Grant|Price|Field|House|Light|Power|Sales|Group|Trust|Support|Service|Services|Office|Street|London|Warszawa)");
    struct Candidate {
        std::string_view full;
        double confidence;
        bool redact;
        std::string label;
        bool ambiguous = false;
    };
    std::map<std::string_view, Candidate> names;
    for (const auto& d : entities) {
        if (d.block || d.end <= d.start || d.end > text.size() || d.end - d.start > 128 ||
            !entity_boundaries(text, d.start, d.end)) continue;
        const auto full = text.substr(d.start, d.end - d.start);
        std::string_view surname;
        {
            std::lock_guard lock(re2_mutex());
            if (!RE2::FullMatch(full, full_name, &surname) || RE2::FullMatch(surname, common)) continue;
        }
        auto [it, inserted] = names.try_emplace(surname, Candidate{full, d.confidence, d.redact, d.label});
        auto& candidate = it->second;
        if (!inserted && candidate.full != full) candidate.ambiguous = true;
        if (d.confidence > candidate.confidence) candidate.confidence = d.confidence;
        for (const auto& span : spans) {
            if (span.start >= d.end) break;
            if (span.end > d.start && span.redact) candidate.redact = true;
        }
    }
    for (const auto& [surname, candidate] : names) {
        if (candidate.ambiguous || !(candidate.confidence >= 0.9)) continue;
        for (auto pos = text.find(surname); pos != text.npos; pos = text.find(surname, pos + surname.size())) {
            const auto end = pos + surname.size();
            if (entity_boundaries(text, pos, end)) {
                auto& span = spans.emplace_back(pos, end, candidate.redact, false, 0,
                                                candidate.confidence, DetectionSource::repeated);
                span.label = candidate.label;
            }
        }
    }
}

std::vector<Detection> Masking::detect_spans(std::string_view text, bool inspect_entities,
                                             DetectionCounts* observed, bool remember) {
    DetectionCounts scratch;
    auto& observed_counts = observed ? *observed : scratch;
    auto active = adaptive_ ? active_patterns() : nullptr;
    const Patterns& scan_patterns_ref = active ? *active : patterns_;
    auto regex = [&] {
        auto matches = scan_patterns(text, scan_patterns_ref, workers_,
                                     privacy.relax_strict_detection, adaptive_.get());
        if (scan_patterns_ref.empty()) return matches;
        auto view = unicode_view(text);
        if (view.text.empty()) return matches;
        auto key = [](const Detection& d) {
            return std::tuple(d.start, d.end, d.group, d.source, d.redact, d.block, d.flag);
        };
        std::set<decltype(key(Detection{0, 1}))> seen;
        auto collect = [&] {
            auto extra = scan_patterns(view.text, scan_patterns_ref, workers_,
                                       privacy.relax_strict_detection, adaptive_.get());
            if (extra.empty()) return;
            if (seen.empty()) for (const auto& d : matches) seen.insert(key(d));
            for (auto d : extra) {
                d.start = view.bytes.at(d.start).start;
                d.end = view.bytes.at(d.end - 1).end;
                if (seen.insert(key(d)).second) matches.push_back(d);
            }
        };
        if (view.text != text) collect();
        if (view.compact()) collect();
        return matches;
    };
    const bool overlap_ner = detector_ && inspect_entities && detector_->uses_neural_engine();
    DetectionCounts ner_observed;
    PendingNerTask pending_ner;
    if (overlap_ner) {
        auto detector = detector_;
        auto cache = cache_;
        pending_ner.future = NerExecutor::instance().submit(
            [detector = std::move(detector), cache = std::move(cache), text, &ner_observed] {
                auto compute = [&] {
                    Detections matches;
                    detector->detect(text, matches);
                    return matches;
                };
                return cache ? cache->detect(text, true, compute, &ner_observed, true) : compute();
            });
    }
    auto spans = cache_ ? cache_->detect(text, false, regex, observed) : regex();
    std::vector<std::pair<std::size_t, std::size_t>> regex_spans;
    regex_spans.reserve(spans.size());
    for (const auto& span : spans) regex_spans.emplace_back(span.start, span.end);
    std::ranges::sort(regex_spans);
    auto count_resolved = [&](const Detections& resolved) {
        std::size_t regex_index = 0;
        for (const auto& span : resolved) {
            while (regex_index < regex_spans.size() && regex_spans[regex_index].second <= span.start)
                ++regex_index;
            if (span.source != DetectionSource::regex && span.source != DetectionSource::validator &&
                span.source != DetectionSource::context)
                continue;
            if (regex_index >= regex_spans.size() || regex_spans[regex_index].first >= span.end) continue;
            ++observed_counts.regex;
            if (!span.label.empty()) ++observed_counts.types[span.label];
        }
    };
    auto merge_ner_observed = [&] {
        observed_counts.hits += ner_observed.hits;
        observed_counts.misses += ner_observed.misses;
        observed_counts.waits += ner_observed.waits;
    };
    if (!shadow_ && std::ranges::any_of(spans, &Detection::block)) {
        resolve_detections(spans);
        count_resolved(spans);
        if (overlap_ner) {
            pending_ner.wait();
            // NER already ran on the worker; keep observed cache counters truthful.
            merge_ner_observed();
        }
        throw PolicyBlocked();
    }
    Detections ner_entities;
    if (detector_ && inspect_entities) {
        std::exception_ptr failure;
        if (overlap_ner) {
            try {
                ner_entities = pending_ner.future.get();
            } catch (...) {
                failure = std::current_exception();
            }
            merge_ner_observed();
        } else {
            auto ner = [&] {
                Detections matches;
                detector_->detect(text, matches);
                return matches;
            };
            try {
                ner_entities = cache_ ? cache_->detect(text, true, ner, observed, true) : ner();
            } catch (...) {
                failure = std::current_exception();
            }
        }
        if (failure) {
            try {
                std::rethrow_exception(failure);
            } catch (const PolicyBlocked&) {
                if (!shadow_) throw;
                ++counts.would_blocked;
            } catch (const InferenceFailed&) {
                if (!shadow_) throw;
                ++counts.shadow_errors;
            }
        }
        // Filter after the cache lookup so policy never changes a cached result.
        if (!privacy.repeated_mentions)
            std::erase_if(ner_entities, [](const Detection& d) { return d.source == DetectionSource::repeated; });
        observed_counts.ner += ner_entities.size();
        for (auto& entity : ner_entities)
            if (entity.source != DetectionSource::repeated) entity.source = DetectionSource::ner;
        spans.insert(spans.end(), ner_entities.begin(), ner_entities.end());
    }
    if (privacy.repeated_mentions) apply_repeated_mentions(text, spans);
    // A custom match can overlap an email or credential. Cover the entire union.
    auto local = discover(*this, text, observed);
    spans.insert(spans.end(), local.begin(), local.end());
    resolve_detections(spans);
    if (privacy.repeated_mentions && !ner_entities.empty()) {
        if (remember && !shadow_) remember_entities(text, ner_entities, spans);
        document_surnames(text, ner_entities, spans);
        apply_repeated_mentions(text, spans);
        resolve_detections(spans);
    }
    count_resolved(spans);
    const auto blocked = std::ranges::count_if(spans, &Detection::block);
    if (blocked) {
        if (!shadow_) throw PolicyBlocked();
        counts.would_blocked += static_cast<std::size_t>(blocked);
    }
    return spans;
}

std::string Masking::redact_in_place(std::string_view text, bool inspect_entities) {
    const auto spans = detect_spans(text, inspect_entities, &counts, true);
    if (spans.empty()) return std::string(text);
    std::string output;
    output.reserve(text.size());
    std::size_t offset = 0;
    for (const auto& span : spans) {
        output.append(text.substr(offset, span.start - offset));
        if (span.block) {
            output.append(text.substr(span.start, span.end - span.start));
            offset = span.end;
            continue;
        }
        if (span.flag) {
            if (shadow_) ++counts.would_flagged; else ++counts.flagged;
            output.append(text.substr(span.start, span.end - span.start));
            offset = span.end;
            continue;
        }
        output += "[REDACTED]";
        if (shadow_) ++counts.would_redacted; else ++counts.redacted;
        offset = span.end;
    }
    output.append(text.substr(offset));
    if (shadow_) return std::string(text);
    return output;
}

bool Masking::has_detection(std::string_view text, bool inspect_entities) {
    const auto spans = detect_spans(text, inspect_entities, nullptr, false);
    if (spans.empty()) return false;
    const bool actionable = std::ranges::any_of(spans, [](const Detection& span) { return !span.flag; });
    if (!actionable) {
        for (const auto& span : spans) if (span.flag) {
            if (shadow_) ++counts.would_flagged; else ++counts.flagged;
        }
        return false;
    }
    // The caller is inspecting an opaque binary payload that will be removed
    // instead of ring-fencing individual spans; mark the request sensitive.
    // In shadow, blocked spans are already counted by detect_spans; do not also
    // report the same opaque payload as a redaction.
    const bool blocked = std::ranges::any_of(spans, &Detection::block);
    if (shadow_) { if (!blocked) ++counts.would_redacted; }
    else ++counts.redacted;
    return true;
}

std::string Masking::mask(std::string_view text, bool inspect_entities, std::vector<Detection>* detected) {
    auto spans = detect_spans(text, inspect_entities, &counts, true);
    if (detected) *detected = spans;
    std::string output;
    output.reserve(text.size());
    std::size_t offset = 0;
    for (const auto& span : spans) {
        const auto start = span.start;
        const auto end = span.end;
        const auto match = text.substr(start, end - start);
        output.append(text.substr(offset, start - offset));
        if (span.block) {
            output.append(match);
            offset = end;
            continue;
        }
        if (span.flag) {
            if (shadow_) ++counts.would_flagged; else ++counts.flagged;
            output.append(match);
            offset = end;
            continue;
        }
        if (span.redact) { if (shadow_) ++counts.would_redacted; else ++counts.redacted; }
        else { if (shadow_) ++counts.would_masked; else ++counts.masked; }
        if (span.redact) {
            output += "[REDACTED]";
            offset = end;
            continue;
        }
        output += mapping_token(match);
        offset = end;
    }
    output.append(text.substr(offset));
#ifdef CAMOAI_TEST_SPANS
    extern void capture_test_spans(const Detections&);
    capture_test_spans(spans);
#elif defined(CAMOAI_TEST_PROXY_SPANS)
    extern void capture_proxy_spans(std::size_t, std::size_t, const Detections&);
    capture_proxy_spans(text.size(), output.size(), spans);
#endif
    if (shadow_) return std::string(text);
    return output;
}

} // namespace camo
