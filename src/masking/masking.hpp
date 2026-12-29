// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include "core/constants.hpp"
#include "detection/credential_matcher.hpp"
#include "detection/parallel_strategy.hpp"
#include "core/json_policy.hpp"
#include "detection/literal_matcher.hpp"
#include "ner/ner.hpp"
#include "core/pseudonyms.hpp"

#include <memory>
#include <functional>
#include "core/json.hpp"
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace re2 { class RE2; }

namespace camo {

enum class PatternAction { mask, redact, block, flag };

struct ValidationResult {
    bool valid = false;
    bool shape_only = false;
    ValidationResult() = default;
    ValidationResult(bool accepted) : valid(accepted) {}
    static constexpr ValidationResult accept() { return ValidationResult(true); }
    static constexpr ValidationResult shape() { return ValidationResult(false, true); }
    static constexpr ValidationResult reject() { return ValidationResult(); }
    constexpr ValidationResult(bool accepted, bool shape) : valid(accepted), shape_only(shape) {}
};

struct GuardClause {
    std::vector<std::string> literals;
    std::function<bool(std::string_view, std::string_view)> predicate;
};

struct PatternGuard {
    std::vector<GuardClause> clauses;
};

class GuardIndex;
class AdaptiveScheduler;
class AdaptiveWeights;
struct AdaptiveShard;

struct Pattern {
    std::shared_ptr<const re2::RE2> expression;
    std::shared_ptr<const std::vector<std::string>> groups;
    std::size_t builtin_count = 0;
    PatternAction action = PatternAction::mask;
    unsigned group_offset = 0;
    using Exceptions = std::set<std::string, std::less<>>;
    std::shared_ptr<const Exceptions> exceptions;
    unsigned capture_count = 0;
    std::vector<unsigned> target_groups;
    std::function<ValidationResult(std::string_view, std::size_t, std::size_t)> validate;
    std::shared_ptr<const PatternGuard> guard;
    std::shared_ptr<const GuardIndex> guard_index;
    std::size_t guard_slot = 0;
    std::shared_ptr<const CredentialScanner> credential_scanner;
    using FastScanner = std::function<void(std::string_view, std::string_view, std::vector<Detection>&)>;
    std::shared_ptr<const FastScanner> fast_scanner;
    bool credential_pattern = false;
    std::size_t estimated_cost = 0;
    // Stable identifier for adaptive measurements (survives shard rebuilds).
    std::string detector_id;
    // Adaptive shards execute measured per-detector components sequentially.
    std::shared_ptr<const AdaptiveShard> adaptive_shard;
    // Non-empty on patterns returned from pattern construction so Masking can
    // attach to the scheduler; scheduler snapshots deliberately leave it null
    // to avoid a reference cycle.
    std::shared_ptr<AdaptiveScheduler> adaptive_scheduler;
    bool allows(std::string_view value) const {
        return exceptions && exceptions->contains(value);
    }
};

struct AdaptiveShard {
    PatternAction action = PatternAction::mask;
    std::string key;
    std::vector<Pattern> detectors;
};

struct StringHash {
    using is_transparent = void;
    std::size_t operator()(std::string_view value) const noexcept {
        return std::hash<std::string_view>{}(value);
    }
};
using Patterns = std::vector<Pattern>;

class GuardIndex {
public:
    explicit GuardIndex(const Patterns& patterns);
    ~GuardIndex();
    std::vector<unsigned char> evaluate(std::string_view text, std::string_view lowered) const;
private:
    struct Impl;
    std::shared_ptr<const Impl> impl_;
};

struct CredentialSettings {
    std::set<std::string, std::less<>> fields;
    PatternAction action = PatternAction::mask;
    std::size_t min_length = 3;
    bool enabled = true;
    bool matches(std::string_view key) const;
};
CredentialSettings default_credentials();
CredentialSettings load_credentials(const camo::Json& settings);

Patterns load_patterns(const camo::Json& config, bool classify = false,
                       const CredentialSettings* credentials = nullptr,
                       std::size_t regex_shards = 1,
                       ParallelStrategy strategy = ParallelStrategy::serial,
                       std::shared_ptr<AdaptiveWeights> adaptive_weights = {});
const Patterns& default_patterns();
Patterns extra_patterns(const camo::Json& rules);

class DetectionCache;

struct ToolInjection : PolicyBlocked {};
std::shared_ptr<const re2::RE2> load_tool_guard(const camo::Json& options);

struct JsonContextField {
    std::string name;
    PatternAction action = PatternAction::mask;
    std::set<std::string, std::less<>> aliases;
    std::vector<std::vector<std::string>> paths;
};

struct JsonContextSettings {
    std::vector<JsonContextField> fields;
    std::unordered_map<std::string, std::size_t, StringHash, std::equal_to<>> alias_index;
    const JsonContextField* match(std::string_view key, const std::vector<std::string>& path) const;
};
JsonContextSettings default_json_context();
JsonContextSettings load_json_context(const camo::Json& settings);
std::shared_ptr<const CredentialSettings> shared_default_credentials();
std::shared_ptr<const JsonContextSettings> shared_default_json_context();

struct DetectionPolicy {
    Patterns patterns;
    Detector detector;
    std::shared_ptr<DetectionCache> cache;
    std::shared_ptr<WorkSharing> workers;
    std::shared_ptr<const re2::RE2> tool_guard;
    std::shared_ptr<const CredentialSettings> credentials;
    std::shared_ptr<const JsonContextSettings> json_context;
    std::function<void(class Masking&)> initialize;
    PrivacySettings privacy;
};

void resolve_detections(std::vector<Detection>& spans);

class Masking {
public:
    struct RestoreRules {
        bool text = true;
        bool arguments = true;
        std::unordered_map<std::string, bool> tools;
        std::unordered_map<std::string, std::unordered_map<std::string, bool>> fields;
        bool allows(std::string_view tool, std::string_view field, bool arguments_field) const {
            if (arguments_field && !arguments) return false;
            if (!arguments_field && !text) return false;
            if (auto t = tools.find(std::string(tool)); t != tools.end() && !t->second) return false;
            if (auto t = fields.find(std::string(tool)); t != fields.end()) {
                if (auto f = t->second.find(std::string(field)); f != t->second.end()) return f->second;
            }
            return true;
        }
    };
    explicit Masking(const Patterns& patterns = default_patterns(), Detector detector = {},
                     std::optional<PseudonymKey> key = {}, std::string scope = {})
        : patterns_(patterns), detector_(std::move(detector)), key_(key), scope_(std::move(scope)) {
        credentials_ = shared_default_credentials();
        json_context_ = shared_default_json_context();
        for (const auto& pattern : patterns_) {
            if (pattern.credential_pattern && pattern.exceptions) {
                credential_exceptions_ = pattern.exceptions;
                break;
            }
        }
        for (const auto& pattern : patterns_) {
            if (pattern.adaptive_scheduler) {
                adaptive_ = pattern.adaptive_scheduler;
                break;
            }
        }
    }
    explicit Masking(const DetectionPolicy& policy, std::optional<PseudonymKey> key = {}, std::string scope = {})
        : Masking(policy.patterns, policy.detector, key, std::move(scope)) {
        if (policy.initialize) policy.initialize(*this);
        guard_ = policy.tool_guard;
        cache_ = policy.cache;
        workers_ = policy.workers;
        privacy = policy.privacy;
        if (policy.credentials) credentials_ = policy.credentials;
        if (policy.json_context) json_context_ = policy.json_context;
    }
    mutable DetectionCounts counts;
    RestoreRules restore_rules;
    std::vector<std::string> literals;
    std::shared_ptr<const SecretSet> literal_snapshot;
    const std::shared_ptr<const LiteralMatcher>& cached_literals_matcher() const {
        if (!literals_matcher || literals_matcher_values != literals) {
            auto matcher = std::make_shared<LiteralMatcher>(literals);
            literals_matcher_values = literals;
            literals_matcher = std::move(matcher);
        }
        return literals_matcher;
    }
    mutable std::shared_ptr<const LiteralMatcher> literals_matcher;
    mutable std::vector<std::string> literals_matcher_values;
    std::size_t literal_count() const { return (literal_snapshot ? literal_snapshot->size() : 0) + literals.size(); }
    PrivacySettings privacy;
    unsigned decode_depth = 0;
    std::size_t decode_budget = 0;
    void inspect_encoded(const camo::Json& body);
    double entropy_threshold = 0;
    std::size_t entropy_length = 24;
    bool scoped() const { return restore_enabled_ && (!restore_rules.tools.empty() || !restore_rules.fields.empty()); }
    bool restore_enabled() const { return restore_enabled_; }
    void disable_restore() { restore_enabled_ = false; }
    void set_shadow(bool enabled) { shadow_ = enabled; }
    bool shadow() const { return shadow_; }
    void rescope(std::string& payload, std::string scope);
    void check_tool(std::string_view text) const;
    bool contains_secret(std::string_view text, bool inspect_entities = true) const;
    bool is_credential_field(std::string_view key) const;
    PatternAction credential_action() const { return credentials_ ? credentials_->action : PatternAction::mask; }
    std::string mask_credential(std::string_view text);
    bool is_mapped_token(std::string_view text) const;
    std::string mask_context(std::string_view text, PatternAction action, std::string_view name);
    const JsonContextField* json_context_field(std::string_view key,
                                               const std::vector<std::string>& path) const {
        return json_context_ ? json_context_->match(key, path) : nullptr;
    }
    void protect_field(std::string_view text, ProtectedField::Kind kind, bool inspect_entities = true) const {
        bool sensitive = false;
        try { sensitive = contains_secret(text, inspect_entities); }
        catch (const PolicyBlocked&) {
            if (shadow_) { ++counts.would_blocked; return; }
            throw ProtectedField(kind);
        } catch (const InferenceFailed&) {
            if (shadow_) { ++counts.shadow_errors; return; }
            throw;
        }
        if (sensitive) {
            if (shadow_) { ++counts.would_blocked; return; }
            throw ProtectedField(kind);
        }
    }
    std::string mask(std::string_view text, bool inspect_entities = true,
                     std::vector<Detection>* detected = nullptr);
    std::string redact_in_place(std::string_view text, bool inspect_entities = true);
    bool has_detection(std::string_view text, bool inspect_entities = true);
    std::string restore(std::string_view text);
    std::string restore_fragment(std::string_view text, std::string& pending, bool final, bool json_string = false);
    // True when restore_fragment would change text, pending, or budget.
    bool restore_fragment_needed(std::string_view text, std::string_view pending,
                                 bool final) const;
    // Final-fragment restoration without building the output string. Emits
    // each replaced token's span (relative to `text`) and secret in order, with
    // the same budget accounting as restore(). `text` must be unescaped.
    void restore_tokens(std::string_view text,
                        const std::function<void(std::size_t, std::size_t, std::string_view)>& emit);

#ifdef CAMOAI_TEST_INTERNALS
    std::shared_ptr<const Patterns> debug_active_patterns() const { return active_patterns(); }
#endif

private:
    std::string make_token(std::size_t index) const;
    std::string mapping_token(std::string_view match);
    std::optional<std::string_view> lookup(std::string_view token) const;
    struct RememberedEntity {
        std::string text;
        bool redact = false;
        double confidence = 1.0;
        std::string label;
    };
    std::vector<Detection> detect_spans(std::string_view text, bool inspect_entities,
                                        DetectionCounts* observed, bool remember);
    void remember_entities(std::string_view text, const std::vector<Detection>& ner_spans,
                           const std::vector<Detection>& resolved);
    void apply_repeated_mentions(std::string_view text, std::vector<Detection>& spans) const;
    bool mentions_remembered(std::string_view text) const;
    std::shared_ptr<const Patterns> active_patterns() const;

    struct ActivePatternCache {
        std::mutex mutex;
        std::shared_ptr<const Patterns> snapshot;
        std::shared_ptr<const Patterns> merged;
    };

    std::shared_ptr<const re2::RE2> guard_;
    Patterns patterns_;
    std::shared_ptr<AdaptiveScheduler> adaptive_;
    std::shared_ptr<ActivePatternCache> active_cache_ = std::make_shared<ActivePatternCache>();
    Detector detector_;
    std::shared_ptr<DetectionCache> cache_;
    std::shared_ptr<WorkSharing> workers_;
    std::shared_ptr<const CredentialSettings> credentials_;
    std::shared_ptr<const JsonContextSettings> json_context_;
    std::shared_ptr<const Pattern::Exceptions> credential_exceptions_;
    std::string prefix_;
    std::vector<std::string> secrets_;
    std::optional<PseudonymKey> key_;
    std::string scope_;
    std::unordered_map<std::string, std::string, StringHash, std::equal_to<>> tokens_;
    std::unordered_map<std::string, std::size_t, StringHash, std::equal_to<>> indices_;
    std::vector<RememberedEntity> remembered_;
    std::size_t remaining_restored_bytes_ = limits::max_restored_bytes;
    bool restore_enabled_ = true;
    bool shadow_ = false;
};

} // namespace camo
