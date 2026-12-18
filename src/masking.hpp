#pragma once

#include "constants.hpp"
#include "json_policy.hpp"
#include "literal_matcher.hpp"
#include "ner.hpp"
#include "pseudonyms.hpp"

#include <memory>
#include <functional>
#include <nlohmann/json_fwd.hpp>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace re2 { class RE2; }

namespace camo {

enum class PatternAction { mask, redact, block };

struct Pattern {
    std::shared_ptr<const re2::RE2> expression;
    std::shared_ptr<const std::vector<std::string>> groups;
    std::size_t builtin_count = 0;
    PatternAction action = PatternAction::mask;
    unsigned group_offset = 0;
    using Exceptions = std::set<std::string, std::less<>>;
    std::shared_ptr<const Exceptions> exceptions;
    bool allows(std::string_view value) const {
        return exceptions && exceptions->contains(value);
    }
};
using Patterns = std::vector<Pattern>;
Patterns load_patterns(const nlohmann::json& config, bool classify = false);
const Patterns& default_patterns();
Patterns extra_patterns(const nlohmann::json& rules);

class DetectionCache;

struct ToolInjection : PolicyBlocked {};
std::shared_ptr<const re2::RE2> load_tool_guard(const nlohmann::json& options);

struct DetectionPolicy {
    Patterns patterns;
    Detector detector;
    std::shared_ptr<DetectionCache> cache;
    std::shared_ptr<WorkSharing> workers;
    std::shared_ptr<const re2::RE2> tool_guard;
    std::function<void(class Masking&)> initialize;
    PrivacySettings privacy;
};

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
        : patterns_(patterns), detector_(std::move(detector)), key_(key), scope_(std::move(scope)) {}
    explicit Masking(const DetectionPolicy& policy, std::optional<PseudonymKey> key = {}, std::string scope = {})
        : Masking(policy.patterns, policy.detector, key, std::move(scope)) {
        if (policy.initialize) policy.initialize(*this);
        guard_ = policy.tool_guard;
        cache_ = policy.cache;
        workers_ = policy.workers;
        privacy = policy.privacy;
    }
    DetectionCounts counts;
    RestoreRules restore_rules;
    std::vector<std::string> literals;
    std::shared_ptr<const SecretSet> literal_snapshot;
    std::size_t literal_count() const { return (literal_snapshot ? literal_snapshot->size() : 0) + literals.size(); }
    PrivacySettings privacy;
    unsigned decode_depth = 0;
    std::size_t decode_budget = 0;
    void inspect_encoded(const nlohmann::json& body);
    double entropy_threshold = 0;
    std::size_t entropy_length = 24;
    bool scoped() const { return !restore_rules.tools.empty() || !restore_rules.fields.empty(); }
    void check_tool(std::string_view text) const;
    bool contains_secret(std::string_view text, bool inspect_entities = true) const;
    void protect_field(std::string_view text, ProtectedField::Kind kind, bool inspect_entities = true) const {
        bool sensitive;
        try { sensitive = contains_secret(text, inspect_entities); }
        catch (const PolicyBlocked&) { throw ProtectedField(kind); }
        if (sensitive) throw ProtectedField(kind);
    }
    std::string mask(std::string_view text, bool inspect_entities = true);
    std::string restore(std::string_view text);
    std::string restore_fragment(std::string_view text, std::string& pending, bool final, bool json_string = false);

private:
    std::string make_token(std::size_t index) const;
    std::optional<std::string_view> lookup(std::string_view token) const;

    std::shared_ptr<const re2::RE2> guard_;
    Patterns patterns_;
    Detector detector_;
    std::shared_ptr<DetectionCache> cache_;
    std::shared_ptr<WorkSharing> workers_;
    std::string prefix_;
    std::vector<std::string> secrets_;
    std::optional<PseudonymKey> key_;
    std::string scope_;
    std::unordered_map<std::string, std::string> tokens_;
    std::unordered_map<std::string, std::size_t> indices_;
    std::size_t remaining_restored_bytes_ = limits::max_restored_bytes;
};

} // namespace camo
