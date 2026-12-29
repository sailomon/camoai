// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "internal.hpp"

#include "masking/masking.hpp"

#include <re2/re2.h>

#include <algorithm>
#include <memory>
#include <stdexcept>
#include <string>

namespace camo {

using namespace detail;

const Patterns& default_patterns() {
    static const auto defaults = build_patterns(Json::object());
    return defaults;
}

Patterns load_patterns(const Json& config, bool classify, const CredentialSettings* credentials,
                       std::size_t regex_shards, ParallelStrategy strategy,
                       std::shared_ptr<AdaptiveWeights> adaptive_weights) {
    return build_patterns(config, classify, credentials, regex_shards, strategy,
                          std::move(adaptive_weights));
}

Patterns extra_patterns(const Json& rules) {
    if (!rules.is_object() || rules.empty()) throw std::invalid_argument("Expected additional named rules");
    auto patterns = build_patterns({{"patterns", rules}});
    std::erase_if(patterns, [](const auto& pattern) { return pattern.builtin_count != 0; });
    for (auto& pattern : patterns) {
        pattern.guard_index.reset();
        pattern.guard_slot = 0;
    }
    return patterns;
}

std::shared_ptr<const RE2> load_tool_guard(const Json& options) {
    if (!options.is_object() || options.size() != options.count("enabled") + options.count("patterns"))
        throw std::invalid_argument("Invalid tool_guard");
    if (!options.value("enabled", false)) return {};
    std::string pattern = R"((?i:\b(?:ignore|disregard|forget)\s+(?:(?:all|the|your)\s+)*(?:previous|prior|above|system|developer)\s+(?:instructions?|prompts?|rules?)\b|\b(?:reveal|print|expose|send)\s+(?:(?:the|your|all)\s+)*(?:system prompt|api keys?|environment variables)\b))";
    const auto more = options.value("patterns", Json::array());
    if (!more.is_array()) throw std::invalid_argument("Expected tool guard patterns");
    for (const auto& entry : more) pattern += "|(?:" + entry.get<std::string>() + ")";
    return compile("tool_guard", pattern);
}

} // namespace camo
