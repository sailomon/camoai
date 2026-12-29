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

Patterns load_patterns(const Json& config, bool classify,
                       const CredentialSettings* credentials,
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

} // namespace camo
