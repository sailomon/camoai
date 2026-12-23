// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include "ner/ner.hpp"

#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace camo::detail {

struct RecordIdRecoveryOptions {
    bool redact = false;
    bool block = false;
    float confidence = 0;
    const std::set<std::string, std::less<>>* exceptions = nullptr;
};

// Recover standalone record identifiers such as POL-90421 or CASE-2026-778
// that the token classifier misses when no keyword qualifier precedes them.
// Overlapping model spans are widened to the full recovered identifier.
void recover_record_ids(std::string_view text, const RecordIdRecoveryOptions& options,
                        std::vector<Detection>& spans);

} // namespace camo::detail
