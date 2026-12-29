// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <algorithm>
#include <cmath>
#include <string_view>

namespace camoai::detail {
struct ContinuationContext {
    std::string_view anchor;

    // Tags refer to immutable model labels. Only independently accepted
    // tokens can anchor the following token in this window.
    bool accept(std::string_view tag, double probability, double threshold,
                double margin, bool eligible, bool nonempty) {
        const bool valid_probability = std::isfinite(probability);
        double cutoff = threshold;
        if (valid_probability && !anchor.empty() &&
            (tag.starts_with("I-") || tag.starts_with("E-")) &&
            anchor == tag.substr(2))
            cutoff = std::max(threshold * 0.5, threshold - margin);
        anchor = {};
        if (eligible && nonempty && valid_probability && probability >= threshold &&
            (tag.starts_with("B-") || tag.starts_with("I-")))
            anchor = tag.substr(2);
        return eligible && valid_probability && probability >= cutoff;
    }
};
}
