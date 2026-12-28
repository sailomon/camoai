// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include "ner/ner.hpp"
#include <algorithm>
#include <map>
#include <string_view>
#include <vector>

namespace camo::detail {

// Views live only as long as a single detector call. Never promote a recovered
// mention to a seed, even when it precedes the confirming name.
class PersonEvidence {
    struct Seed {
        double confidence = 0;
        bool redact = false;
        std::string_view full;
    };
    std::map<std::string_view, Seed> names_;

    static std::string_view surname(std::string_view name);
    static bool next_word(std::string_view& remaining, std::string_view& word);

public:
    void confirm(std::string_view name, double confidence, bool redact) {
        if (confidence < .60 || name.size() > 128) return;
        const auto last = surname(name);
        if (last.empty()) return;
        if (names_.size() >= 256 && !names_.contains(last)) return;
        auto& seed = names_[last];
        seed.confidence = std::max(seed.confidence, confidence);
        seed.redact |= redact;
        if (name != last && name.size() > seed.full.size()) seed.full = name;
    }

    template<class Tokens>
    void recover(std::string_view text, const Tokens& tokens, std::vector<Detection>& out) const {
        if (names_.empty()) return;
        auto remaining = text;
        std::string_view word;
        auto token = tokens.begin();
        while (next_word(remaining, word)) {
            auto found = names_.find(word);
            if (found == names_.end()) continue;
            const auto& seed = found->second;
            auto start = static_cast<std::size_t>(word.data() - text.data());
            const auto end = start + word.size();
            // Prefer a complete repeated name when the prefix also matches.
            const auto full = seed.full;
            if (!full.empty() && end <= text.size() && full.size() <= end &&
                text.substr(end - full.size(), full.size()) == full) {
                const auto begin = end - full.size();
                if (!begin || std::string_view(" \r\n\t(,;:").find(text[begin - 1]) != std::string_view::npos)
                    start = begin;
            }
            while (token != tokens.end() && token->end <= start) ++token;
            double score = 0;
            auto covered = start;
            for (auto it = token; it != tokens.end() && it->start < end; ++it) {
                if (covered < it->start && text[covered] == ' ') ++covered;
                if (it->active || it->person_score <= 0 || it->start > covered || it->end > end) {
                    score = 0;
                    break;
                }
                score = std::max(score, static_cast<double>(it->person_score));
                covered = std::max(covered, it->end);
            }
            // Single-word seeds need stronger corroboration than full names.
            if (covered != end || score < (full.empty() ? .20 : .10) || seed.confidence + score < .95)
                continue;
            out.emplace_back(start, end, seed.redact, false, 0, static_cast<float>(score),
                             DetectionSource::repeated);
            out.back().label = "person";
        }
    }
};

} // namespace camo::detail
