// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "internal.hpp"

#include "masking/masking.hpp"

#include <re2/re2.h>

#include <algorithm>
#include <cctype>
#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

namespace camo {
#ifdef CAMOAI_TEST_SPANS
extern bool skip_test_inflections;
#endif

using namespace detail;

namespace {

// Search each eligible stem once. Derived forms never occupy request memory or seed more forms.
template<class Visit>
static bool visit_inflections(std::string_view text, std::string_view seed, Visit visit) {
#ifdef CAMOAI_TEST_SPANS
    if (skip_test_inflections) return false;
#endif
    using View = std::string_view;
    static const RE2 name(R"(^[A-ZĄĆĘŁŃÓŚŹŻÄÖÅ][a-ząćęłńóśźżäöå]{3,}$)");
    const auto split = seed.rfind(' ');
    const auto word = seed.substr(split == View::npos ? 0 : split + 1);
    if (!RE2::FullMatch(word, name)) return false;
    if (split != View::npos && !RE2::FullMatch(seed.substr(0, split), name)) return false;

    const auto match = [&](View stem, std::initializer_list<View> endings) {
        for (auto pos = text.find(stem); pos != View::npos; pos = text.find(stem, pos + 1)) {
            const auto tail = text.substr(pos + stem.size());
            for (const auto ending : endings) {
                const auto end = pos + stem.size() + ending.size();
                if (tail.starts_with(ending) && entity_boundaries(text, pos, end) && visit(pos, end))
                    return true;
            }
        }
        return false;
    };
    if (word.ends_with("ski") || word.ends_with("cki"))
        return match(word.substr(0, word.size() - 1), {"iego", "iemu", "im"});
    if (word.ends_with("ska") || word.ends_with("cka"))
        return match(word.substr(0, word.size() - 1), {"iej", "ą"});
    if (word.ends_with("ak") || word.ends_with("czyk"))
        return match(word, {"a", "owi", "iem", "u"});
    if (word.ends_with("nen") && word.size() >= 6)
        return match(word.substr(0, word.size() - 3),
                     {"sen", "stä", "sta", "selle", "sellä", "sella", "seltä", "selta", "seen", "sessa", "sessä", "sesta", "sestä"});
    if (word.ends_with("lä") || word.ends_with("la"))
        return match(word, {"n", "a", "ä", "lle", "lla", "llä", "sta", "stä", "ssa", "ssä"});
    if (word == "Helsinki") return match("Helsing", {"in", "issä", "istä", "ille"});
    if (word == "Warszawa") return match("Warszaw", {"y", "ie", "ę", "ą"});
    return false;
}

} // namespace

void Masking::remember_entities(std::string_view text, const std::vector<Detection>& ner_spans,
                                const std::vector<Detection>& resolved) {
    if (!privacy.repeated_mentions) return;
    constexpr double minimum_confidence = 0.9;
    constexpr std::size_t max_entity_bytes = 128;
    constexpr std::size_t max_entries = 256;
    for (const auto& span : ner_spans) {
        if (span.source != DetectionSource::ner || span.block ||
            span.confidence < minimum_confidence || span.end <= span.start ||
            span.end > text.size()) continue;
        bool redacted = span.redact;
        bool blocked = false;
        for (const auto& other : resolved) {
            if (other.start < span.end && span.start < other.end) {
                redacted = redacted || other.redact;
                blocked = blocked || other.block;
            }
        }
        if (blocked) continue;
        const auto value = text.substr(span.start, span.end - span.start);
        if (value.size() < 2 || value.size() > max_entity_bytes) continue;
        if (value.find_first_of("\r\n\t") != std::string_view::npos) continue;
        if (std::none_of(value.begin(), value.end(), [](unsigned char c) { return std::isalpha(c) != 0 || c >= 0x80; }))
            continue;
        auto found = std::find_if(remembered_.begin(), remembered_.end(),
            [&](const RememberedEntity& entry) { return entry.text == value; });
        if (found != remembered_.end()) {
            found->redact = found->redact || redacted;
            found->confidence = std::max(found->confidence, static_cast<double>(span.confidence));
            continue;
        }
        if (remembered_.size() >= max_entries) continue;
        remembered_.push_back({std::string(value), redacted, span.confidence});
    }
}

void Masking::apply_repeated_mentions(std::string_view text, std::vector<Detection>& spans) const {
    if (!privacy.repeated_mentions || remembered_.empty()) return;
    for (const auto& entity : remembered_) {
        visit_inflections(text, entity.text, [&](auto start, auto end) {
            spans.emplace_back(start, end, entity.redact, false, 0,
                               entity.confidence, DetectionSource::repeated);
            return false;
        });
        if (entity.text.empty() || entity.text.size() > text.size()) continue;
        std::size_t position = 0;
        while ((position = text.find(entity.text, position)) != std::string_view::npos) {
            const auto end = position + entity.text.size();
            if (entity_boundaries(text, position, end)) {
                spans.emplace_back(position, end, entity.redact, false, 0,
                                   entity.confidence, DetectionSource::repeated);
            }
            position += 1;
        }
    }
}

bool Masking::mentions_remembered(std::string_view text) const {
    if (!privacy.repeated_mentions) return false;
    for (const auto& entity : remembered_) {
        if (visit_inflections(text, entity.text, [](auto, auto) { return true; })) return true;
        if (entity.text.empty() || entity.text.size() > text.size()) continue;
        std::size_t position = 0;
        while ((position = text.find(entity.text, position)) != std::string_view::npos) {
            if (entity_boundaries(text, position, position + entity.text.size())) return true;
            position += 1;
        }
    }
    return false;
}

} // namespace camo
