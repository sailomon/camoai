// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "entity_boundaries.hpp"
#include "person_evidence.hpp"
#include <re2/re2.h>
#include <algorithm>

namespace camo::detail {

std::string_view PersonEvidence::surname(std::string_view name) {
    static const RE2 shape(R"((?:\p{Lu}[\p{Ll}\p{M}]+ )*(\p{Lu}[\p{Ll}\p{M}]{3,}))");
    std::string_view last;
    return RE2::FullMatch(name, shape, &last) ? last : std::string_view{};
}

bool PersonEvidence::next_word(std::string_view& remaining, std::string_view& word) {
    static const RE2 words(R"(([\p{L}\p{M}\p{N}_’'\-]+))");
    return RE2::FindAndConsume(&remaining, words, &word);
}

// A capitalized neighbor alone may be another person. Require explicit connectors.
void expand_entity(std::string_view text, std::string_view category, Detection& span) {
    if (!(span.confidence >= 0.90f) || span.start >= span.end || span.end > text.size()) return;
    const auto width = std::min<std::size_t>(span.start, 128);
    const auto left = text.substr(span.start - width, width);
    const auto right = text.substr(span.end, 128);
    const auto seed = text.substr(span.start, span.end - span.start);
    if (seed.size() > 128) return;
    std::string_view extra;
    if (category == "PER" || category == "PERSON" || category == "NAME") {
        static const RE2 name(R"(^\p{Lu}[\p{L}\p{M} .’'‐-]*$)");
        if (!RE2::FullMatch(seed, name)) return;
        // Inverted names often leave the comma and initials outside the BIO run.
        // Require a field boundary so the next person's given name stays separate.
        static const RE2 surname(R"(\p{Lu}[\p{Ll}\p{M}]{2,})");
        static const RE2 initials(R"(^(, \p{Lu}\.(?: \p{Lu}\.){0,2})(?:[;\r\n\t]|$))");
        static const RE2 field(R"(:[ \t]{0,4}$)");
        if (RE2::PartialMatch(left, field) && RE2::FullMatch(seed, surname) &&
            RE2::PartialMatch(text.substr(span.end), initials, &extra)) {
            span.end += extra.size();
            return;
        }
        if (span.start > 0 && text[span.start - 1] == '[' &&
            span.end < text.size() && text[span.end] == ']') {
            static const RE2 proper(R"(^\p{Lu}[\p{L}\p{M}'’.‐-]*(?: \p{Lu}[\p{L}\p{M}'’.‐-]*)*$)");
            if (RE2::FullMatch(seed, proper)) {
                --span.start;
                ++span.end;
            }
            return;
        }
        static const RE2 prefix(R"((?:^|[\s(,])((?:(?:\p{Lu}|med|dr|prof|dipl|ing|mag)\. ){0,4}(?:(?:van der|van|von|de la|de|del|da|di|du) )?(?:\p{Lu}[\p{Ll}\p{M}]+[-‐]|[ODL]['’])?)$)");
        static const RE2 suffix(R"(^((?:[-‐'’]| (?:van der|van|von|de la|de|del|da|di|du) | (?:\p{Lu}\. ){1,3})\p{Lu}[\p{Ll}\p{M}]+)(?:[\s.,;:!?)]|$))");
        if (RE2::PartialMatch(left, prefix, &extra) && extra.size() <= 96)
            span.start -= extra.size();
        if (RE2::PartialMatch(right, suffix, &extra) && extra.size() <= 96)
            span.end += extra.size();
    } else if (category == "ADDRESS" || category == "ADDR" || category == "STREET_ADDRESS") {
        static const RE2 street(R"(^\p{Lu}[\p{L} .-]+ (?:Street|Road|Lane|Avenue|Drive|Boulevard)$)");
        static const RE2 number(R"((?:^|[\s(,])([1-9][0-9]{0,4}[A-Z]? )$)");
        static const RE2 unit(R"(^(,? (?:Apt\.?|Unit|Suite) [0-9]{1,4}[A-Z]?)(?:[\s.,;:!?)]|$))");
        if (RE2::FullMatch(seed, street) && RE2::PartialMatch(left, number, &extra))
            span.start -= extra.size();
        if (RE2::PartialMatch(right, unit, &extra)) span.end += extra.size();
    }
}

} // namespace camo::detail
