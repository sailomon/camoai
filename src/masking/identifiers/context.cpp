// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "masking/identifiers/context.hpp"

#include <array>

namespace camo::detail::id {

namespace {

struct ContextLabel {
    std::string_view label;
    ContextKind kind;
};

// All labels are lowercase ASCII; the window is ASCII-lowercased and accents
// are matched by their common unaccented spelling to keep the table compact.
constexpr std::array<ContextLabel, 46> labels{{
    {"identity card", ContextKind::identity_card},
    {"id card", ContextKind::identity_card},
    {"national id", ContextKind::identity_card},
    {"national identity", ContextKind::identity_card},
    {"dowod osobisty", ContextKind::identity_card},
    {"dowod", ContextKind::identity_card},
    {"personalausweis", ContextKind::identity_card},
    {"ausweisnummer", ContextKind::identity_card},
    {"carte d'identite", ContextKind::identity_card},
    {"carte didentite", ContextKind::identity_card},
    {"carte nationale", ContextKind::identity_card},
    {"documento nacional", ContextKind::identity_card},
    {"dni", ContextKind::identity_card},
    {"nie", ContextKind::identity_card},
    {"carta d'identita", ContextKind::identity_card},
    {"carta identita", ContextKind::identity_card},
    {"identiteitskaart", ContextKind::identity_card},
    {"bilhete de identidade", ContextKind::identity_card},
    {"cartao de cidadao", ContextKind::identity_card},
    {"identitetskort", ContextKind::identity_card},
    {"driving licence", ContextKind::driving_licence},
    {"driving license", ContextKind::driving_licence},
    {"drivers license", ContextKind::driving_licence},
    {"driver's license", ContextKind::driving_licence},
    {"driver license", ContextKind::driving_licence},
    {"licence number", ContextKind::driving_licence},
    {"license number", ContextKind::driving_licence},
    {"dl number", ContextKind::driving_licence},
    {"prawo jazdy", ContextKind::driving_licence},
    {"fhrerschein", ContextKind::driving_licence},
    {"fuhrerschein", ContextKind::driving_licence},
    {"permis de conduire", ContextKind::driving_licence},
    {"carnet de conducir", ContextKind::driving_licence},
    {"permiso de conducir", ContextKind::driving_licence},
    {"patente di guida", ContextKind::driving_licence},
    {"patente", ContextKind::driving_licence},
    {"rijbewijs", ContextKind::driving_licence},
    {"carta de conducao", ContextKind::driving_licence},
    {"korkort", ContextKind::driving_licence},
    {"itin", ContextKind::itin},
    {"individual taxpayer", ContextKind::itin},
    {"taxpayer identification", ContextKind::itin},
    {"tax id", ContextKind::itin},
    {"tax identification", ContextKind::itin},
    {"tax number", ContextKind::itin},
    {"tax no", ContextKind::itin},
}};

char lower(char c) {
    return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c;
}

} // namespace

const char* context_kind_name(ContextKind kind) {
    switch (kind) {
        case ContextKind::identity_card: return "identity_card";
        case ContextKind::driving_licence: return "driving_licence";
        case ContextKind::itin: return "itin";
    }
    return "";
}

bool context_precedes(std::string_view text, std::size_t value_start, ContextKind kind) {
    if (value_start == 0) return false;
    constexpr std::size_t window = 80;
    const auto begin = value_start > window ? value_start - window : 0;
    std::size_t line_begin = value_start;
    for (std::size_t i = value_start; i > begin; --i) {
        if (text[i - 1] == '\n' || text[i - 1] == '\r') {
            line_begin = i;
            break;
        }
        line_begin = i - 1;
    }
    if (line_begin >= value_start) return false;
    std::array<char, window> lowered{};
    const auto length = value_start - line_begin;
    if (length > window) return false;
    for (std::size_t i = 0; i < length; ++i) lowered[i] = lower(text[line_begin + i]);
    const std::string_view window_text(lowered.data(), length);
    const auto is_word = [](char c) {
        return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_';
    };
    for (const auto& entry : labels) {
        if (entry.kind != kind) continue;
        // Require boundaries on both sides of the label so "paid" does not match
        // "id" and "patented"/"waiting" do not match "patente"/"itin". Check every
        // occurrence because an earlier boundary-invalid match must not hide a
        // valid label later in the window.
        std::size_t offset = 0;
        while (offset < window_text.size()) {
            const auto pos = window_text.find(entry.label, offset);
            if (pos == std::string_view::npos) break;
            const auto label_end = pos + entry.label.size();
            if ((pos == 0 || !is_word(window_text[pos - 1])) &&
                (label_end == window_text.size() || !is_word(window_text[label_end])))
                return true;
            offset = pos + 1;
        }
    }
    return false;
}

} // namespace camo::detail::id
