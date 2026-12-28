// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <cstddef>
#include <string_view>

namespace camo::detail::id {

enum class ContextKind : unsigned char {
    identity_card,
    driving_licence,
    itin,
};

// One-pass context lookup: the shared table is scanned in a bounded same-line
// window before a candidate value. Text is lowercased once per call site.
const char* context_kind_name(ContextKind kind);
bool context_precedes(std::string_view text, std::size_t value_start, ContextKind kind);

} // namespace camo::detail::id
