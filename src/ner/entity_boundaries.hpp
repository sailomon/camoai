// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include "ner/ner.hpp"

namespace camo::detail {
void expand_entity(std::string_view text, std::string_view category, Detection& span);
} // namespace camo::detail
