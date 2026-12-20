#pragma once

#include "../ner.hpp"

namespace camo::detail {
void expand_entity(std::string_view text, std::string_view category, Detection& span);
} // namespace camo::detail
