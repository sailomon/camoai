// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#pragma once
#include <string>
#include <string_view>

namespace camo {
bool supports_encoding(std::string_view encoding);
std::string decompress(std::string_view bytes, std::string_view encoding, std::size_t limit);
}
