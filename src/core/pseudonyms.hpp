// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <array>
#include <optional>
#include <string>
#include <string_view>

namespace camo {

using PseudonymKey = std::array<unsigned char, 32>;
PseudonymKey parse_pseudonym_key(std::string_view hex);
std::string default_pseudonym_key_path();
PseudonymKey load_pseudonym_key_file(const std::string& path, bool persist = true);
PseudonymKey keyed_digest(const PseudonymKey& key, std::string_view data);
std::string stable_token(const PseudonymKey& key, std::string_view scope, std::string_view value);

} // namespace camo
