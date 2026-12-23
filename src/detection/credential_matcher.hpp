// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include "detection/literal_matcher.hpp"

#include <cstddef>
#include <memory>
#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace re2 { class RE2; }

namespace camo {

struct CredentialMatch {
    std::size_t start = 0;
    std::size_t end = 0;
    std::size_t value_start = 0;
    std::size_t value_end = 0;
};

// Aho-Corasick candidate finder for credential field names plus exact
// parsing of the separator and value syntax. It reproduces the built-in
// credential regex without scanning the full text with its large alternation.
class CredentialScanner {
public:
    CredentialScanner(const std::set<std::string, std::less<>>& fields, std::size_t min_length);
    void scan(std::string_view text, std::string_view lowered,
              std::vector<CredentialMatch>& matches) const;

private:
    std::shared_ptr<const LiteralMatcher> fields_;
    std::shared_ptr<const re2::RE2> unicode_fields_;
    std::size_t min_length_;
};

} // namespace camo
