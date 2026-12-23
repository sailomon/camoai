// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "internal.hpp"

#include "core/constants.hpp"
#include "masking/masking.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <stdexcept>
#include <string>
#include <string_view>

namespace camo {

using namespace detail;

std::string Masking::restore_fragment(std::string_view text, std::string& pending, bool final, bool json_string) {
    if (!restore_enabled_) {
        pending.clear();
        return std::string(text);
    }
    if (prefix_.empty()) return std::string(text);

    std::string input = std::move(pending);
    pending.clear();
    input.append(text);
    const auto token_length = prefix_.size() + (key_ ? key_->size() * 2 : token::index_hex_digits) + 1;
    const std::string_view view = input;
    std::string output;
    output.reserve(input.size());

    std::size_t offset = 0;
    while (offset < input.size()) {
        const auto start = view.find(prefix_, offset);
        if (start == std::string_view::npos) {
            auto tail = view.substr(offset);
            if (!final) {
                for (auto size = std::min(tail.size(), prefix_.size() - 1); size > 0; --size) {
                    if (tail.ends_with(std::string_view(prefix_).substr(0, size))) {
                        pending.assign(tail.substr(tail.size() - size));
                        tail.remove_suffix(size);
                        break;
                    }
                }
            }
            output.append(tail);
            break;
        }

        output.append(view.substr(offset, start - offset));
        auto token = view.substr(start, token_length);
        if (token.size() < token_length && !final) {
            pending.assign(token);
            break;
        }
        if (token.size() == token_length) {
            if (const auto secret = lookup(token)) {
                if (secret->size() > remaining_restored_bytes_) {
                    throw std::length_error("Restored response exceeds limit");
                }
                remaining_restored_bytes_ -= secret->size();
                if (json_string) {
                    const auto quoted = Json(std::string(*secret)).dump();
                    output.append(quoted, 1, quoted.size() - 2);
                } else {
                    output.append(*secret);
                }
                offset = start + token_length;
                continue;
            }
        }
        output += view[start];
        offset = start + 1;
    }
    return output;
}

std::string Masking::restore(std::string_view text) {
    std::string pending;
    return restore_fragment(text, pending, true);
}

} // namespace camo
