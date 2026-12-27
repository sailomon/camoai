// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include "masking/masking.hpp"

#include <cstdint>
#include <string>
#include <string_view>

namespace camo {

enum class FastResponseResult { handled, fallback };

// Non-streaming Chat Completions response fast path. On `handled`, `output`
// contains the reconstructed JSON body and the token counters have been
// updated exactly like the regular parse/restore path. On `fallback`, no
// masking counters or token usage have been modified; the caller must run the
// regular nlohmann path.
FastResponseResult restore_chat_response_fast(std::string_view body, Masking& masking,
                                              std::uint64_t& input_tokens,
                                              std::uint64_t& output_tokens,
                                              std::string& output);

// Simple Chat Completions request fast path (model + string message contents).
// Returns false without touching `masking` when the request needs the regular
// parser/masker. On true, `payload` matches the canonical nlohmann dump.
bool prepare_chat_request_fast(std::string_view input, Masking& masking,
                               std::string& payload, std::string& model);

} // namespace camo
