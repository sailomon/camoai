// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "api/mcp.hpp"
#include "api/protocol.hpp"

#include <cstdint>
#include <string_view>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, std::size_t size) {
    if (!data || size == 0 || size > 64 * 1024) return 0;
    const std::string_view input(reinterpret_cast<const char*>(data), size);
    const auto parsed = camo::Json::parse(input, nullptr, false);
    if (parsed.is_discarded()) return 0;
    try {
        auto body = parsed;
        camo::Masking masking;
        masking.decode_depth = 3;
        masking.decode_budget = 8192;
        try {
            if (body.is_object() && body.contains("contents")) camo::mask_native(body, masking, camo::Api::gemini);
            else if (body.is_object() && body.contains("input")) camo::mask_native(body, masking, camo::Api::responses);
            else if (body.is_object() && body.contains("messages") && !body.contains("method"))
                camo::mask_request(body, masking);
            else if (body.is_object() && body.contains("jsonrpc")) camo::prepare_mcp(body, masking);
        } catch (const std::exception&) {
        }
        try {
            camo::Masking encoded;
            encoded.decode_depth = 3;
            encoded.decode_budget = 8192;
            encoded.inspect_encoded(parsed);
        } catch (const std::exception&) {
        }
        try {
            auto restored = parsed;
            camo::Masking restoring;
            restoring.decode_depth = 3;
            camo::restore_native(restored, restoring);
        } catch (const std::exception&) {
        }
    } catch (...) {
    }
    return 0;
}
