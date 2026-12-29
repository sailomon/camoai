// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "api/mcp.hpp"
#include "api/protocol.hpp"
#include "core/constants.hpp"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <exception>
#include <stdexcept>
#include <string>
#include <string_view>

namespace {

enum class Kind { none, gemini, responses, messages, mcp };

void configure(camo::Masking& masking) {
    masking.decode_depth = 3;
    masking.decode_budget = 8192;
}

bool controlled(const std::exception& error, const char* operation) {
    if (dynamic_cast<const camo::PolicyBlocked*>(&error) ||
        dynamic_cast<const camo::InferenceFailed*>(&error) ||
        dynamic_cast<const std::invalid_argument*>(&error) ||
        dynamic_cast<const std::length_error*>(&error) ||
        dynamic_cast<const camo::Json::exception*>(&error))
        return true;
    std::fprintf(stderr, "unexpected exception in %s: %s\n", operation, error.what());
    return false;
}

bool apply_mask(camo::Json& body, camo::Masking& masking, Kind kind,
                bool& result, const char*& operation) {
    try {
        switch (kind) {
        case Kind::gemini:
            operation = "mask_native(gemini)";
            result = camo::mask_native(body, masking, camo::Api::gemini);
            return true;
        case Kind::responses:
            operation = "mask_native(responses)";
            result = camo::mask_native(body, masking, camo::Api::responses);
            return true;
        case Kind::messages:
            operation = "mask_request";
            result = camo::mask_request(body, masking);
            return true;
        case Kind::mcp:
            operation = "prepare_mcp";
            result = camo::prepare_mcp(body, masking);
            return true;
        case Kind::none:
            return false;
        }
    } catch (const std::exception& error) {
        if (!controlled(error, operation)) std::abort();
        return false;
    } catch (...) {
        std::fprintf(stderr, "unexpected non-standard exception in %s\n", operation);
        return false;
    }
    return false;
}

bool restore(camo::Json& body, camo::Masking& masking) {
    try {
        camo::restore_native(body, masking);
        return true;
    } catch (const std::exception& error) {
        if (!controlled(error, "restore_native")) std::abort();
        return false;
    } catch (...) {
        std::fprintf(stderr, "unexpected non-standard exception in restore_native\n");
        return false;
    }
}

bool inspect(const camo::Json& body, camo::Masking& masking) {
    try {
        masking.inspect_encoded(body);
        return true;
    } catch (const std::exception& error) {
        if (!controlled(error, "inspect_encoded")) std::abort();
        return false;
    } catch (...) {
        std::fprintf(stderr, "unexpected non-standard exception in inspect_encoded\n");
        return false;
    }
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, std::size_t size) {
    if (!data || size == 0 || size > 64 * 1024) return 0;
    const std::string_view input(reinterpret_cast<const char*>(data), size);
    const auto parsed = camo::Json::parse(input, nullptr, false);
    if (parsed.is_discarded()) return 0;

    Kind kind = Kind::none;
    if (parsed.is_object() && parsed.contains("contents")) kind = Kind::gemini;
    else if (parsed.is_object() && parsed.contains("input")) kind = Kind::responses;
    else if (parsed.is_object() && parsed.contains("messages") && !parsed.contains("method"))
        kind = Kind::messages;
    else if (parsed.is_object() && parsed.contains("jsonrpc")) kind = Kind::mcp;

    if (kind != Kind::none) {
        camo::Masking masking;
        configure(masking);
        const auto masked_before = masking.counts.masked;
        const auto redacted_before = masking.counts.redacted;

        auto masked = parsed;
        bool result = false;
        const char* operation = nullptr;
        if (apply_mask(masked, masking, kind, result, operation)) {
            const bool counts_changed = masking.counts.masked > masked_before ||
                                        masking.counts.redacted > redacted_before;
            if (counts_changed && masked.dump() == parsed.dump()) std::abort();

            auto repeated = parsed;
            bool repeated_result = false;
            const char* repeated_operation = nullptr;
            if (!apply_mask(repeated, masking, kind, repeated_result, repeated_operation) ||
                repeated_result != result || repeated.dump() != masked.dump())
                std::abort();

            auto restored = masked;
            if (restore(restored, masking)) {
                auto restored_again = masked;
                if (restore(restored_again, masking) &&
                    restored_again.dump() != restored.dump())
                    std::abort();
            }

            const std::string_view prefix = camo::token::prefix;
            const std::size_t token_length = prefix.size() + camo::token::prefix_hex_digits + 1 +
                                             camo::token::index_hex_digits + 1;
            const auto masked_text = masked.dump();
            for (auto position = masked_text.find(prefix);
                 position != std::string::npos;
                 position = masked_text.find(prefix, position + 1)) {
                if (position + token_length > masked_text.size()) break;
                const std::string_view token(masked_text.data() + position, token_length);
                if (!masking.is_mapped_token(token)) continue;
                const auto restored_token = masking.restore(token);
                if (restored_token == token || masking.is_mapped_token(restored_token))
                    std::abort();
            }
        }
    }

    camo::Masking encoded;
    configure(encoded);
    (void)inspect(parsed, encoded);
    return 0;
}