// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "core/constants.hpp"
#include "masking/masking.hpp"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <exception>
#include <stdexcept>
#include <string>
#include <string_view>

namespace {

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

bool mask_text(camo::Masking& masking, std::string_view text, bool inspect_entities,
               std::string& masked) {
    try {
        masked = masking.mask(text, inspect_entities);
        return true;
    } catch (const std::exception& error) {
        if (!controlled(error, "mask")) std::abort();
        return false;
    } catch (...) {
        std::fprintf(stderr, "unexpected non-standard exception in mask\n");
        std::abort();
    }
}

void check_fragment(camo::Masking& masking, std::string_view masked,
                    std::string_view expected, std::size_t split) {
    if (split > masked.size()) std::abort();
    try {
        std::string pending;
        auto output = masking.restore_fragment(masked.substr(0, split), pending, false);
        output += masking.restore_fragment(masked.substr(split), pending, false);
        output += masking.restore_fragment({}, pending, true);
        if (!pending.empty() || output != expected) std::abort();
    } catch (const std::exception& error) {
        if (!controlled(error, "restore_fragment")) std::abort();
    } catch (...) {
        std::fprintf(stderr, "unexpected non-standard exception in restore_fragment\n");
        std::abort();
    }
}

void restore_via_tokens(camo::Masking& masking, std::string_view masked,
                        std::string_view expected) {
    try {
        std::string reconstructed;
        reconstructed.reserve(masked.size());
        std::size_t last = 0;
        masking.restore_tokens(masked, [&](std::size_t start, std::size_t end,
                                           std::string_view secret) {
            if (start < last || end <= start || end > masked.size()) std::abort();
            if (!masking.is_mapped_token(masked.substr(start, end - start))) std::abort();
            reconstructed.append(masked.data() + last, start - last);
            reconstructed.append(secret.data(), secret.size());
            last = end;
        });
        reconstructed.append(masked.data() + last, masked.size() - last);
        if (reconstructed != expected) std::abort();

        std::string repeated;
        repeated.reserve(masked.size());
        last = 0;
        masking.restore_tokens(masked, [&](std::size_t start, std::size_t end,
                                           std::string_view secret) {
            if (start < last || end <= start || end > masked.size()) std::abort();
            repeated.append(masked.data() + last, start - last);
            repeated.append(secret.data(), secret.size());
            last = end;
        });
        repeated.append(masked.data() + last, masked.size() - last);
        if (repeated != reconstructed) std::abort();
    } catch (const std::exception& error) {
        if (!controlled(error, "restore_tokens")) std::abort();
    } catch (...) {
        std::fprintf(stderr, "unexpected non-standard exception in restore_tokens\n");
        std::abort();
    }
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, std::size_t size) {
    if (!data || size == 0 || size > 64 * 1024) return 0;
    const std::string_view text(reinterpret_cast<const char*>(data), size);
    const bool inspect_entities = (data[0] & 1) != 0;

    camo::Masking masking;
    masking.decode_depth = 3;
    masking.decode_budget = 8192;
    const auto masked_before = masking.counts.masked;
    const auto redacted_before = masking.counts.redacted;

    std::string masked;
    if (!mask_text(masking, text, inspect_entities, masked)) return 0;

    const bool counts_changed = masking.counts.masked > masked_before ||
                                masking.counts.redacted > redacted_before;
    if (counts_changed && masked == text) std::abort();

    try {
        const auto repeated = masking.mask(text, inspect_entities);
        if (repeated != masked) std::abort();
    } catch (const std::exception& error) {
        if (!controlled(error, "mask")) std::abort();
        std::abort();
    } catch (...) {
        std::fprintf(stderr, "unexpected non-standard exception in repeated mask\n");
        std::abort();
    }

    std::string restored;
    bool restored_ok = false;
    try {
        restored = masking.restore(masked);
        restored_ok = true;
    } catch (const std::exception& error) {
        if (!controlled(error, "restore")) std::abort();
    } catch (...) {
        std::fprintf(stderr, "unexpected non-standard exception in restore\n");
        std::abort();
    }
    if (!restored_ok) return 0;

    try {
        const auto repeated_restore = masking.restore(masked);
        if (repeated_restore != restored) std::abort();
    } catch (const std::exception& error) {
        if (!controlled(error, "restore")) std::abort();
    } catch (...) {
        std::fprintf(stderr, "unexpected non-standard exception in repeated restore\n");
        std::abort();
    }
    if (masking.counts.redacted == redacted_before && restored != text) std::abort();

    if (masking.restore_fragment_needed(masked, {}, true) !=
        masking.restore_fragment_needed(masked, {}, true))
        std::abort();

    const auto split = masked.empty()
        ? 0
        : static_cast<std::size_t>(data[size > 1 ? 1 : 0]) % (masked.size() + 1);
    check_fragment(masking, masked, restored, split);
    if (const auto position = std::string_view(masked).find(camo::token::prefix);
        position != std::string_view::npos) {
        const auto token_split = std::min(masked.size(), position + 1);
        if (token_split != split) check_fragment(masking, masked, restored, token_split);
    }

    try {
        std::string pending;
        const auto escaped = masking.restore_fragment(masked, pending, true, true);
        std::string repeated_pending;
        const auto repeated_escaped =
            masking.restore_fragment(masked, repeated_pending, true, true);
        if (!pending.empty() || !repeated_pending.empty() || escaped != repeated_escaped)
            std::abort();
    } catch (const std::exception& error) {
        if (!controlled(error, "restore_fragment(json)")) std::abort();
    } catch (...) {
        std::fprintf(stderr, "unexpected non-standard exception in restore_fragment(json)\n");
        std::abort();
    }

    restore_via_tokens(masking, masked, restored);
    return 0;
}
