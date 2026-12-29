// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "api/protocol.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <exception>
#include <stdexcept>
#include <string>
#include <string_view>

namespace {

constexpr std::uint64_t fnv_offset = 14695981039346656037ULL;
constexpr std::uint64_t fnv_prime = 1099511628211ULL;
constexpr std::size_t max_output_bytes = 8 * 1024 * 1024;

void hash_bytes(std::uint64_t& hash, std::string_view bytes) {
    for (const unsigned char byte : bytes) {
        hash ^= byte;
        hash *= fnv_prime;
    }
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

bool valid_sse_chunk(std::string_view chunk) {
    if (chunk.size() < 2 || !chunk.ends_with("\n\n")) return false;
    std::size_t start = 0;
    while (start < chunk.size()) {
        const auto end = chunk.find("\n\n", start);
        if (end == std::string_view::npos) return false;
        const auto block = chunk.substr(start, end - start);
        if (block.empty()) return false;
        std::size_t line_start = 0;
        while (line_start < block.size()) {
            const auto newline = block.find('\n', line_start);
            const auto line = block.substr(
                line_start, newline == std::string_view::npos ? block.size() - line_start
                                                               : newline - line_start);
            if (line.empty()) return false;
            if (line.starts_with(':')) {
                // keepalive or comment
            } else if (line.starts_with("event:")) {
                // event name line
            } else if (line.starts_with("data: ")) {
                const auto payload = line.substr(6);
                if (payload != "[DONE]") {
                    const auto parsed = camo::Json::parse(payload, nullptr, false);
                    if (parsed.is_discarded()) return false;
                }
            } else {
                return false;
            }
            if (newline == std::string_view::npos) break;
            line_start = newline + 1;
        }
        start = end + 2;
    }
    return start == chunk.size();
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, std::size_t size) {
    if (!data || size == 0 || size > 64 * 1024) return 0;
    camo::Masking masking;
    masking.decode_depth = 2;
    const auto apis = std::array{camo::Api::chat, camo::Api::messages, camo::Api::responses, camo::Api::gemini};
    const auto api = apis[data[0] % apis.size()];
    std::uint64_t output_hash = fnv_offset;
    std::size_t output_size = 0;
    bool done_observed = false;
    std::uint64_t done_hash = fnv_offset;
    std::size_t done_size = 0;

    try {
        camo::SseResponse stream(masking, [&](std::string_view bytes) {
            if (!valid_sse_chunk(bytes)) std::abort();
            if (bytes.size() > max_output_bytes - output_size) std::abort();
            output_size += bytes.size();
            hash_bytes(output_hash, bytes);
        }, api, 512);
        const std::string_view wire(reinterpret_cast<const char*>(data + 1), size - 1);
        for (std::size_t offset = 0; offset < wire.size();) {
            const auto take = std::min<std::size_t>(wire.size() - offset, 1 + (data[offset % size] % 7));
            const bool was_done = stream.done();
            const auto before_hash = output_hash;
            const auto before_size = output_size;
            try {
                stream.feed(wire.substr(offset, take));
            } catch (const std::exception& error) {
                if (was_done || done_observed || !controlled(error, "SseResponse::feed"))
                    std::abort();
            } catch (...) {
                std::fprintf(stderr, "unexpected non-standard exception in SseResponse::feed\n");
                std::abort();
            }
            if ((was_done || done_observed) &&
                (output_hash != before_hash || output_size != before_size ||
                 (done_observed && (output_hash != done_hash || output_size != done_size)) ||
                 !stream.done()))
                std::abort();
            if (stream.done() && !done_observed) {
                done_observed = true;
                done_hash = output_hash;
                done_size = output_size;
            }
            offset += take;
        }
    } catch (const std::exception& error) {
        if (!controlled(error, "SseResponse setup"))
            std::abort();
    } catch (...) {
        std::fprintf(stderr, "unexpected non-standard exception in SseResponse setup\n");
        std::abort();
    }
    return 0;
}