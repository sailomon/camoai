// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "api/compression.hpp"

#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <exception>
#include <stdexcept>
#include <string>
#include <string_view>

namespace {

constexpr std::size_t max_input_bytes = 64 * 1024;
constexpr std::size_t max_output_bytes = 64 * 1024;

bool controlled(const std::exception& error, const char* operation) {
    if (dynamic_cast<const std::invalid_argument*>(&error) ||
        dynamic_cast<const std::length_error*>(&error) ||
        dynamic_cast<const std::runtime_error*>(&error))
        return true;
    std::fprintf(stderr, "unexpected exception in %s: %s\n", operation, error.what());
    return false;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, std::size_t size) {
    if (!data || size == 0 || size > max_input_bytes) return 0;
    static constexpr std::array<std::string_view, 6> encodings{
        "gzip", "deflate", "zstd", "br", "identity", ""};
    const auto encoding = encodings[data[0] % encodings.size()];
    const bool supported = camo::supports_encoding(encoding);
    if (camo::supports_encoding(encoding) != supported) std::abort();
    const std::string_view compressed(reinterpret_cast<const char*>(data + 1), size - 1);
    const std::size_t limit = 1 + (data[size > 1 ? 1 : 0] % max_output_bytes);

    bool succeeded = false;
    std::string output;
    try {
        output = camo::decompress(compressed, encoding, limit);
        if (!supported || output.size() > limit) std::abort();
        succeeded = true;
    } catch (const std::exception& error) {
        if (!controlled(error, "decompress")) std::abort();
    } catch (...) {
        std::fprintf(stderr, "unexpected non-standard exception in decompress\n");
        std::abort();
    }

    try {
        const auto repeated = camo::decompress(compressed, encoding, limit);
        if (!succeeded || repeated != output || repeated.size() > limit) std::abort();
    } catch (const std::exception& error) {
        if (!controlled(error, "decompress")) std::abort();
        if (succeeded) std::abort();
    } catch (...) {
        std::fprintf(stderr, "unexpected non-standard exception in decompress\n");
        std::abort();
    }
    return 0;
}
