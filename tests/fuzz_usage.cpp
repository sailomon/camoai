// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "api/protocol.hpp"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <exception>
#include <string_view>

namespace {

[[noreturn]] void fail(const char* message) {
    std::fprintf(stderr, "%s\n", message);
    std::abort();
}

void feed_no_throw(camo::ShadowUsageParser& parser, std::string_view bytes) {
    try {
        parser.feed(bytes);
    } catch (const std::exception& error) {
        std::fprintf(stderr, "unexpected exception in ShadowUsageParser::feed: %s\n",
                     error.what());
        std::abort();
    } catch (...) {
        fail("unexpected non-standard exception in ShadowUsageParser::feed");
    }
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, std::size_t size) {
    if (!data || size == 0 || size > 64 * 1024) return 0;
    const std::string_view input(reinterpret_cast<const char*>(data), size);

    camo::ShadowUsageParser whole;
    feed_no_throw(whole, input);

    camo::ShadowUsageParser repeated;
    feed_no_throw(repeated, input);
    if (repeated.input_tokens != whole.input_tokens ||
        repeated.output_tokens != whole.output_tokens)
        std::abort();

    camo::ShadowUsageParser chunked;
    std::uint64_t last_input = 0;
    std::uint64_t last_output = 0;
    for (std::size_t offset = 0; offset < input.size();) {
        const auto take = std::min<std::size_t>(
            input.size() - offset, 1 + (data[offset] % 23));
        feed_no_throw(chunked, input.substr(offset, take));
        if (chunked.input_tokens < last_input || chunked.output_tokens < last_output)
            std::abort();
        last_input = chunked.input_tokens;
        last_output = chunked.output_tokens;
        offset += take;
    }
    if (chunked.input_tokens != whole.input_tokens ||
        chunked.output_tokens != whole.output_tokens)
        std::abort();
    return 0;
}
