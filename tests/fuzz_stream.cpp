// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "api/protocol.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <string>
#include <string_view>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, std::size_t size) {
    if (!data || size == 0 || size > 64 * 1024) return 0;
    camo::Masking masking;
    masking.decode_depth = 2;
    const auto apis = std::array{camo::Api::chat, camo::Api::messages, camo::Api::responses, camo::Api::gemini};
    const auto api = apis[data[0] % apis.size()];
    std::string output;
    try {
        camo::SseResponse stream(masking, [&](std::string_view bytes) {
            if (output.size() < 4096) output.append(bytes.substr(0, 4096 - output.size()));
        }, api, 512);
        const std::string_view wire(reinterpret_cast<const char*>(data + 1), size - 1);
        for (std::size_t offset = 0; offset < wire.size();) {
            const auto take = std::min<std::size_t>(wire.size() - offset, 1 + (data[offset % size] % 7));
            stream.feed(wire.substr(offset, take));
            if (stream.done()) break;
            offset += take;
        }
    } catch (const std::exception&) {
    } catch (...) {
    }
    return 0;
}
