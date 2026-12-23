// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "api/compression.hpp"
#include "core/constants.hpp"
#include <zlib.h>
#include <zstd.h>
#include <array>
#include <limits>
#include <memory>
#include <stdexcept>

namespace camo {
bool supports_encoding(std::string_view encoding) {
    return encoding == "gzip" || encoding == "deflate" || encoding == "zstd";
}

std::string decompress(std::string_view bytes, std::string_view encoding, std::size_t limit) {
    if (!supports_encoding(encoding) || bytes.empty()) throw std::invalid_argument("Invalid compression");
    std::array<char, defaults::decompression_buffer> buffer;
    std::string result;
    auto append = [&](std::size_t size) {
        if (size > limit - result.size()) throw std::length_error("Decoded body exceeds limit");
        result.append(buffer.data(), size);
    };
    if (encoding == "zstd") {
        std::unique_ptr<ZSTD_DCtx, decltype(&ZSTD_freeDCtx)> context(ZSTD_createDCtx(), ZSTD_freeDCtx);
        if (!context) throw std::bad_alloc();
        if (ZSTD_isError(ZSTD_DCtx_setParameter(context.get(), ZSTD_d_windowLogMax, limits::zstd_window_log)))
            throw std::runtime_error("Cannot limit decoder");
        ZSTD_inBuffer input{bytes.data(), bytes.size(), 0};
        for (;;) {
            ZSTD_outBuffer out{buffer.data(), buffer.size(), 0};
            const auto prior = input.pos;
            auto remaining = ZSTD_decompressStream(context.get(), &out, &input);
            if (ZSTD_isError(remaining) || (input.pos == prior && !out.pos)) break;
            append(out.pos);
            if (!remaining) {
                if (input.pos == input.size) return result;
                break;
            }
        }
    } else {
        z_stream stream{};
        if (inflateInit2(&stream, encoding == "gzip" ? MAX_WBITS + 16 : MAX_WBITS) != Z_OK)
            throw std::runtime_error("Cannot initialize decoder");
        std::unique_ptr<z_stream, decltype(&inflateEnd)> cleanup(&stream, inflateEnd);
        if (bytes.size() > std::numeric_limits<uInt>::max())
            throw std::invalid_argument("Input too large");
        stream.next_in = reinterpret_cast<Bytef*>(const_cast<char*>(bytes.data()));
        stream.avail_in = static_cast<uInt>(bytes.size());
        for (;;) {
            const auto prior_in = stream.avail_in;
            stream.next_out = reinterpret_cast<Bytef*>(buffer.data());
            stream.avail_out = buffer.size();
            int status = inflate(&stream, Z_NO_FLUSH);
            const auto produced = buffer.size() - stream.avail_out;
            // Bail out if inflate reports success without consuming input or
            // producing output; continuing would loop forever on malformed input.
            if (status == Z_OK && produced == 0 && stream.avail_in == prior_in) break;
            append(produced);
            if (status == Z_STREAM_END && !stream.avail_in) return result;
            if (status != Z_OK) break;
        }
    }
    throw std::invalid_argument("Malformed or trailing compressed data");
}
}
