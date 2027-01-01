// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "masking/media_internal.hpp"

#include <chrono>

#include <charconv>

#include "masking/masking.hpp"

#include <array>
#include <cstdint>
#include <limits>
#include <string>
#include <string_view>

#include <zlib.h>

namespace camo::media::detail {
namespace {

// Returns true when the run contains a detection (regardless of action).
// Policy blocks propagate through has_detection.
bool sensitive_run(std::string_view run, Masking& masking) {
    return masking.has_detection(run);
}

// Classic PDF cross-reference records contain byte offsets and generation
// numbers that otherwise look like identifiers. Preserve all other bytes.
std::string without_xref_numbers(std::string_view bytes) {
    std::string copy(bytes);
    const auto marker = bytes.rfind("startxref");
    if (marker == bytes.npos) return copy;
    const auto number = bytes.find_first_not_of(" \r\n\t", marker + 9);
    if (number == bytes.npos) return copy;
    std::size_t start = 0;
    if (std::from_chars(bytes.data() + number, bytes.data() + bytes.size(), start).ec != std::errc{} ||
        start >= marker || bytes.substr(start, 4) != "xref") return copy;
    while (start < marker) {
        const auto end = bytes.find_first_of("\r\n", start);
        auto line = bytes.substr(start, end - start);
        if (line.starts_with("trailer")) break;
        if ((line.size() == 18 || (line.size() == 19 && line.back() == ' ')) &&
            line[10] == ' ' && line[16] == ' ' && (line[17] == 'n' || line[17] == 'f') &&
            line.substr(0, 10).find_first_not_of("0123456789") == line.npos &&
            line.substr(11, 5).find_first_not_of("0123456789") == line.npos)
            copy.replace(start, 16, 16, ' ');
        if (end == bytes.npos) break;
        start = end + 1;
    }
    return copy;
}

bool scan_runs(std::string_view bytes, Masking& masking) {
    std::string run;
    run.reserve(256);
    auto flush = [&]() -> bool {
        if (run.empty()) return false;
        const bool changed = sensitive_run(run, masking);
        run.clear();
        return changed;
    };
    for (std::size_t i = 0; i < bytes.size();) {
        const unsigned char c = static_cast<unsigned char>(bytes[i]);
        if (is_plain(c)) {
            run.push_back(static_cast<char>(c));
            ++i;
            continue;
        }
        if (c >= 0xc2 && c <= 0xf4) {
            std::size_t length = c < 0xe0 ? 2 : c < 0xf0 ? 3 : 4;
            bool valid = i + length <= bytes.size();
            for (std::size_t k = 1; valid && k < length; ++k) {
                const unsigned char next = static_cast<unsigned char>(bytes[i + k]);
                if ((next & 0xc0) != 0x80) valid = false;
            }
            if (valid) {
                run.append(bytes.substr(i, length));
                i += length;
                continue;
            }
        }
        if (flush()) return true;
        ++i;
    }
    return flush();
}

bool scan_runs_utf16(std::string_view bytes, Masking& masking) {
    std::string run;
    run.reserve(256);
    auto flush = [&]() -> bool {
        if (run.empty()) return false;
        const bool changed = sensitive_run(run, masking);
        run.clear();
        return changed;
    };
    for (std::size_t i = 0; i + 1 < bytes.size(); i += 2) {
        const unsigned char lo = static_cast<unsigned char>(bytes[i]);
        const unsigned char hi = static_cast<unsigned char>(bytes[i + 1]);
        if (hi == 0 && is_plain(lo)) run.push_back(static_cast<char>(lo));
        else if (flush()) return true;
    }
    if (flush()) return true;
    for (std::size_t i = 0; i + 1 < bytes.size(); i += 2) {
        const unsigned char hi = static_cast<unsigned char>(bytes[i]);
        const unsigned char lo = static_cast<unsigned char>(bytes[i + 1]);
        if (hi == 0 && is_plain(lo)) run.push_back(static_cast<char>(lo));
        else if (flush()) return true;
    }
    return flush();
}

bool inflate_bytes(std::string_view input, int window_bits, std::size_t limit,
                   std::string& output) {
    output.clear();
    if (input.size() > std::numeric_limits<uInt>::max()) return false;
    z_stream stream{};
    if (inflateInit2(&stream, window_bits) != Z_OK) return false;
    struct Cleanup {
        z_stream& s;
        ~Cleanup() { inflateEnd(&s); }
    } cleanup{stream};
    stream.next_in = reinterpret_cast<Bytef*>(const_cast<char*>(input.data()));
    stream.avail_in = static_cast<uInt>(input.size());
    std::array<unsigned char, 16 * 1024> buffer{};
    bool complete = false;
    while (output.size() <= limit) {
        stream.next_out = buffer.data();
        stream.avail_out = static_cast<uInt>(buffer.size());
        const int status = inflate(&stream, Z_NO_FLUSH);
        const std::size_t produced = buffer.size() - stream.avail_out;
        output.append(reinterpret_cast<char*>(buffer.data()), produced);
        if (status == Z_STREAM_END) {
            complete = true;
            break;
        }
        if (status != Z_OK) {
            if (status == Z_BUF_ERROR && produced == 0) break;
            if (status == Z_BUF_ERROR) continue;
            break;
        }
        if (produced == 0 && stream.avail_in == 0) break;
    }
    if (!complete || output.size() > limit) {
        output.clear();
        return false;
    }
    return true;
}

std::string_view pdf_dictionary(std::string_view bytes, std::size_t stream_position) {
    const auto begin = stream_position > 4096 ? stream_position - 4096 : 0;
    auto dictionary = bytes.substr(begin, stream_position - begin);
    const auto obj = dictionary.rfind(" obj");
    if (obj != std::string_view::npos) dictionary = dictionary.substr(obj + 4);
    return dictionary;
}

bool pdf_image_stream(std::string_view bytes, std::size_t stream_position) {
    const auto dictionary = pdf_dictionary(bytes, stream_position);
    return dictionary.find("/Image") != std::string_view::npos ||
        dictionary.find("/DCTDecode") != std::string_view::npos ||
        dictionary.find("/JPXDecode") != std::string_view::npos;
}

// Returns true when stream contents are sensitive or cannot be inspected.
bool scan_pdf_streams(std::string_view bytes, Masking& masking) {
    if (bytes.find("/Encrypt") != std::string_view::npos) return true;
    std::size_t position = 0;
    while ((position = bytes.find("stream", position)) != std::string_view::npos) {
        const bool endstream = position >= 3 && bytes.substr(position - 3, 3) == "end";
        if (endstream) {
            position += 6;
            continue;
        }
        std::size_t start = position + 6;
        if (start < bytes.size() && bytes[start] == '\r') ++start;
        if (start < bytes.size() && bytes[start] == '\n') ++start;
        const auto end = bytes.find("endstream", start);
        if (end == std::string_view::npos) return true;
        const auto encoded = bytes.substr(start, end - start);
        if (pdf_image_stream(bytes, position)) {
            position = end + 9;
            continue;
        }
        const auto dictionary = pdf_dictionary(bytes, position);
        const bool has_filter = dictionary.find("/Filter") != std::string_view::npos;
        const bool flate_only = has_filter && dictionary.find('[') == std::string_view::npos &&
            (dictionary.find("/FlateDecode") != std::string_view::npos ||
             dictionary.find("/Fl") != std::string_view::npos);
        if (has_filter && !flate_only) return true;
        if (flate_only) {
            std::string inflated;
            if (!inflate_bytes(encoded, MAX_WBITS, max_media_bytes, inflated) &&
                !inflate_bytes(encoded, -MAX_WBITS, max_media_bytes, inflated))
                return true;
            if (scan_runs(inflated, masking) || scan_runs_utf16(inflated, masking)) return true;
        } else if (looks_utf8_text(encoded)) {
            if (scan_runs(encoded, masking) || scan_runs_utf16(encoded, masking)) return true;
        } else if (!encoded.empty()) {
            return true;
        }
        position = end + 9;
    }
    return false;
}

std::uint32_t read_le32(std::string_view bytes, std::size_t offset) {
    if (offset + 4 > bytes.size()) return 0;
    return static_cast<unsigned char>(bytes[offset]) |
        (static_cast<std::uint32_t>(static_cast<unsigned char>(bytes[offset + 1])) << 8) |
        (static_cast<std::uint32_t>(static_cast<unsigned char>(bytes[offset + 2])) << 16) |
        (static_cast<std::uint32_t>(static_cast<unsigned char>(bytes[offset + 3])) << 24);
}

unsigned read_le16(std::string_view bytes, std::size_t offset) {
    if (offset + 2 > bytes.size()) return 0;
    return static_cast<unsigned char>(bytes[offset]) |
        (static_cast<unsigned>(static_cast<unsigned char>(bytes[offset + 1])) << 8);
}

// Returns true when zip contents are sensitive or cannot be inspected.
bool scan_zip(std::string_view bytes, Masking& masking) {
    if (bytes.size() < 22) return true;
    const auto max_candidate = bytes.size() - 22;
    const auto min_candidate = bytes.size() > 65557 ? bytes.size() - 65557 : 0;
    std::size_t eocd = std::string_view::npos;
    for (std::size_t candidate = max_candidate;; --candidate) {
        if (read_le32(bytes, candidate) == 0x06054b50u) {
            const auto comment_len = read_le16(bytes, candidate + 20);
            if (candidate + 22 + comment_len == bytes.size()) {
                eocd = candidate;
                break;
            }
        }
        if (candidate == min_candidate) break;
    }
    if (eocd == std::string_view::npos) return true;
    const auto entries = read_le16(bytes, eocd + 10);
    const auto directory_size = read_le32(bytes, eocd + 12);
    const auto directory_offset = read_le32(bytes, eocd + 16);
    if (entries == 0xffffu || directory_size == 0xffffffffu ||
        directory_offset == 0xffffffffu)
        return true;
    if (directory_offset > bytes.size() || directory_size > bytes.size() - directory_offset)
        return true;
    using Clock = std::chrono::steady_clock;
    const auto deadline = Clock::now() + std::chrono::milliseconds(masking.privacy.ocr_timeout_ms);
    unsigned images = 0;
    bool remove = false;
    std::size_t offset = directory_offset;
    std::size_t budget = max_media_bytes;
    for (unsigned index = 0; index < entries; ++index) {
        if (offset > bytes.size() || bytes.size() - offset < 46 ||
            read_le32(bytes, offset) != 0x02014b50u) return true;
        const auto flags = read_le16(bytes, offset + 8);
        const auto method = read_le16(bytes, offset + 10);
        const auto compressed = read_le32(bytes, offset + 20);
        const auto expanded_size = read_le32(bytes, offset + 24);
        const auto name_len = read_le16(bytes, offset + 28);
        const auto extra_len = read_le16(bytes, offset + 30);
        const auto comment_len = read_le16(bytes, offset + 32);
        const auto local_offset = read_le32(bytes, offset + 42);
        if ((flags & 1u) != 0 || compressed == 0xffffffffu ||
            expanded_size == 0xffffffffu || local_offset == 0xffffffffu)
            return true;
        const auto record_size = 46 + static_cast<std::size_t>(name_len) +
            extra_len + comment_len;
        if (record_size > bytes.size() - offset) return true;
        const auto name = bytes.substr(offset + 46, name_len);
        const auto next = offset + record_size;
        offset = next;
        if (local_offset > bytes.size() || bytes.size() - local_offset < 30 ||
            read_le32(bytes, local_offset) != 0x04034b50u)
            return true;
        const auto local_flags = read_le16(bytes, local_offset + 6);
        const auto local_method = read_le16(bytes, local_offset + 8);
        const auto local_name = read_le16(bytes, local_offset + 26);
        const auto local_extra = read_le16(bytes, local_offset + 28);
        if ((local_flags & 1u) != 0 || local_method != method) return true;
        const auto name_extra = 30 + static_cast<std::size_t>(local_name) + local_extra;
        if (name_extra > bytes.size() - local_offset) return true;
        const auto data = static_cast<std::size_t>(local_offset) + name_extra;
        if (data > directory_offset || compressed > directory_offset - data ||
            bytes.substr(local_offset + 30, local_name) != name || expanded_size > budget)
            return true;
        if (name.ends_with('/')) {
            if (expanded_size) return true;
            continue;
        }
        auto payload = bytes.substr(data, compressed);
        std::string expanded;
        if (method == 8) {
            if (!inflate_bytes(payload, -MAX_WBITS, budget, expanded)) return true;
            payload = expanded;
        } else if (method != 0) {
            return true;
        }
        if (payload.size() != expanded_size) return true;
        budget -= payload.size();
        if (scan_runs(payload, masking) || scan_runs_utf16(payload, masking)) remove = true;
        if (masking.privacy.ocr_command.empty()) {
            if (remove) return true;
            continue;
        }
        const auto path = lower(name);
        // OOXML relationships can point to image parts outside the usual folders.
        if (has_raster_magic(payload) || path.starts_with("word/media/") || path.starts_with("ppt/media/") ||
            path.starts_with("xl/media/")) {
            const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - Clock::now());
            if (++images > 32 || left.count() <= 0) return true;
            if (!inspect_embedded_image(payload, static_cast<unsigned>(left.count()), masking))
                remove = true;
        }
    }
    return remove || offset != directory_offset + directory_size;
}

} // namespace

bool has_sensitive_binary(std::string_view bytes, std::string_view mime, Masking& masking) {
    const auto base = lower(base_mime(mime));
    const bool rendered = bytes.starts_with("%PDF-") && !masking.privacy.ocr_command.empty();
    const bool remove = (rendered ? scan_runs(without_xref_numbers(bytes), masking) :
                                    scan_runs(bytes, masking)) || scan_runs_utf16(bytes, masking);
    if (remove && masking.privacy.ocr_command.empty()) return true;
    if (base == "application/pdf" || bytes.starts_with("%PDF-")) {
        if (scan_pdf_streams(bytes, masking)) return true;
    }
    if (is_zip_mime(base) || bytes.starts_with("PK\x03\x04") || bytes.starts_with("PK\x05\x06")) {
        if (scan_zip(bytes, masking)) return true;
    }
    return remove;
}

} // namespace camo::media::detail
