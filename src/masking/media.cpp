// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "masking/media.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cctype>
#include <cstdint>
#include <filesystem>
#include <limits>
#include <optional>
#include <string>
#include <string_view>
#include <vector>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>
#include <zlib.h>

extern char** environ;

namespace camo::media {
namespace {

using Json = nlohmann::json;
using Clock = std::chrono::steady_clock;

constexpr std::size_t max_media_bytes = 16 * 1024 * 1024;
constexpr unsigned max_media_depth = 16;
constexpr std::string_view b64_alphabet =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

std::string lower(std::string_view input) {
    std::string out(input);
    for (auto& c : out) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return out;
}

std::string_view base_mime(std::string_view mime) {
    return mime.substr(0, mime.find(';'));
}

bool is_space(unsigned char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f';
}

bool is_plain(unsigned char c) {
    return (c >= 0x20 && c <= 0x7e) || c == '\t' || c == '\r' || c == '\n';
}

std::string decode_base64(std::string_view input, bool& ok) {
    ok = false;
    if (input.size() > max_media_bytes * 2) return {};
    std::string out;
    out.reserve(input.size() * 3 / 4);
    unsigned accumulator = 0, bits = 0;
    std::size_t chars = 0, padding = 0;
    bool padded = false;
    for (char ch : input) {
        const unsigned char c = static_cast<unsigned char>(ch);
        if (is_space(c)) continue;
        if (c == '=') {
            padded = true;
            if (++padding > 2) return {};
            continue;
        }
        if (padded) return {};
        const auto n = b64_alphabet.find(c == '-' ? '+' : c == '_' ? '/' : c);
        if (n == std::string_view::npos) return {};
        ++chars;
        accumulator = ((accumulator << 6) | static_cast<unsigned>(n)) & 0xffffu;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(static_cast<char>((accumulator >> bits) & 0xffu));
            if (out.size() > max_media_bytes) return {};
        }
    }
    if (chars % 4 == 1) return {};
    const unsigned trailing_mask = bits ? (1u << bits) - 1u : 0u;
    if ((accumulator & trailing_mask) != 0) return {};
    if (padded) {
        if ((chars + padding) % 4 != 0) return {};
        const std::size_t expected = bits == 4 ? 2 : bits == 2 ? 1 : bits == 0 ? 0 : 3;
        if (padding != expected) return {};
    }
    ok = true;
    return out;
}

std::string encode_base64(std::string_view input) {
    std::string out;
    out.reserve((input.size() + 2) / 3 * 4);
    unsigned accumulator = 0, bits = 0;
    for (unsigned char c : input) {
        accumulator = (accumulator << 8) | c;
        bits += 8;
        while (bits >= 6) {
            bits -= 6;
            out.push_back(b64_alphabet[(accumulator >> bits) & 63]);
        }
    }
    if (bits) out.push_back(b64_alphabet[(accumulator << (6 - bits)) & 63]);
    while (out.size() % 4) out.push_back('=');
    return out;
}

std::string percent_decode(std::string_view input) {
    std::string out;
    out.reserve(input.size());
    auto hex = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (std::size_t i = 0; i < input.size(); ++i) {
        if (input[i] == '%' && i + 2 < input.size()) {
            const int hi = hex(input[i + 1]), lo = hex(input[i + 2]);
            if (hi >= 0 && lo >= 0) {
                out.push_back(static_cast<char>((hi << 4) | lo));
                i += 2;
                continue;
            }
        }
        out.push_back(input[i]);
    }
    return out;
}

bool is_text_mime(std::string_view mime) {
    const auto base = lower(base_mime(mime));
    return base.starts_with("text/") || base == "image/svg+xml" ||
        base == "application/xml" || base.ends_with("+xml") ||
        base == "application/json" || base.ends_with("+json") ||
        base == "application/javascript" || base == "application/x-javascript" ||
        base == "application/yaml" || base == "application/x-yaml" ||
        base == "application/toml" || base == "application/x-toml" ||
        base == "application/csv" || base == "application/sql" ||
        base == "application/x-ndjson" || base == "application/ld+json";
}

bool is_zip_mime(std::string_view mime) {
    const auto base = lower(base_mime(mime));
    return base == "application/zip" || base == "application/x-zip-compressed" ||
        base == "application/vnd.openxmlformats-officedocument.wordprocessingml.document" ||
        base == "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet" ||
        base == "application/vnd.openxmlformats-officedocument.presentationml.presentation" ||
        base == "application/epub+zip" || base == "application/odt" ||
        base == "application/vnd.oasis.opendocument.text" ||
        base == "application/vnd.oasis.opendocument.spreadsheet" ||
        base == "application/vnd.oasis.opendocument.presentation";
}

bool has_raster_magic(std::string_view bytes) {
    return bytes.starts_with("\x89PNG\r\n\x1a\n") || bytes.starts_with("\xff\xd8\xff") ||
        bytes.starts_with("GIF87a") || bytes.starts_with("GIF89a") ||
        (bytes.size() >= 12 && bytes.substr(0, 4) == "RIFF" && bytes.substr(8, 4) == "WEBP") ||
        (bytes.size() >= 2 && bytes.substr(0, 2) == "BM") ||
        bytes.starts_with("II*\0") || bytes.starts_with("MM\0*");
}

bool looks_utf8_text(std::string_view bytes) {
    if (bytes.empty()) return true;
    std::size_t plain = 0;
    std::size_t high = 0;
    for (std::size_t i = 0; i < bytes.size();) {
        const unsigned char c = static_cast<unsigned char>(bytes[i]);
        if (c == 0) return false;
        if (is_plain(c)) {
            ++plain;
            ++i;
            continue;
        }
        if (c == '\b') {
            ++i;
            continue;
        }
        if (c < 0x80) return false;
        std::size_t length = 0;
        std::uint32_t codepoint = 0;
        if (c >= 0xc2 && c <= 0xdf) {
            length = 2;
            codepoint = c & 0x1fu;
        } else if (c >= 0xe0 && c <= 0xef) {
            length = 3;
            codepoint = c & 0x0fu;
        } else if (c >= 0xf0 && c <= 0xf4) {
            length = 4;
            codepoint = c & 0x07u;
        } else {
            return false;
        }
        if (bytes.size() - i < length) return false;
        bool valid = true;
        for (std::size_t k = 1; k < length; ++k) {
            const unsigned char next = static_cast<unsigned char>(bytes[i + k]);
            if ((next & 0xc0u) != 0x80u) {
                valid = false;
                break;
            }
            codepoint = (codepoint << 6) | (next & 0x3fu);
        }
        if (!valid) return false;
        if ((length == 3 && codepoint < 0x800u) ||
            (length == 4 && (codepoint < 0x10000u || codepoint > 0x10ffffu)) ||
            (codepoint >= 0xd800u && codepoint <= 0xdfffu))
            return false;
        high += length;
        i += length;
    }
    return (plain + high) * 100 >= bytes.size() * 90;
}

// Returns true when the run contains a detection (regardless of action).
// Policy blocks propagate through has_detection.
bool sensitive_run(std::string_view run, Masking& masking) {
    return masking.has_detection(run);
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
        if (compressed > bytes.size() - data) return true;
        if (!name.empty() && name.back() == '/') continue;
        const auto payload = bytes.substr(data, compressed);
        if (method == 0) {
            if (compressed != expanded_size || compressed > budget) return true;
            budget -= compressed;
            if (scan_runs(payload, masking) || scan_runs_utf16(payload, masking)) return true;
        } else if (method == 8) {
            std::string expanded;
            if (!inflate_bytes(payload, -MAX_WBITS, budget, expanded)) return true;
            if (expanded.size() != expanded_size) return true;
            budget -= expanded.size();
            if (scan_runs(expanded, masking) || scan_runs_utf16(expanded, masking)) return true;
        } else {
            return true;
        }
    }
    if (offset != directory_offset + directory_size) return true;
    return false;
}

bool has_sensitive_binary(std::string_view bytes, std::string_view mime, Masking& masking) {
    if (scan_runs(bytes, masking) || scan_runs_utf16(bytes, masking)) return true;
    const auto base = lower(base_mime(mime));
    if (base == "application/pdf" || bytes.starts_with("%PDF-")) {
        if (scan_pdf_streams(bytes, masking)) return true;
    }
    if (is_zip_mime(base) || bytes.starts_with("PK\x03\x04") || bytes.starts_with("PK\x05\x06")) {
        if (scan_zip(bytes, masking)) return true;
    }
    return false;
}

struct TempFile {
    std::string path;
    TempFile() = default;
    explicit TempFile(std::string value) : path(std::move(value)) {}
    TempFile(const TempFile&) = delete;
    TempFile& operator=(const TempFile&) = delete;
    TempFile(TempFile&& other) noexcept : path(std::move(other.path)) {
        other.path.clear();
    }
    TempFile& operator=(TempFile&& other) noexcept {
        if (this != &other) {
            if (!path.empty()) unlink(path.c_str());
            path = std::move(other.path);
            other.path.clear();
        }
        return *this;
    }
    ~TempFile() {
        if (!path.empty()) unlink(path.c_str());
    }
};

std::string suffix_for_mime(std::string_view mime) {
    const auto base = lower(base_mime(mime));
    if (base == "image/png") return ".png";
    if (base == "image/jpeg" || base == "image/jpg") return ".jpg";
    if (base == "image/gif") return ".gif";
    if (base == "image/webp") return ".webp";
    if (base == "image/bmp") return ".bmp";
    if (base == "image/tiff") return ".tiff";
    return ".img";
}

std::optional<TempFile> write_temp(std::string_view bytes, std::string_view mime) {
    try {
        const auto suffix = suffix_for_mime(mime);
        std::string pattern =
            (std::filesystem::temp_directory_path() / "camoai-ocr-XXXXXX").string() + suffix;
        const int fd = mkstemps(pattern.data(), static_cast<int>(suffix.size()));
        if (fd < 0) return std::nullopt;
        TempFile file{pattern};
        std::size_t written = 0;
        while (written < bytes.size()) {
            const auto count = write(fd, bytes.data() + written, bytes.size() - written);
            if (count < 0) {
                if (errno == EINTR) continue;
                close(fd);
                return std::nullopt;
            }
            if (count == 0) {
                close(fd);
                return std::nullopt;
            }
            written += static_cast<std::size_t>(count);
        }
        if (close(fd) != 0) return std::nullopt;
        return file;
    } catch (const std::exception&) {
        return std::nullopt;
    }
}

bool read_pipe(int fd, std::string& output, Clock::time_point deadline,
               std::size_t max_output_bytes) {
    std::array<char, 4096> buffer{};
    for (;;) {
        const auto now = Clock::now();
        if (now >= deadline) return false;
        const auto remaining =
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
        pollfd descriptor{fd, POLLIN, 0};
        const int ready = poll(&descriptor, 1, static_cast<int>(std::max<long long>(1, remaining)));
        if (ready < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (ready == 0) return false;
        if (descriptor.revents & (POLLERR | POLLNVAL)) return false;
        const auto count = read(fd, buffer.data(), buffer.size());
        if (count < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (count == 0) return true;
        if (output.size() + static_cast<std::size_t>(count) > max_output_bytes) return false;
        output.append(buffer.data(), static_cast<std::size_t>(count));
    }
}

std::optional<std::string> run_ocr(const std::vector<std::string>& command, unsigned timeout_ms,
                                   unsigned max_output_bytes, std::string_view bytes,
                                   std::string_view mime) {
    auto file = write_temp(bytes, mime);
    if (!file) return std::nullopt;
    int output[2]{-1, -1};
    if (pipe(output) != 0) return std::nullopt;
    std::vector<std::string> arguments;
    arguments.reserve(command.size());
    for (const auto& arg : command) {
        std::string expanded;
        std::size_t offset = 0;
        while (offset < arg.size()) {
            const auto placeholder = arg.find("{input}", offset);
            if (placeholder == std::string::npos) {
                expanded.append(arg.substr(offset));
                break;
            }
            expanded.append(arg.substr(offset, placeholder - offset));
            expanded.append(file->path);
            offset = placeholder + 7;
        }
        arguments.push_back(std::move(expanded));
    }
    std::vector<char*> argv;
    argv.reserve(arguments.size() + 1);
    for (auto& arg : arguments) argv.push_back(arg.data());
    argv.push_back(nullptr);
    // Do not expose proxy credentials or other secrets through inherited env.
    std::vector<std::string> environment;
    for (char** item = environ; item && *item; ++item) {
        const std::string_view entry(*item);
        const auto equals = entry.find('=');
        const auto name = entry.substr(0, equals);
        if (name == "PATH" || name == "HOME" || name == "TMPDIR" || name == "TMP" ||
            name == "TEMP" || name == "LANG" || name == "LC_ALL" || name == "LC_CTYPE" ||
            name == "TESSDATA_PREFIX")
            environment.emplace_back(entry);
    }
    std::vector<char*> environment_argv;
    environment_argv.reserve(environment.size() + 1);
    for (auto& entry : environment) environment_argv.push_back(entry.data());
    environment_argv.push_back(nullptr);
    posix_spawn_file_actions_t actions;
    if (posix_spawn_file_actions_init(&actions) != 0) {
        close(output[0]);
        close(output[1]);
        return std::nullopt;
    }
    if (posix_spawn_file_actions_adddup2(&actions, output[1], STDOUT_FILENO) != 0 ||
        posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0) != 0 ||
        posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0) != 0 ||
        posix_spawn_file_actions_addclose(&actions, output[0]) != 0 ||
        posix_spawn_file_actions_addclose(&actions, output[1]) != 0) {
        posix_spawn_file_actions_destroy(&actions);
        close(output[0]);
        close(output[1]);
        return std::nullopt;
    }
    pid_t child = 0;
    const int spawned =
        posix_spawn(&child, argv[0], &actions, nullptr, argv.data(), environment_argv.data());
    posix_spawn_file_actions_destroy(&actions);
    close(output[1]);
    if (spawned != 0) {
        close(output[0]);
        return std::nullopt;
    }
    const auto deadline = Clock::now() + std::chrono::milliseconds(timeout_ms);
    std::string text;
    const bool complete = read_pipe(output[0], text, deadline, max_output_bytes);
    close(output[0]);
    int status = 0;
    if (!complete) {
        kill(child, SIGKILL);
        waitpid(child, &status, 0);
        return std::nullopt;
    }
    for (;;) {
        const auto waited = waitpid(child, &status, WNOHANG);
        if (waited == child) break;
        if (waited < 0) {
            if (errno == EINTR) continue;
            return std::nullopt;
        }
        if (Clock::now() >= deadline) {
            kill(child, SIGKILL);
            waitpid(child, &status, 0);
            return std::nullopt;
        }
        poll(nullptr, 0, 10);
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) return std::nullopt;
    return text;
}

bool inspect_bytes(std::string& bytes, std::string_view mime, bool& rewritten, Masking& masking) {
    rewritten = false;
    if (bytes.size() > max_media_bytes) return false;
    const auto base = lower(base_mime(mime));
    const bool pdf = base == "application/pdf" || bytes.starts_with("%PDF-");
    const bool zip = is_zip_mime(base) || bytes.starts_with("PK\x03\x04") ||
        bytes.starts_with("PK\x05\x06");
    const bool raster = has_raster_magic(bytes);
    const bool textual = is_text_mime(mime) ||
        (mime.empty() && !pdf && !zip && !raster && looks_utf8_text(bytes));
    if (textual) {
        const std::string_view view(bytes);
        auto redacted_text = masking.redact_in_place(view);
        if (redacted_text != view) {
            bytes = std::move(redacted_text);
            rewritten = true;
        }
        return true;
    }
    if (pdf) {
        if (!bytes.starts_with("%PDF-")) return false;
        return !has_sensitive_binary(bytes, mime, masking);
    }
    if (zip) {
        return !has_sensitive_binary(bytes, mime, masking);
    }
    if (raster) {
        if (has_sensitive_binary(bytes, mime, masking)) return false;
        if (!masking.privacy.ocr_command.empty()) {
            const auto text = run_ocr(masking.privacy.ocr_command,
                                      masking.privacy.ocr_timeout_ms,
                                      masking.privacy.ocr_max_output_bytes, bytes, mime);
            if (!text) return false;
            if (masking.has_detection(*text)) return false;
        }
        return true;
    }
    // Unsupported or unreadable binary attachments fail closed rather than
    // forwarding bytes whose textual content cannot be inspected.
    return false;
}

bool inspect_data_url(std::string& value, Masking& masking) {
    const auto comma = value.find(',');
    if (comma == std::string::npos || comma < 5) return false;
    std::string header = value.substr(5, comma - 5);
    auto redacted_header = masking.redact_in_place(header);
    const bool header_changed = redacted_header != header;
    header = std::move(redacted_header);
    const auto lowered = lower(header);
    const bool is_base64 = lowered.find(";base64") != std::string::npos;
    std::string mime = header.substr(0, header.find(';'));
    const std::string_view payload_view(value.data() + comma + 1, value.size() - comma - 1);
    if (is_base64) {
        bool ok = false;
        auto bytes = decode_base64(payload_view, ok);
        if (!ok) return false;
        bool rewritten = false;
        if (!inspect_bytes(bytes, mime, rewritten, masking)) return false;
        if (rewritten || header_changed) {
            std::string rebuilt = "data:" + header;
            if (lower(header).find(";base64") == std::string::npos) rebuilt += ";base64";
            value = rebuilt + "," + encode_base64(bytes);
        }
        return true;
    }
    auto bytes = percent_decode(payload_view);
    if (bytes.size() > max_media_bytes) return false;
    bool rewritten = false;
    if (!inspect_bytes(bytes, mime, rewritten, masking)) return false;
    if (rewritten || header_changed) {
        auto clean_header = header;
        if (lower(clean_header).find(";base64") == std::string::npos) clean_header += ";base64";
        value = "data:" + clean_header + "," + encode_base64(bytes);
    }
    return true;
}

bool inspect_base64_field(std::string& value, std::string_view mime, Masking& masking) {
    bool ok = false;
    auto bytes = decode_base64(value, ok);
    if (!ok) return false;
    bool rewritten = false;
    if (!inspect_bytes(bytes, mime, rewritten, masking)) return false;
    if (rewritten) value = encode_base64(bytes);
    return true;
}

bool is_url_field(std::string_view key) {
    return key == "url" || key == "image_url" || key == "uri" || key == "file_url" ||
        key == "file_uri" || key == "imageUri" || key == "fileUri";
}

bool is_base64_field(std::string_view key) {
    return key == "data" || key == "file_data" || key == "blob" || key == "base64" ||
        key == "bytes" || key == "inline_data";
}

bool inspect_string(std::string_view key, std::string& value, std::string_view mime,
                    Masking& masking) {
    if (value.starts_with("data:")) return inspect_data_url(value, masking);
    if (is_base64_field(key)) return inspect_base64_field(value, mime, masking);
    auto redacted_value = masking.redact_in_place(value);
    if (redacted_value != value) {
        if (is_url_field(key) && value.find('%') != std::string::npos) {
            const auto decoded = percent_decode(value);
            if (masking.has_detection(decoded)) return false;
        }
        value = std::move(redacted_value);
    } else if (is_url_field(key) && value.find('%') != std::string::npos) {
        const auto decoded = percent_decode(value);
        if (masking.has_detection(decoded)) return false;
    }
    return true;
}

std::string mime_of(const Json& node) {
    if (!node.is_object()) return {};
    for (const auto* key : {"mimeType", "mime_type", "media_type", "content_type"}) {
        auto it = node.find(key);
        if (it != node.end() && it->is_string()) return it->get<std::string>();
    }
    auto source = node.find("source");
    if (source != node.end() && source->is_object())
        return mime_of(*source);
    auto image = node.find("image_url");
    if (image != node.end() && image->is_object())
        return mime_of(*image);
    return {};
}

bool is_media_metadata_key(std::string_view key) {
    return key == "type" || key == "mimeType" || key == "mime_type" ||
        key == "media_type" || key == "content_type" || key == "filename" ||
        key == "detail";
}

bool has_media_payload(const Json& node) {
    if (node.is_string()) return !node.get_ref<const std::string&>().empty();
    if (node.is_array()) {
        for (const auto& item : node)
            if (has_media_payload(item)) return true;
        return false;
    }
    if (!node.is_object()) return false;
    for (const auto& [key, value] : node.items()) {
        if (is_media_metadata_key(key)) continue;
        if (has_media_payload(value)) return true;
    }
    return false;
}

bool inspect_node(Json& node, Masking& masking, std::string_view mime_hint, unsigned depth) {
    if (depth > max_media_depth) return false;
    if (node.is_string()) {
        std::string value = node.get<std::string>();
        const bool keep = inspect_string({}, value, mime_hint, masking);
        if (value != node.get_ref<const std::string&>()) node = std::move(value);
        return keep;
    }
    if (node.is_array()) {
        for (auto& item : node)
            if (!inspect_node(item, masking, mime_hint, depth + 1)) return false;
        return true;
    }
    if (!node.is_object()) return true;
    std::string mime = mime_of(node);
    if (mime.empty()) mime.assign(mime_hint);
    bool keep = true;
    for (auto& [key, item] : node.items()) {
        if (!keep) break;
        if (item.is_string()) {
            std::string value = item.get<std::string>();
            keep = inspect_string(key, value, mime, masking);
            if (value != item.get_ref<const std::string&>()) item = std::move(value);
        } else if (item.is_structured()) {
            keep = inspect_node(item, masking, mime, depth + 1);
        }
    }
    return keep;
}

} // namespace

bool inspect(Json& node, Masking& masking, bool /*mcp*/) {
    if (!node.is_object() && !node.is_array()) return false;
    if (!has_media_payload(node)) return false;
    return inspect_node(node, masking, {}, 0);
}

} // namespace camo::media
