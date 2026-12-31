// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "masking/media_internal.hpp"
#include "masking/ocr_pool.hpp"

#include "masking/masking.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cmath>
#include <exception>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>

extern char** environ;

namespace camo::media::detail {
namespace {

using Clock = std::chrono::steady_clock;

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

constexpr std::string_view tsv_header =
    "level\tpage_num\tblock_num\tpar_num\tline_num\tword_num\tleft\ttop\twidth\theight\tconf\ttext";

std::string_view take_line(std::string_view& input) {
    auto line = input.substr(0, input.find('\n'));
    input.remove_prefix(line.size() + (line.size() < input.size()));
    if (line.ends_with('\r')) line.remove_suffix(1);
    return line;
}

bool take_number(std::string_view& row, auto& value) {
    const auto tab = row.find('\t');
    if (tab == row.npos) return false;
    const auto end = row.data() + tab;
    const auto parsed = std::from_chars(row.data(), end, value);
    if (parsed.ec != std::errc{} || parsed.ptr != end) return false;
    row.remove_prefix(tab + 1);
    return true;
}

std::optional<OcrResult> parse_tsv(std::string_view input) {
    if (take_line(input) != tsv_header) return std::nullopt;
    OcrResult result;
    std::array<int, 4> previous{};
    int current_page = 0;
    int page_width = 0, page_height = 0;
    int pending_level = 0;
    while (!input.empty()) {
        auto row = take_line(input);
        if (row.empty()) continue;
        std::array<int, 10> fields{};
        for (auto& field : fields)
            if (!take_number(row, field) || field < 0) return std::nullopt;
        const auto [level, page, block, paragraph, line, index, left, top, width, height] = fields;
        double confidence;
        if (!take_number(row, confidence) || !std::isfinite(confidence) ||
            level < 1 || level > 5 || page == 0) return std::nullopt;
        if (width == 0 || height == 0 || level <= pending_level) return std::nullopt;
        if (level == 1) {
            if (current_page || page != 1 || left || top || block || paragraph || line || index)
                return std::nullopt;
            current_page = page;
            page_width = width;
            page_height = height;
            result.width = width;
            result.height = height;
        }
        if (page != current_page || left > page_width - width || top > page_height - height)
            return std::nullopt;
        if (level != 5) {
            if (!row.empty() || confidence != -1) return std::nullopt;
            // A blank page is valid, but a layout group must contain a word.
            pending_level = level == 1 ? 0 : level;
            continue;
        }
        pending_level = 0;
        if (row.empty() || row.find('\t') != row.npos || confidence < 0 || confidence > 100)
            return std::nullopt;
        const std::array current{page, block, paragraph, line};
        if (!result.words.empty()) result.text += current == previous ? ' ' : '\n';
        previous = current;
        result.text.append(row);
        result.words.push_back({std::string(row), page, left, top, width, height, confidence});
    }
    if (!current_page || pending_level) return std::nullopt;
    return result;
}

std::optional<std::string> execute(const std::vector<std::string>& command, unsigned timeout_ms,
                                   unsigned max_output_bytes, std::string_view bytes,
                                   std::string_view mime) {
    if (command.empty() || !timeout_ms) return std::nullopt;
    // Never pass proxy credentials to a worker, including long-lived processes.
    std::vector<std::string> environment;
    for (char** item = environ; item && *item; ++item) {
        const std::string_view entry(*item);
        const auto name = entry.substr(0, entry.find('='));
        if (name == "PATH" || name == "HOME" || name == "TMPDIR" || name == "TMP" ||
            name == "TEMP" || name == "LANG" || name == "LC_ALL" || name == "LC_CTYPE" ||
            name == "TESSDATA_PREFIX")
            environment.emplace_back(entry);
    }
    std::vector<char*> environment_argv;
    for (auto& entry : environment) environment_argv.push_back(entry.data());
    environment_argv.push_back(nullptr);
    if (command.back() == "tsv" && std::find(command.begin(), command.end(), "--codes-v1") != command.end() &&
        std::any_of(command.begin(), command.end(), [](const auto& a) {
            return a == "media_ocr.py" || a.ends_with("/media_ocr.py");
        })) {
        static OcrPool pool;
        return pool.run(command, environment_argv.data(), timeout_ms, max_output_bytes, bytes);
    }
    // Poppler may report damaged streams on stderr and still return success.
    // A separate pipe keeps diagnostics out of both logs and rendered bytes.
    struct Diagnostics {
        int ends[2]{-1, -1};
        ~Diagnostics() { for (int fd : ends) if (fd >= 0) close(fd); }
    } diagnostics;
    const bool strict = mime == "application/pdf";
    if (strict && pipe(diagnostics.ends) != 0) return std::nullopt;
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
    posix_spawn_file_actions_t actions;
    if (posix_spawn_file_actions_init(&actions) != 0) {
        close(output[0]);
        close(output[1]);
        return std::nullopt;
    }
    if (posix_spawn_file_actions_adddup2(&actions, output[1], STDOUT_FILENO) != 0 ||
        posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0) != 0 ||
        (strict ? posix_spawn_file_actions_adddup2(&actions, diagnostics.ends[1], STDERR_FILENO)
                : posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0)) != 0 ||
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
    if (strict) {
        pollfd errors{diagnostics.ends[0], POLLIN, 0};
        if (poll(&errors, 1, 0) != 0) return std::nullopt;
    }
    return text;
}

} // namespace

std::optional<OcrResult> run_ocr(const std::vector<std::string>& command, unsigned timeout_ms,
                                unsigned max_output_bytes, std::string_view bytes,
                                std::string_view mime) {
    auto text = execute(command, timeout_ms, max_output_bytes, bytes, mime);
    if (!text || text->find('\0') != text->npos || (!text->empty() && !looks_utf8_text(*text)))
        return std::nullopt;
    if (command.back() == "tsv") return parse_tsv(*text);
    OcrResult result{std::move(*text), {}};
    // Plain stdout has no page record proving that recognition completed.
    if (result.no_text()) return std::nullopt;
    return result;
}

namespace {
// Each decoded payload is an independent policy input, even on a textless page.
std::optional<OcrResult> inspect_page(std::string_view bytes, std::string_view mime,
                                      unsigned timeout, Masking& masking,
                                      std::vector<std::string>& sensitive_boxes) {
    const auto& policy = masking.privacy;
    const auto& command = policy.ocr_command;
    if (std::find(command.begin(), command.end(), "--codes-v1") == command.end())
        return run_ocr(command, timeout, policy.ocr_max_output_bytes, bytes, mime);
    if (command.back() != "tsv") return std::nullopt;
    auto output = execute(command, timeout, policy.ocr_max_output_bytes, bytes, mime);
    if (!output || output->find('\0') != output->npos) return std::nullopt;
    std::string_view input(*output);
    struct Code { int x, y, w, h; std::string_view data; };
    std::vector<Code> codes;
    while (true) {
        auto row = take_line(input);
        if (row == "END") break;
        Code code{};
        std::size_t length = 0;
        if (codes.size() >= 4096 || !take_number(row, code.x) || !take_number(row, code.y) ||
            !take_number(row, code.w) || !take_number(row, code.h) || !take_number(row, length) ||
            !row.empty() || !length || length > input.size()) return std::nullopt;
        code.data = input.substr(0, length);
        if (!looks_utf8_text(code.data)) return std::nullopt;
        input.remove_prefix(length);
        codes.push_back(code);
    }
    if (!looks_utf8_text(input)) return std::nullopt;
    auto result = parse_tsv(input);
    if (!result) return std::nullopt;
    for (const auto& [x, y, w, h, data] : codes) {
        if (x < 0 || y < 0 || w <= 0 || h <= 0 || x > result->width - w || y > result->height - h)
            return std::nullopt;
        if (masking.has_detection(std::string(data)))
            sensitive_boxes.push_back(std::to_string(x) + ',' + std::to_string(y) + ',' +
                                      std::to_string(w) + ',' + std::to_string(h));
    }
    return result;
}
} // namespace

bool inspect_scan(std::string& bytes, std::string_view mime, bool& rewritten, Masking& masking) {
    const auto& policy = masking.privacy;
    std::vector<std::string> boxes;
    auto result = inspect_page(bytes, mime, policy.ocr_timeout_ms, masking, boxes);
    if (!result) return false;
    if (result->no_text() && boxes.empty()) return true;
    const auto spans = masking.media_detections(result->text);
    if (spans.empty() && boxes.empty()) return true;
    if ((!spans.empty() && result->words.empty()) || masking.shadow()) return false;

    // Only numeric geometry crosses argv. Decode and re-encode in a bounded child,
    // dropping metadata, thumbnails and the original compressed pixel stream.
    constexpr auto paint = R"py(
import sys
from PIL import Image, ImageDraw
path, width, height, *boxes = sys.argv[1:]
with Image.open(path, formats=['PNG', 'JPEG']) as src:
    if (src.size != (int(width), int(height)) or src.width * src.height > 20000000
            or getattr(src, 'n_frames', 1) != 1 or src.getexif().get(274, 1) != 1):
        sys.exit(1)
    image = src.convert('RGBA' if src.format == 'PNG' else 'RGB')
    image.info.clear()
    draw = ImageDraw.Draw(image)
    for box in boxes:
        x, y, w, h = map(int, box.split(','))
        draw.rectangle((x-2, y-2, x+w+1, y+h+1), fill='black')
    image.save(sys.stdout.buffer, src.format, quality=98, subsampling=0)
)py";
    std::vector<std::string> args{"/usr/bin/env", "python3", "-I", "-c", paint, "{input}",
                                  std::to_string(result->width), std::to_string(result->height)};
    args.insert(args.end(), boxes.begin(), boxes.end());
    std::size_t offset = 0, index = 0;
    for (const auto& span : spans) {
        if (span.start >= span.end || span.end > result->text.size()) return false;
        bool covered = false;
        while (index < result->words.size() && offset < span.end) {
            const auto& word = result->words[index];
            if (offset + word.text.size() > span.start) {
                covered = true;
                if (args.size() > 4096) return false;
                args.push_back(std::to_string(word.left) + ',' + std::to_string(word.top) + ',' +
                               std::to_string(word.width) + ',' + std::to_string(word.height));
            }
            if (offset + word.text.size() >= span.end) break;
            ++index;
            offset += word.text.size() + 1; // one space or newline in parse_tsv
        }
        if (!covered) return false;
    }
    auto output = execute(args, policy.ocr_timeout_ms, max_media_bytes, bytes, mime);
    if (!output || !has_raster_magic(*output) || *output == bytes) return false;
    bytes = std::move(*output);
    rewritten = true;
    return true;
}

bool inspect_embedded_image(std::string_view bytes, unsigned timeout, Masking& masking) {
    if (!timeout || !has_raster_magic(bytes)) return false;
    const auto mime = bytes.starts_with("\x89PNG") ? "image/png" :
        bytes.starts_with("\xff\xd8") ? "image/jpeg" :
        bytes.starts_with("GIF") ? "image/gif" :
        bytes.starts_with("RIFF") ? "image/webp" :
        bytes.starts_with("BM") ? "image/bmp" : "image/tiff";
    std::vector<std::string> boxes;
    const auto result = inspect_page(bytes, mime, timeout, masking, boxes);
    if (!result) return false;
    // Evaluate text even if a sensitive barcode already requires removal.
    return (result->no_text() || !masking.has_detection(result->text)) && boxes.empty();
}

bool inspect_pdf_pages(std::string_view bytes, Masking& masking) {
    const auto& policy = masking.privacy;
    const auto deadline = Clock::now() + std::chrono::milliseconds(policy.ocr_timeout_ms);
    const auto remaining = [&]() -> unsigned {
        const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - Clock::now());
        return ms.count() > 0 ? static_cast<unsigned>(ms.count()) : 0;
    };
    const auto info = execute({"/usr/bin/env", "pdfinfo", "{input}"}, remaining(), 65536, bytes,
                              "application/pdf");
    if (!info) return false;
    int pages = 0;
    std::string_view lines(*info);
    while (!lines.empty()) {
        auto line = take_line(lines);
        if (!line.starts_with("Pages:")) continue;
        line.remove_prefix(6);
        while (line.starts_with(' ')) line.remove_prefix(1);
        const auto end = line.data() + line.size();
        if (pages || std::from_chars(line.data(), end, pages).ptr != end || pages < 1 || pages > 32)
            return false;
    }
    if (!pages) return false;
    bool keep = true;
    for (int page = 1; page <= pages; ++page) {
        const auto number = std::to_string(page);
        auto png = execute({"/usr/bin/env", "pdftoppm", "-scale-to", "2400", "-singlefile", "-png",
                            "-f", number, "-l", number, "{input}"}, remaining(), max_media_bytes,
                           bytes, "application/pdf");
        if (!png || !png->starts_with("\x89PNG\r\n\x1a\n") || !png->ends_with("IEND\xae\x42\x60\x82"))
            return false;
        std::vector<std::string> boxes;
        auto result = inspect_page(*png, "image/png", remaining(), masking, boxes);
        if (!boxes.empty()) keep = false;
        if (!result || png->size() < 33) return false;
        if (policy.ocr_command.back() == "tsv") {
            const auto dimension = [&](int start) {
                unsigned value = 0;
                for (int i = start; i < start + 4; ++i)
                    value = value * 256 + static_cast<unsigned char>((*png)[i]);
                return value;
            };
            if (dimension(16) != static_cast<unsigned>(result->width) ||
                dimension(20) != static_cast<unsigned>(result->height)) return false;
        }
        // Continue after a removal because a later page may trigger a block.
        if (!result->no_text() && masking.has_detection(result->text)) keep = false;
    }
    return keep;
}

} // namespace camo::media::detail
