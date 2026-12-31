// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "masking/media_internal.hpp"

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
            if (page <= current_page || left || top || block || paragraph || line || index)
                return std::nullopt;
            current_page = page;
            page_width = width;
            page_height = height;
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

} // namespace

std::optional<OcrResult> run_ocr(const std::vector<std::string>& command, unsigned timeout_ms,
                                   unsigned max_output_bytes, std::string_view bytes,
                                   std::string_view mime) {
    if (command.empty()) return std::nullopt;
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
    if (command.back() == "tsv") return parse_tsv(text);
    return OcrResult{std::move(text), {}};
}

} // namespace camo::media::detail
