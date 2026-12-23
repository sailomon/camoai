// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#pragma once
#include "app/config.hpp"
#include <atomic>
#include <condition_variable>
#include <deque>
#include <filesystem>
#include <functional>
#include <mutex>
#include <thread>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <nlohmann/json.hpp>

namespace camo {
class AsyncLog {
    const ManagementSettings settings;
    const std::function<bool(std::string_view)> console;
    mutable std::mutex mutex;
    std::condition_variable ready;
    std::deque<std::string> pending;
    bool closing = false;
    std::thread worker;

    static bool write_all(int fd, std::string_view line) {
        while (!line.empty()) {
            auto n = ::write(fd, line.data(), line.size());
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) return false;
            line.remove_prefix(n);
        }
        return true;
    }
    bool append(std::string_view line) {
        const auto& path = settings.log_file;
        if (line.size() > settings.log_bytes) return false;
        auto open_log = [&] { return ::open(path.c_str(), O_WRONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW | O_APPEND | O_CREAT, 0600); };
        int fd = open_log();
        if (fd < 0) return false;
        struct stat info{};
        if (::fstat(fd, &info) || !S_ISREG(info.st_mode) || info.st_nlink != 1 || (info.st_mode & 0077)) {
            ::close(fd);
            return false;
        }
        if (info.st_size + line.size() > settings.log_bytes) {
            ::close(fd);
            for (unsigned i = settings.log_retention; i; --i) {
                auto from = i == 1 ? path : path + "." + std::to_string(i-1);
                auto to = path + "." + std::to_string(i);
                if (::rename(from.c_str(), to.c_str()) && errno != ENOENT) return false;
            }
            fd = ::open(path.c_str(), O_WRONLY | O_CLOEXEC | O_CREAT | O_EXCL, 0600);
            if (fd < 0) return false;
        }
        bool ok = write_all(fd, line);
        return ::close(fd) == 0 && ok;
    }
    void run() {
        for (;;) {
            std::unique_lock lock(mutex);
            ready.wait(lock, [&]{ return closing || !pending.empty(); });
            if (pending.empty()) return;
            auto line = std::move(pending.front());
            pending.pop_front();
            lock.unlock();
            try {
                bool ok = !settings.log_console || console(line);
                if (!settings.log_file.empty()) ok = append(line) && ok;
                if (!ok) ++errors;
            } catch (...) { ++errors; }
        }
    }
public:
    std::atomic_uint64_t dropped{}, errors{};
    explicit AsyncLog(const ManagementSettings& options)
        : AsyncLog(options, [](std::string_view line){ return write_all(STDERR_FILENO,line); }) {}
    AsyncLog(const ManagementSettings& options, std::function<bool(std::string_view)> sink)
        : settings(options), console(std::move(sink)) {
        if (options.log_console || !options.log_file.empty()) worker = std::thread([this]{ run(); });
    }
    void close() {
        std::thread current;
        {
            std::lock_guard lock(mutex);
            closing = true;
            current = std::move(worker);
        }
        ready.notify_one();
        if (current.joinable()) current.join();
    }
    ~AsyncLog() { close(); }
    bool enabled() const {
        std::lock_guard lock(mutex);
        return worker.joinable();
    }
    void submit(const nlohmann::json& metadata) noexcept {
        try {
            std::lock_guard lock(mutex);
            if (closing || pending.size() >= settings.log_queue) { ++dropped; return; }
            auto line = metadata.dump() + '\n';
            if (!settings.log_file.empty() && line.size() > settings.log_bytes) { ++errors; return; }
            pending.push_back(std::move(line));
            ready.notify_one();
        } catch (...) { ++dropped; }
    }
};
}
