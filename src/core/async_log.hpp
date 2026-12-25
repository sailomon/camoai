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
        auto verify = [](int fd, struct stat& info) {
            return ::fstat(fd, &info) == 0 && S_ISREG(info.st_mode) && info.st_nlink == 1 &&
                   (info.st_mode & 0777) == 0600;
        };
        int fd = open_log();
        if (fd < 0) return false;
        struct stat info{};
        if (!verify(fd, info)) {
            ::close(fd);
            return false;
        }
        if (info.st_size + line.size() > settings.log_bytes) {
            ::close(fd);
            const auto backup = path + ".rotating";
            const auto oldest = path + "." + std::to_string(settings.log_retention);
            bool had_oldest = false;
            if (settings.log_retention) {
                if (::rename(oldest.c_str(), backup.c_str()) == 0) had_oldest = true;
                else if (errno != ENOENT) return false;
            }
            struct Moved { std::string from, to; };
            std::deque<Moved> done;
            auto undo = [&] {
                for (auto it = done.rbegin(); it != done.rend(); ++it)
                    ::rename(it->to.c_str(), it->from.c_str());
                if (had_oldest) ::rename(backup.c_str(), oldest.c_str());
            };
            for (unsigned i = settings.log_retention; i; --i) {
                auto from = i == 1 ? path : path + "." + std::to_string(i-1);
                auto to = path + "." + std::to_string(i);
                if (::rename(from.c_str(), to.c_str()) == 0) done.push_back({from, to});
                else if (errno != ENOENT) { undo(); return false; }
            }
            fd = ::open(path.c_str(), O_WRONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW | O_CREAT | O_EXCL, 0600);
            if (fd < 0) { undo(); return false; }
            struct stat created{};
            auto discard_created = [&] {
                ::close(fd);
                struct stat at_path{};
                if (::lstat(path.c_str(), &at_path) == 0 && at_path.st_dev == created.st_dev && at_path.st_ino == created.st_ino)
                    ::unlink(path.c_str());
                fd = -1;
                undo();
            };
            if (verify(fd, created)) {
                if (had_oldest && ::unlink(backup.c_str()) != 0) { discard_created(); return false; }
            } else { discard_created(); return false; }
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
