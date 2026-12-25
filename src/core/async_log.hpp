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
        const auto backup = path + ".rotating";
        const auto failed = path + ".rotating.failed";
        const auto oldest = settings.log_retention
            ? path + "." + std::to_string(settings.log_retention)
            : path;
        auto rename_retry = [](const std::string& from, const std::string& to) {
            int rc;
            do { rc = ::rename(from.c_str(), to.c_str()); } while (rc != 0 && errno == EINTR);
            return rc == 0;
        };
        auto sync_dir = [&] {
            auto parent = std::filesystem::path(path).parent_path();
            if (parent.empty()) parent = ".";
            int dir_fd = ::open(parent.c_str(), O_RDONLY | O_CLOEXEC | O_DIRECTORY);
            if (dir_fd < 0) return false;
            bool ok = ::fsync(dir_fd) == 0;
            ::close(dir_fd);
            return ok;
        };
        auto fill_gap = [&] {
            if (!settings.log_retention) return true;
            struct stat active{};
            if (::lstat(path.c_str(), &active) != 0) return errno == ENOENT;
            unsigned missing = 0;
            unsigned gaps = 0;
            for (unsigned i = 1; i < settings.log_retention; ++i) {
                struct stat part{};
                auto part_path = path + "." + std::to_string(i);
                if (::lstat(part_path.c_str(), &part) == 0) continue;
                if (errno != ENOENT) return false;
                missing = i;
                ++gaps;
            }
            if (gaps == 1) {
                for (unsigned i = missing; i; --i) {
                    auto from = i == 1 ? path : path + "." + std::to_string(i - 1);
                    auto to = path + "." + std::to_string(i);
                    if (!rename_retry(from, to) && errno != ENOENT) return false;
                }
            }
            return true;
        };
        bool recovered = false;
        struct stat stale{};
        if (::lstat(backup.c_str(), &stale) == 0) {
            struct stat old{};
            if (::lstat(oldest.c_str(), &old) != 0) {
                if (errno != ENOENT) return false;
                if (!rename_retry(backup, oldest)) return false;
            } else {
                if (!fill_gap()) return false;
                if (::unlink(backup.c_str()) != 0) return false;
            }
            recovered = true;
        } else if (errno != ENOENT) {
            return false;
        }
        struct stat incomplete{};
        if (::lstat(failed.c_str(), &incomplete) == 0) {
            if (!fill_gap()) return false;
            if (::unlink(failed.c_str()) != 0) return false;
            recovered = true;
        } else if (errno != ENOENT) {
            return false;
        }
        if (recovered && !sync_dir()) return false;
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
            if (!settings.log_retention) {
                fd = ::open(path.c_str(), O_WRONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW | O_CREAT, 0600);
                if (fd < 0) return false;
                struct stat truncated{};
                if (!verify(fd, truncated)) { ::close(fd); return false; }
                if (::ftruncate(fd, 0) != 0 || !verify(fd, truncated)) { ::close(fd); return false; }
            } else {
                bool had_oldest = false;
                if (rename_retry(oldest, backup)) had_oldest = true;
                else if (errno != ENOENT) return false;
                struct Moved { std::string from, to; };
                std::deque<Moved> done;
                auto mark_incomplete = [&] {
                    int marker = ::open(failed.c_str(),
                        O_WRONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW | O_CREAT, 0600);
                    if (marker >= 0) ::close(marker);
                };
                auto rollback = [&] {
                    for (auto it = done.rbegin(); it != done.rend(); ++it)
                        if (!rename_retry(it->to, it->from)) {
                            mark_incomplete();
                            return;
                        }
                    if (had_oldest) {
                        struct stat at_oldest{};
                        if (::lstat(oldest.c_str(), &at_oldest) == 0 || errno != ENOENT) {
                            mark_incomplete();
                            return;
                        }
                        if (!rename_retry(backup, oldest)) {
                            mark_incomplete();
                            return;
                        }
                    }
                };
                for (unsigned i = settings.log_retention; i; --i) {
                    auto from = i == 1 ? path : path + "." + std::to_string(i-1);
                    auto to = path + "." + std::to_string(i);
                    if (rename_retry(from, to)) done.push_back({from, to});
                    else if (errno != ENOENT) { rollback(); return false; }
                }
                fd = ::open(path.c_str(), O_WRONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW | O_CREAT | O_EXCL, 0600);
                if (fd < 0) { rollback(); return false; }
                struct stat created{};
                auto discard_created = [&] {
                    ::close(fd);
                    struct stat at_path{};
                    if (::lstat(path.c_str(), &at_path) == 0 && at_path.st_dev == created.st_dev && at_path.st_ino == created.st_ino)
                        ::unlink(path.c_str());
                    fd = -1;
                    rollback();
                };
                if (!verify(fd, created)) { discard_created(); return false; }
                if (!sync_dir()) { discard_created(); return false; }
                if (had_oldest) {
                    if (::unlink(backup.c_str()) != 0) { discard_created(); return false; }
                    if (!sync_dir()) { ::close(fd); fd = -1; return false; }
                }
            }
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
