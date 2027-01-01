// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <arpa/inet.h>
#include <array>
#include <chrono>
#include <condition_variable>
#include <fcntl.h>
#include <mutex>
#include <optional>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <string>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

namespace camo::media::detail {
class OcrPool {
    using Time = std::chrono::steady_clock;
    struct Worker {
        bool busy = false;
        int fd = -1;
        pid_t pid = -1;
        uint32_t serial = 0;
        std::vector<std::string> key, environment;
        Time::time_point last_used{};
        ~Worker() { reset(); }
        void reset() {
            if (fd >= 0) close(fd);
            fd = -1;
            if (pid > 0) {
                kill(pid, SIGKILL);
                while (waitpid(pid, nullptr, 0) < 0 && errno == EINTR) {}
                pid = -1;
            }
        }
        bool start(const std::vector<std::string>& command, char** env) {
            reset();
            key = command;
            auto args = command;
            std::vector<char*> argv;
            for (auto& arg : args) {
                if (arg == "{input}") arg = "@pool-v1";
                argv.push_back(arg.data());
            }
            argv.push_back(nullptr);
            int pair[2];
            int type = SOCK_STREAM;
#ifdef SOCK_CLOEXEC
            type |= SOCK_CLOEXEC;
#endif
            if (socketpair(AF_UNIX, type, 0, pair)) return false;
            fd = pair[0];
            struct Peer { int value; ~Peer() { close(value); } } peer{pair[1]};
            if (fcntl(fd, F_SETFD, FD_CLOEXEC) || fcntl(peer.value, F_SETFD, FD_CLOEXEC)) return false;
            posix_spawn_file_actions_t actions;
            if (posix_spawn_file_actions_init(&actions)) return false;
            posix_spawnattr_t attr;
            if (posix_spawnattr_init(&attr)) {
                posix_spawn_file_actions_destroy(&actions);
                return false;
            }
            pid_t child = -1;
            bool ok = !posix_spawn_file_actions_adddup2(&actions, peer.value, STDIN_FILENO) &&
                      !posix_spawn_file_actions_adddup2(&actions, peer.value, STDOUT_FILENO) &&
                      !posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0);
#ifdef __APPLE__
            ok = ok && !posix_spawnattr_setflags(&attr, POSIX_SPAWN_CLOEXEC_DEFAULT);
#elif defined(__GLIBC__) && defined(__USE_GNU)
#if __GLIBC_PREREQ(2, 34)
            ok = ok && !posix_spawn_file_actions_addclosefrom_np(&actions, 3);
#endif
#endif
            ok = ok && !posix_spawn(&child, argv[0], &actions, &attr, argv.data(), env);
            posix_spawnattr_destroy(&attr);
            posix_spawn_file_actions_destroy(&actions);
            if (ok) pid = child;
            return ok;
        }
        bool transfer(void* data, size_t size, bool writing, Time::time_point deadline) {
            auto* p = static_cast<char*>(data);
            while (size) {
                auto ms = std::chrono::ceil<std::chrono::milliseconds>(deadline - Time::now()).count();
                if (ms <= 0) return false;
                pollfd event{fd, static_cast<short>(writing ? POLLOUT : POLLIN), 0};
                int ready = poll(&event, 1, static_cast<int>(ms));
                if (ready < 0 && errno == EINTR) continue;
                if (ready <= 0) return false;
                auto n = writing ? send(fd, p, size, MSG_DONTWAIT | MSG_NOSIGNAL) : recv(fd, p, size, MSG_DONTWAIT);
                if (n < 0 && (errno == EINTR || errno == EAGAIN)) continue;
                if (n <= 0) return false;
                p += n;
                size -= static_cast<size_t>(n);
            }
            return true;
        }
    };
    std::array<Worker, 2> workers{};
    std::mutex mutex;
    std::condition_variable available;
public:
    std::optional<std::string> run(const std::vector<std::string>& command, char** env,
                                   unsigned timeout, unsigned limit, std::string_view input) {
        auto deadline = Time::now() + std::chrono::milliseconds(timeout);
        if (command.empty() || !timeout || !limit || input.empty() || input.size() > UINT32_MAX)
            return std::nullopt;
        std::vector<std::string> environment;
        for (auto item = env; item && *item; ++item) environment.emplace_back(*item);
        const auto matches = [&](const Worker& w) {
            return w.fd >= 0 && w.key == command && w.environment == environment;
        };
        Worker* slot = nullptr;
        std::unique_lock lock(mutex);
        if (!available.wait_until(lock, deadline, [&] {
            for (auto& w : workers) if (!w.busy) {
                if (matches(w)) {
                    slot = &w;
                    break;
                }
                if (!slot || w.fd < 0 || (slot->fd >= 0 && w.last_used < slot->last_used))
                    slot = &w;
            }
            return slot != nullptr;
        })) return std::nullopt;
        // wait_until may find a free worker while reacquiring the lock after timeout.
        if (Time::now() >= deadline) {
            available.notify_one();
            return std::nullopt;
        }
        auto& w = *slot;
        w.busy = true;
        lock.unlock();
        struct Lease {
            OcrPool& pool;
            Worker& worker;
            bool success = false;
            ~Lease() {
                if (!success) worker.reset();
                std::lock_guard guard(pool.mutex);
                worker.busy = false;
                pool.available.notify_one();
            }
        } lease{*this, w};
        pollfd event{w.fd, POLLIN, 0};
        if (!matches(w) || poll(&event, 1, 0) != 0) {
            if (!w.start(command, env)) return std::nullopt;
            w.environment = std::move(environment);
        }
        uint32_t frame[]{htonl(++w.serial), htonl(static_cast<uint32_t>(input.size()))};
        if (!w.transfer(frame, sizeof frame, true, deadline) ||
            !w.transfer(const_cast<char*>(input.data()), input.size(), true, deadline) ||
            !w.transfer(frame, sizeof frame, false, deadline) || ntohl(frame[0]) != w.serial ||
            !ntohl(frame[1]) || ntohl(frame[1]) > limit) return std::nullopt;
        std::string output(ntohl(frame[1]), '\0');
        if (!w.transfer(output.data(), output.size(), false, deadline)) return std::nullopt;
        w.last_used = Time::now();
        if (w.last_used >= deadline) return std::nullopt;
        lease.success = true;
        return output;
    }
};
} // namespace camo::media::detail
