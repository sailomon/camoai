// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#pragma once
#include <chrono>
#include <cstdio>
#include <memory>
#include <mutex>
#include <syslog.h>

namespace camo {
struct Notifications {
    enum class Kind { blocked, detection };
    bool enabled = false;
    bool system_log = false;
    unsigned interval_seconds = 60;
    struct Limiter {
        using Clock = std::chrono::steady_clock;
        std::mutex mutex;
        Clock::time_point blocked{}, detector{};
        bool acquire(Kind kind, unsigned seconds, Clock::time_point now = Clock::now()) {
            std::lock_guard lock(mutex);
            auto& next = kind == Kind::blocked ? blocked : detector;
            if (now < next) return false;
            next = now + std::chrono::seconds(seconds);
            return true;
        }
    };

    Notifications() = default;
    explicit Notifications(std::shared_ptr<Limiter> shared) : limiter(std::move(shared)) {}
    Notifications(const Notifications&) = default;
    Notifications& operator=(const Notifications&) = default;
    Notifications(Notifications&& other) noexcept
        : enabled(other.enabled), system_log(other.system_log), interval_seconds(other.interval_seconds),
          limiter(other.limiter) {}
    Notifications& operator=(Notifications&& other) noexcept {
        enabled = other.enabled;
        system_log = other.system_log;
        interval_seconds = other.interval_seconds;
        limiter = other.limiter;
        return *this;
    }
    bool operator==(const Notifications& other) const {
        return enabled == other.enabled && system_log == other.system_log &&
               interval_seconds == other.interval_seconds;
    }

    static std::shared_ptr<Limiter> process_limiter() {
        static const auto shared = std::make_shared<Limiter>();
        return shared;
    }
    std::shared_ptr<Limiter> limiter = process_limiter();

    bool emit(Kind kind) const {
        if (!enabled || !limiter->acquire(kind, interval_seconds)) return false;
        const char* message = kind == Kind::blocked ? "CamoAI: request blocked by policy" : "CamoAI: local detector failed";
        if (system_log) syslog(LOG_WARNING,"%s",message);
        else std::fprintf(stderr,"%s\n",message);
        return true;
    }
};
}
