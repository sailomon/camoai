// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#pragma once
#include <chrono>
#include <cstdio>
#include <mutex>
#include <syslog.h>

namespace camo {
struct Notifications {
    enum class Kind { blocked, detection };
    bool enabled = false;
    bool system_log = false;
    unsigned interval_seconds = 60;
    bool operator==(const Notifications&) const = default;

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

    bool emit(Kind kind) const {
        static Limiter limiter;
        if (!enabled || !limiter.acquire(kind, interval_seconds)) return false;
        const char* message = kind == Kind::blocked ? "CamoAI: request blocked by policy" : "CamoAI: local detector failed";
        if (system_log) syslog(LOG_WARNING,"%s",message);
        else std::fprintf(stderr,"%s\n",message);
        return true;
    }
};
}
