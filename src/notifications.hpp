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

    bool emit(Kind kind) const {
        if (!enabled) return false;
        using Clock = std::chrono::steady_clock;
        static std::mutex mutex;
        static Clock::time_point blocked{}, detector{};
        auto& next = kind == Kind::blocked ? blocked : detector;
        {
            std::lock_guard lock(mutex);
            auto now = Clock::now();
            if (now < next) return false;
            next = now + std::chrono::seconds(interval_seconds);
        }
        const char* message = kind == Kind::blocked ? "CamoAI: request blocked by policy" : "CamoAI: local detector failed";
        if (system_log) syslog(LOG_WARNING,"%s",message);
        else std::fprintf(stderr,"%s\n",message);
        return true;
    }
};
}
