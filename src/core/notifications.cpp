// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "core/notifications.hpp"
#include "core/test_hooks.hpp"

#include <cstdio>
#include <syslog.h>

namespace camo {

bool Notifications::emit(Kind kind) const {
    if (!enabled || !limiter->acquire(kind, interval_seconds)) return false;
    const char* message = kind == Kind::blocked ? "CamoAI: request blocked by policy" : "CamoAI: local detector failed";
    if (system_log) {
        if (!detail::route_syslog(LOG_WARNING, message)) syslog(LOG_WARNING, "%s", message);
    } else {
        std::fprintf(stderr, "%s\n", message);
    }
    return true;
}

} // namespace camo
