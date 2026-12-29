// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "core/test_hooks.hpp"

#ifdef CAMOAI_TEST_HOOKS
#include <array>
#include <cstddef>
#include <mutex>
#include <utility>

namespace camo::detail {
namespace {
constexpr std::size_t hook_count = 3;
std::mutex hook_mutex;
std::array<std::function<void()>, hook_count> hooks;
std::mutex syslog_mutex;
SyslogSink syslog_sink;

std::size_t hook_index(TestHook point) { return static_cast<std::size_t>(point); }
} // namespace

void set_test_hook(TestHook point, std::function<void()> hook) {
    std::lock_guard lock(hook_mutex);
    hooks[hook_index(point)] = std::move(hook);
}

void run_test_hook(TestHook point) {
    std::function<void()> hook;
    {
        std::lock_guard lock(hook_mutex);
        hook = hooks[hook_index(point)];
    }
    if (hook) hook();
}

void set_syslog_sink(SyslogSink sink) {
    std::lock_guard lock(syslog_mutex);
    syslog_sink = std::move(sink);
}

bool route_syslog(int priority, std::string_view message) {
    SyslogSink sink;
    {
        std::lock_guard lock(syslog_mutex);
        if (!syslog_sink) return false;
        sink = syslog_sink;
    }
    sink(priority, message);
    return true;
}
} // namespace camo::detail
#endif
