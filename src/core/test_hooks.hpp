// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <functional>
#include <string_view>

namespace camo::detail {

enum class TestHook { observation_submit_build, secret_source_refresh, literal_matcher_build };

#ifdef CAMOAI_TEST_HOOKS
using SyslogSink = std::function<void(int priority, std::string_view message)>;
void set_test_hook(TestHook point, std::function<void()> hook);
void run_test_hook(TestHook point);
void set_syslog_sink(SyslogSink sink);
bool route_syslog(int priority, std::string_view message);
#else
inline void run_test_hook(TestHook) {}
inline bool route_syslog(int, std::string_view) { return false; }
#endif

} // namespace camo::detail
