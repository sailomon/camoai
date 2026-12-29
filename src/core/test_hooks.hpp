// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <functional>

namespace camo::detail {

enum class TestHook { observation_submit_build, secret_source_refresh, literal_matcher_build };

#ifdef CAMOAI_TEST_HOOKS
void set_test_hook(TestHook point, std::function<void()> hook);
void run_test_hook(TestHook point);
#else
inline void run_test_hook(TestHook) {}
#endif

} // namespace camo::detail
