// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#pragma once
#include "masking/masking.hpp"
#include <chrono>
#include <functional>
#include "core/notifications.hpp"
#include <nlohmann/json.hpp>

namespace camo {
class Observation {
    struct State;
    std::unique_ptr<State> state;
public:
    using Json = nlohmann::json;
    using Clock = std::chrono::steady_clock;
    explicit Observation(Json settings);
    Observation(Json settings, std::function<Clock::time_point()> clock);
    ~Observation();
    void configure_notifications(Notifications settings);
    void submit(std::string_view payload, const std::string& provider, std::string_view application,
                const std::string& project, std::string_view outcome,
                std::string_view model = {}, std::string_view effort = {}) noexcept;
    Json summary();
    std::string metrics();
    Json page(std::string_view query, bool stream = false);
    Json detail(std::string_view id, bool dismiss);
    void clear();
    Json recommendations();
};
}
