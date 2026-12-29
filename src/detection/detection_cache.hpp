// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include "ner/ner.hpp"
#include "core/pseudonyms.hpp"

#include <atomic>
#include <chrono>
#include <functional>
#include <memory>
#include <mutex>
#include <string>

namespace camo {

using Detections = std::vector<Detection>;

class DetectionCache {
public:
    using Clock = std::chrono::steady_clock;
    using Compute = std::function<Detections()>;
    explicit DetectionCache(const camo::Json& options,
                            std::function<Clock::time_point()> now = Clock::now,
                            std::function<void()> on_wait = {});
    ~DetectionCache();
    Detections detect(std::string_view text, bool ner, const Compute& compute,
                      DetectionCounts* counts = nullptr, bool bypass_minimum = false);
    // Stops cache lookups/storage and wakes waiters on in-flight computations.
    // Computations already running finish for their caller but are not retained.
    void shutdown();
    std::string metrics() const;

private:
    struct Shard;
    std::vector<std::unique_ptr<Shard>> shards_;
    std::function<Clock::time_point()> now_;
    mutable std::mutex now_mutex_;
    std::function<void()> on_wait_;
    Clock::time_point now() const {
        std::lock_guard lock(now_mutex_);
        return now_();
    }
    PseudonymKey regex_key_{};
    PseudonymKey ner_key_{};
    std::chrono::seconds ttl_;
    std::size_t min_bytes_;
    bool regex_;
    bool ner_;
    bool negative_;
    bool single_flight_;
    std::atomic_bool stopping_{false};
    std::atomic_size_t hits_{0}, misses_{0}, waits_{0}, evictions_{0};
};

} // namespace camo
