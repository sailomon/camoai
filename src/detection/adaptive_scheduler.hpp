// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include "detection/adaptive_weights.hpp"
#include "masking/masking.hpp"

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace camo {

struct AdaptiveDetector {
    std::string id;
    Pattern pattern;
};

struct AdaptiveShardLayout {
    std::string key;
    PatternAction action = PatternAction::mask;
    std::vector<std::string> detectors;
};

struct AdaptiveOptions {
    double hysteresis = 0.12;
    std::size_t cooldown_ticks = 3;
    std::size_t rebalance_interval = 48;
};

// Owns immutable Patterns snapshots for adaptive scheduling. Runtime timing
// samples live in AdaptiveWeights, separate from the static LPT cost table.
class AdaptiveScheduler : public std::enable_shared_from_this<AdaptiveScheduler> {
public:
    AdaptiveScheduler(std::vector<AdaptiveDetector> detectors,
                      std::vector<AdaptiveShardLayout> layout,
                      std::shared_ptr<AdaptiveWeights> weights = {},
                      AdaptiveOptions options = {},
                      std::shared_ptr<const std::vector<std::string>> groups = {});

    // Atomically loads the current immutable snapshot.
    std::shared_ptr<const Patterns> load() const;
    // Copies the current snapshot and attaches this scheduler to top-level
    // patterns so direct Masking construction can discover it.
    Patterns export_patterns();

    void record_samples(std::span<const DetectorSample> samples);
    void record_shard(std::string_view key, std::chrono::nanoseconds duration);
    bool maybe_rebalance(bool force = false);

    std::shared_ptr<AdaptiveWeights> weights() const { return weights_; }
    std::vector<AdaptiveShardLayout> shard_layout() const;
    std::optional<std::size_t> shard_of(std::string_view detector) const;
    std::uint64_t generation() const;
    std::size_t moves_committed() const;
    std::size_t pending_sample_count() const {
        return pending_samples_.load(std::memory_order_relaxed);
    }

    double effective_detector_cost(std::string_view detector) const;
    double effective_shard_cost(const AdaptiveShard& shard) const;

private:
    struct State {
        std::vector<AdaptiveShardLayout> layout;
        std::shared_ptr<const Patterns> patterns;
        std::uint64_t generation = 0;
    };

    std::shared_ptr<State> current_state() const;
    std::shared_ptr<State> build_state(std::vector<AdaptiveShardLayout> layout,
                                       std::uint64_t generation) const;
    bool cooling_down(std::string_view detector) const;

    std::shared_ptr<AdaptiveWeights> weights_;
    AdaptiveOptions options_;
    std::shared_ptr<const std::vector<std::string>> groups_;
    std::unordered_map<std::string, AdaptiveDetector> detectors_;

    mutable std::mutex state_mutex_;
    std::shared_ptr<State> state_;

    mutable std::mutex rebalance_mutex_;
    std::uint64_t tick_ = 0;
    std::unordered_map<std::string, std::uint64_t> cooldown_until_;
    std::unordered_map<std::string, std::uint64_t> move_history_;
    std::size_t moves_committed_ = 0;
    std::atomic<std::size_t> pending_samples_{0};
};

} // namespace camo
