// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <chrono>
#include <cstddef>
#include <memory>
#include <mutex>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>

namespace camo {

struct DetectorSample {
    std::string_view detector;
    std::chrono::nanoseconds duration{};
};

// Runtime timing model kept separate from the static LPT cost table.
// Per-detector EMAs drive adaptive shard balancing; per-shard/task EMAs are
// tracked independently so they can be observed without mutating static costs.
class AdaptiveWeights {
public:
    // Cold start: fall back to static LPT weights until this many samples.
    static constexpr std::size_t default_min_samples = 3;
    static constexpr double default_alpha = 0.25;
    // A single slow/fast sample may move the EMA by at most this factor.
    static constexpr double default_clamp_factor = 4.0;

    explicit AdaptiveWeights(std::size_t min_samples = default_min_samples,
                             double alpha = default_alpha,
                             double clamp_factor = default_clamp_factor);

    void record(std::string_view detector, std::chrono::nanoseconds duration);
    void record_ns(std::string_view detector, double nanoseconds);
    void record_samples(std::span<const DetectorSample> samples);
    void record_shard(std::string_view shard, std::chrono::nanoseconds duration);
    void record_shard_ns(std::string_view shard, double nanoseconds);

    // Static fallback until the detector has enough samples.
    double effective_weight(std::string_view detector, double static_weight) const;
    bool ready(std::string_view detector) const;
    std::size_t sample_count(std::string_view detector) const;
    double detector_ema(std::string_view detector) const;
    double shard_ema(std::string_view shard) const;
    std::size_t total_samples() const;

    // Deterministic seed for tests and controlled warm starts.
    void inject_weight(std::string_view detector, double weight,
                       std::size_t samples = default_min_samples);
    void reset();
    // Drop state for detectors/shards no longer present after a reload.
    void prune_unknown(const std::unordered_set<std::string>& detectors,
                       const std::unordered_set<std::string>& shards);
    // Independent copy for transactional reloads (pruning only affects the candidate).
    std::shared_ptr<AdaptiveWeights> clone() const;

private:
    struct Stats {
        std::size_t samples = 0;
        double ema = 0.0;
    };
    struct StringHash {
        using is_transparent = void;
        std::size_t operator()(std::string_view value) const noexcept {
            return std::hash<std::string_view>{}(value);
        }
    };
    using Table = std::unordered_map<std::string, Stats, StringHash, std::equal_to<>>;

    static void update(Stats& stats, double nanoseconds, double alpha, double clamp_factor);
    Table::const_iterator find(const Table& table, std::string_view key) const;

    mutable std::mutex mutex_;
    std::size_t min_samples_;
    double alpha_;
    double clamp_factor_;
    Table detectors_;
    Table shards_;
};

} // namespace camo
