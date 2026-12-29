// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "detection/adaptive_weights.hpp"

#include <algorithm>
#include <cmath>
#include <stdexcept>

namespace camo {

AdaptiveWeights::AdaptiveWeights(std::size_t min_samples, double alpha, double clamp_factor)
    : min_samples_(std::max<std::size_t>(1, min_samples)),
      alpha_(alpha),
      clamp_factor_(clamp_factor) {
    if (!std::isfinite(alpha_) || !(alpha_ > 0.0 && alpha_ <= 1.0) ||
        !std::isfinite(clamp_factor_) || !(clamp_factor_ >= 1.0))
        throw std::invalid_argument("Invalid adaptive weight parameters");
}

void AdaptiveWeights::update(Stats& stats, double nanoseconds, double alpha, double clamp_factor) {
    if (!std::isfinite(nanoseconds)) return;
    double sample = std::max(nanoseconds, 1.0);
    if (stats.samples != 0 && stats.ema > 0.0) {
        // Clamp spikes relative to the current EMA so one slow request cannot
        // dominate the weight used for scheduling.
        const double lower = stats.ema / clamp_factor;
        const double upper = stats.ema * clamp_factor;
        sample = std::clamp(sample, lower, upper);
    }
    if (stats.samples == 0) stats.ema = sample;
    else stats.ema += alpha * (sample - stats.ema);
    ++stats.samples;
}

void AdaptiveWeights::record_ns(std::string_view detector, double nanoseconds) {
    if (detector.empty()) return;
    std::lock_guard lock(mutex_);
    update(detectors_[std::string(detector)], nanoseconds, alpha_, clamp_factor_);
}

void AdaptiveWeights::record(std::string_view detector, std::chrono::nanoseconds duration) {
    record_ns(detector, static_cast<double>(duration.count()));
}

void AdaptiveWeights::record_samples(std::span<const DetectorSample> samples) {
    if (samples.empty()) return;
    std::lock_guard lock(mutex_);
    for (const auto& sample : samples) {
        if (sample.detector.empty()) continue;
        update(detectors_[std::string(sample.detector)],
               static_cast<double>(sample.duration.count()), alpha_, clamp_factor_);
    }
}

void AdaptiveWeights::record_shard_ns(std::string_view shard, double nanoseconds) {
    if (shard.empty()) return;
    std::lock_guard lock(mutex_);
    update(shards_[std::string(shard)], nanoseconds, alpha_, clamp_factor_);
}

void AdaptiveWeights::record_shard(std::string_view shard, std::chrono::nanoseconds duration) {
    record_shard_ns(shard, static_cast<double>(duration.count()));
}

AdaptiveWeights::Table::const_iterator AdaptiveWeights::find(const Table& table,
                                                              std::string_view key) const {
    return table.find(key);
}

double AdaptiveWeights::effective_weight(std::string_view detector, double static_weight) const {
    const double fallback = std::isfinite(static_weight) ? std::max(static_weight, 0.0) : 0.0;
    std::lock_guard lock(mutex_);
    const auto found = find(detectors_, detector);
    if (found == detectors_.end() || found->second.samples < min_samples_)
        return fallback;
    if (!std::isfinite(found->second.ema)) return fallback;
    return std::max(found->second.ema, 1.0);
}

bool AdaptiveWeights::ready(std::string_view detector) const {
    std::lock_guard lock(mutex_);
    const auto found = find(detectors_, detector);
    return found != detectors_.end() && found->second.samples >= min_samples_;
}

std::size_t AdaptiveWeights::sample_count(std::string_view detector) const {
    std::lock_guard lock(mutex_);
    const auto found = find(detectors_, detector);
    return found == detectors_.end() ? 0 : found->second.samples;
}

double AdaptiveWeights::detector_ema(std::string_view detector) const {
    std::lock_guard lock(mutex_);
    const auto found = find(detectors_, detector);
    return found == detectors_.end() ? 0.0 : found->second.ema;
}

double AdaptiveWeights::shard_ema(std::string_view shard) const {
    std::lock_guard lock(mutex_);
    const auto found = find(shards_, shard);
    return found == shards_.end() ? 0.0 : found->second.ema;
}

std::size_t AdaptiveWeights::total_samples() const {
    std::lock_guard lock(mutex_);
    std::size_t total = 0;
    for (const auto& [id, stats] : detectors_) {
        (void)id;
        total += stats.samples;
    }
    return total;
}

void AdaptiveWeights::inject_weight(std::string_view detector, double weight, std::size_t samples) {
    if (detector.empty()) return;
    if (!std::isfinite(weight) || weight < 0.0)
        throw std::invalid_argument("Invalid adaptive weight");
    std::lock_guard lock(mutex_);
    auto& stats = detectors_[std::string(detector)];
    stats.samples = std::max(samples, min_samples_);
    stats.ema = weight;
}

void AdaptiveWeights::reset() {
    std::lock_guard lock(mutex_);
    detectors_.clear();
    shards_.clear();
}

void AdaptiveWeights::prune_unknown(const std::unordered_set<std::string>& detectors,
                                    const std::unordered_set<std::string>& shards) {
    std::lock_guard lock(mutex_);
    std::erase_if(detectors_, [&](const auto& entry) {
        return !detectors.contains(entry.first);
    });
    std::erase_if(shards_, [&](const auto& entry) {
        return !shards.contains(entry.first);
    });
}

std::shared_ptr<AdaptiveWeights> AdaptiveWeights::clone() const {
    auto copy = std::make_shared<AdaptiveWeights>(min_samples_, alpha_, clamp_factor_);
    std::lock_guard lock(mutex_);
    copy->detectors_ = detectors_;
    copy->shards_ = shards_;
    return copy;
}

} // namespace camo
