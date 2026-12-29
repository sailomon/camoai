// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "detection/adaptive_scheduler.hpp"

#include <algorithm>
#include <cmath>
#include <limits>
#include <stdexcept>
#include <unordered_set>
#include <utility>

namespace camo {

namespace {
constexpr double kEpsilon = 1e-9;

bool better_candidate(double predicted_max, double predicted_imbalance,
                      const std::string& detector, std::size_t destination,
                      double best_max, double best_imbalance,
                      const std::string& best_detector, std::size_t best_destination) {
    if (predicted_max < best_max - kEpsilon) return true;
    if (std::abs(predicted_max - best_max) > kEpsilon) return false;
    if (predicted_imbalance < best_imbalance - kEpsilon) return true;
    if (std::abs(predicted_imbalance - best_imbalance) > kEpsilon) return false;
    if (detector != best_detector) return detector < best_detector;
    return destination < best_destination;
}
} // namespace

AdaptiveScheduler::AdaptiveScheduler(std::vector<AdaptiveDetector> detectors,
                                     std::vector<AdaptiveShardLayout> layout,
                                     std::shared_ptr<AdaptiveWeights> weights,
                                     AdaptiveOptions options,
                                     std::shared_ptr<const std::vector<std::string>> groups)
    : weights_(weights ? std::move(weights)
                       : std::make_shared<AdaptiveWeights>(AdaptiveWeights::default_min_samples)),
      options_(options),
      groups_(std::move(groups)) {
    if (layout.empty()) throw std::invalid_argument("Adaptive layout requires at least one shard");
    if (!(options_.hysteresis >= 0.0 && options_.hysteresis < 1.0))
        throw std::invalid_argument("Invalid adaptive hysteresis");
    for (auto& detector : detectors) {
        if (detector.id.empty()) throw std::invalid_argument("Adaptive detector requires an id");
        detector.pattern.detector_id = detector.id;
        auto [it, inserted] = detectors_.emplace(detector.id, std::move(detector));
        if (!inserted) throw std::invalid_argument("Duplicate adaptive detector id");
        (void)it;
    }
    std::unordered_set<std::string> shard_keys;
    std::unordered_set<std::string> assigned;
    for (const auto& shard : layout) {
        if (shard.key.empty())
            throw std::invalid_argument("Adaptive shard requires a key");
        if (!shard_keys.insert(shard.key).second)
            throw std::invalid_argument("Duplicate adaptive shard key");
        if (shard.detectors.empty())
            throw std::invalid_argument("Adaptive shard cannot be empty");
        for (const auto& id : shard.detectors) {
            auto found = detectors_.find(id);
            if (found == detectors_.end())
                throw std::invalid_argument("Unknown detector in adaptive layout");
            if (found->second.pattern.action != shard.action)
                throw std::invalid_argument("Adaptive shard mixes detector actions");
            if (!assigned.insert(id).second)
                throw std::invalid_argument("Adaptive detector appears in more than one shard");
        }
    }
    if (assigned.size() != detectors_.size())
        throw std::invalid_argument("Adaptive detector is not assigned to a shard");
    state_ = build_state(std::move(layout), 1);
}

std::shared_ptr<AdaptiveScheduler::State> AdaptiveScheduler::build_state(
    std::vector<AdaptiveShardLayout> layout, std::uint64_t generation) const {
    auto patterns = std::make_shared<Patterns>();
    patterns->reserve(layout.size());
    for (const auto& shard_layout : layout) {
        auto shard = std::make_shared<AdaptiveShard>();
        shard->action = shard_layout.action;
        shard->key = shard_layout.key;
        Pattern wrapper;
        wrapper.action = shard_layout.action;
        wrapper.groups = groups_;
        wrapper.estimated_cost = 0;
        wrapper.builtin_count = 0;
        wrapper.adaptive_shard = shard;
        for (const auto& id : shard_layout.detectors) {
            const auto& prototype = detectors_.at(id).pattern;
            shard->detectors.push_back(prototype);
            wrapper.estimated_cost += prototype.estimated_cost;
            wrapper.builtin_count += prototype.builtin_count;
            if (prototype.credential_pattern) {
                wrapper.credential_pattern = true;
                if (prototype.exceptions) wrapper.exceptions = prototype.exceptions;
            }
        }
        patterns->push_back(std::move(wrapper));
    }
    auto state = std::make_shared<State>();
    state->layout = std::move(layout);
    state->patterns = std::move(patterns);
    state->generation = generation;
    return state;
}

std::shared_ptr<AdaptiveScheduler::State> AdaptiveScheduler::current_state() const {
    std::lock_guard lock(state_mutex_);
    return state_;
}

std::shared_ptr<const Patterns> AdaptiveScheduler::load() const {
    return current_state()->patterns;
}

Patterns AdaptiveScheduler::export_patterns() {
    auto snapshot = load();
    Patterns exported = *snapshot;
    auto self = weak_from_this().lock();
    if (!self)
        throw std::logic_error("AdaptiveScheduler must be owned by std::shared_ptr");
    for (auto& pattern : exported) pattern.adaptive_scheduler = self;
    return exported;
}

void AdaptiveScheduler::record_samples(std::span<const DetectorSample> samples) {
    if (samples.empty()) return;
    weights_->record_samples(samples);
    pending_samples_.fetch_add(samples.size(), std::memory_order_relaxed);
}

void AdaptiveScheduler::record_shard(std::string_view key, std::chrono::nanoseconds duration) {
    weights_->record_shard(key, duration);
}

std::vector<AdaptiveShardLayout> AdaptiveScheduler::shard_layout() const {
    return current_state()->layout;
}

std::optional<std::size_t> AdaptiveScheduler::shard_of(std::string_view detector) const {
    const auto layout = current_state()->layout;
    for (std::size_t i = 0; i < layout.size(); ++i) {
        if (std::ranges::find(layout[i].detectors, detector) != layout[i].detectors.end())
            return i;
    }
    return std::nullopt;
}

std::uint64_t AdaptiveScheduler::generation() const {
    std::lock_guard lock(state_mutex_);
    return state_->generation;
}

std::size_t AdaptiveScheduler::moves_committed() const {
    std::lock_guard lock(rebalance_mutex_);
    return moves_committed_;
}

double AdaptiveScheduler::effective_detector_cost(std::string_view detector) const {
    auto found = detectors_.find(std::string(detector));
    if (found == detectors_.end()) return 0.0;
    return weights_->effective_weight(detector,
                                      static_cast<double>(found->second.pattern.estimated_cost));
}

double AdaptiveScheduler::effective_shard_cost(const AdaptiveShard& shard) const {
    double total = 0.0;
    for (const auto& detector : shard.detectors)
        total += weights_->effective_weight(
            detector.detector_id, static_cast<double>(detector.estimated_cost));
    return total;
}

bool AdaptiveScheduler::cooling_down(std::string_view detector) const {
    const auto found = cooldown_until_.find(std::string(detector));
    return found != cooldown_until_.end() && tick_ < found->second;
}

bool AdaptiveScheduler::maybe_rebalance(bool force) {
    std::lock_guard rebalance_lock(rebalance_mutex_);
    if (!force) {
        const auto pending = pending_samples_.load(std::memory_order_acquire);
        if (pending < options_.rebalance_interval) return false;
        // Only consume the samples observed at the threshold check so samples
        // recorded concurrently are not dropped from the next interval.
        pending_samples_.fetch_sub(pending, std::memory_order_acq_rel);
    } else {
        pending_samples_.exchange(0, std::memory_order_acq_rel);
    }
    ++tick_;

    const auto state = current_state();
    const auto layout = state->layout;
    if (layout.size() < 2) return false;

    std::vector<double> sums(layout.size(), 0.0);
    double old_imbalance = 0.0;
    for (std::size_t i = 0; i < layout.size(); ++i) {
        for (const auto& id : layout[i].detectors)
            sums[i] += effective_detector_cost(id);
        old_imbalance += sums[i] * sums[i];
    }
    const double old_max = *std::max_element(sums.begin(), sums.end());
    if (!(old_max > 0.0)) return false;

    std::size_t heaviest = 0;
    for (std::size_t i = 1; i < sums.size(); ++i) {
        if (sums[i] > sums[heaviest]) heaviest = i;
    }

    auto predicted_max = [&](std::size_t a, double sum_a,
                             std::size_t b, double sum_b) {
        double result = 0.0;
        for (std::size_t i = 0; i < sums.size(); ++i) {
            const double value = i == a ? sum_a : (i == b ? sum_b : sums[i]);
            result = std::max(result, value);
        }
        return result;
    };
    auto accepted = [&](double predicted, double predicted_imbalance) {
        const double threshold = options_.hysteresis > 0.0
            ? old_max * (1.0 - options_.hysteresis)
            : old_max;
        const bool max_ok = options_.hysteresis > 0.0
            ? predicted <= threshold + kEpsilon
            : predicted < old_max - kEpsilon;
        return max_ok && predicted_imbalance < old_imbalance - kEpsilon;
    };

    bool found_move = false;
    std::string best_detector;
    std::size_t best_from = 0, best_to = 0;
    double best_max = std::numeric_limits<double>::infinity();
    double best_imbalance = std::numeric_limits<double>::infinity();

    if (layout[heaviest].detectors.size() > 1) {
        for (const auto& detector : layout[heaviest].detectors) {
            if (cooling_down(detector)) continue;
            const double weight = effective_detector_cost(detector);
            if (weight <= 0.0) continue;
            for (std::size_t destination = 0; destination < layout.size(); ++destination) {
                if (destination == heaviest) continue;
                if (layout[destination].action != layout[heaviest].action) continue;
                const double new_heavy = sums[heaviest] - weight;
                const double new_light = sums[destination] + weight;
                const double predicted = predicted_max(heaviest, new_heavy,
                                                       destination, new_light);
                const double imbalance = old_imbalance -
                    sums[heaviest] * sums[heaviest] - sums[destination] * sums[destination] +
                    new_heavy * new_heavy + new_light * new_light;
                if (!accepted(predicted, imbalance)) continue;
                if (!found_move ||
                    better_candidate(predicted, imbalance, detector, destination,
                                     best_max, best_imbalance, best_detector, best_to)) {
                    found_move = true;
                    best_detector = detector;
                    best_from = heaviest;
                    best_to = destination;
                    best_max = predicted;
                    best_imbalance = imbalance;
                }
            }
        }
    }

    if (found_move) {
        auto next = layout;
        auto& source = next[best_from].detectors;
        auto& destination = next[best_to].detectors;
        source.erase(std::remove(source.begin(), source.end(), best_detector), source.end());
        destination.push_back(best_detector);
        std::sort(source.begin(), source.end());
        std::sort(destination.begin(), destination.end());
        if (source.empty()) return false;
        ++move_history_[best_detector];
        cooldown_until_[best_detector] =
            tick_ + options_.cooldown_ticks * std::max<std::size_t>(1, move_history_[best_detector]);
        const auto next_generation = state->generation + 1;
        auto next_state = build_state(std::move(next), next_generation);
        {
            std::lock_guard lock(state_mutex_);
            state_ = std::move(next_state);
        }
        ++moves_committed_;
        return true;
    }

    bool found_swap = false;
    std::string best_left, best_right;
    best_from = best_to = 0;
    best_max = std::numeric_limits<double>::infinity();
    best_imbalance = std::numeric_limits<double>::infinity();
    for (std::size_t lighter = 0; lighter < layout.size(); ++lighter) {
        if (lighter == heaviest) continue;
        if (layout[lighter].action != layout[heaviest].action) continue;
        for (const auto& left : layout[heaviest].detectors) {
            if (cooling_down(left)) continue;
            const double left_weight = effective_detector_cost(left);
            for (const auto& right : layout[lighter].detectors) {
                if (right == left || cooling_down(right)) continue;
                const double right_weight = effective_detector_cost(right);
                // Swapping an equal/lighter detector into the heaviest shard
                // cannot reduce its load.
                if (left_weight <= right_weight + kEpsilon) continue;
                const double new_heavy = sums[heaviest] - left_weight + right_weight;
                const double new_light = sums[lighter] - right_weight + left_weight;
                const double predicted = predicted_max(heaviest, new_heavy,
                                                       lighter, new_light);
                const double imbalance = old_imbalance -
                    sums[heaviest] * sums[heaviest] - sums[lighter] * sums[lighter] +
                    new_heavy * new_heavy + new_light * new_light;
                if (!accepted(predicted, imbalance)) continue;
                if (!found_swap ||
                    better_candidate(predicted, imbalance, left, lighter,
                                     best_max, best_imbalance, best_left, best_to)) {
                    found_swap = true;
                    best_left = left;
                    best_right = right;
                    best_from = heaviest;
                    best_to = lighter;
                    best_max = predicted;
                    best_imbalance = imbalance;
                }
            }
        }
    }

    if (!found_swap) return false;
    auto next = layout;
    auto& heavy_detectors = next[best_from].detectors;
    auto& light_detectors = next[best_to].detectors;
    std::replace(heavy_detectors.begin(), heavy_detectors.end(), best_left, best_right);
    std::replace(light_detectors.begin(), light_detectors.end(), best_right, best_left);
    std::sort(heavy_detectors.begin(), heavy_detectors.end());
    std::sort(light_detectors.begin(), light_detectors.end());
    ++move_history_[best_left];
    ++move_history_[best_right];
    cooldown_until_[best_left] =
        tick_ + options_.cooldown_ticks * std::max<std::size_t>(1, move_history_[best_left]);
    cooldown_until_[best_right] =
        tick_ + options_.cooldown_ticks * std::max<std::size_t>(1, move_history_[best_right]);
    const auto next_generation = state->generation + 1;
    auto next_state = build_state(std::move(next), next_generation);
    {
        std::lock_guard lock(state_mutex_);
        state_ = std::move(next_state);
    }
    ++moves_committed_;
    return true;
}

} // namespace camo
