// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "detection/work_sharing.hpp"
#include "core/constants.hpp"

#include <algorithm>
#include <climits>
#include <exception>
#include <numeric>
#include <string>
#include <type_traits>
#include "core/json.hpp"

namespace camo {

struct WorkSharing::Batch {
    const std::function<void(std::size_t)>& task;
    std::size_t count;
    std::size_t next = 0;
    unsigned running = 0;
    std::exception_ptr failure;
    std::vector<std::size_t> order;
};

WorkSharing::WorkSharing(const camo::Json& options, unsigned workers) {
    if (!options.is_object() || !workers) throw std::invalid_argument("Invalid parallelism settings");
    auto settings = options;
    auto read = [&](const char* name, auto fallback) {
        if (!settings.contains(name)) return fallback;
        const auto& entry = settings.at(name);
        if constexpr (std::is_same_v<decltype(fallback), unsigned>) {
            if (!entry.is_number_integer() || entry < 0 || entry > UINT_MAX) {
                throw std::invalid_argument("Invalid parallelism limit");
            }
        } else if constexpr (std::is_same_v<decltype(fallback), std::string>) {
            if (!entry.is_string()) {
                throw std::invalid_argument("Invalid parallelism settings");
            }
        }
        const auto value = entry.get<decltype(fallback)>();
        settings.erase(name);
        return value;
    };
    const auto mode = read("mode", std::string("adaptive"));
    const auto limit = read("max_workers_per_request", std::min(workers, defaults::workers_per_request));
    reserved_ = read("reserved_workers", std::min(workers - 1, defaults::reserved_workers));
    min_bytes_ = read("min_parallel_bytes", defaults::min_parallel_bytes);
    parallel_ner_ = read("parallel_ner", true);
    parallel_regex_ = read("parallel_regex", true);
    parallel_strategy_ = parse_parallel_strategy(read("parallel_strategy", std::string("serial")));
    const auto enabled = read("work_stealing", true);
    if (mode == "fixed" && !enabled)
        throw std::invalid_argument("Fixed parallelism requires work_stealing");
    if (!settings.empty() || !limit || limit > workers || reserved_ >= workers ||
        (mode != "adaptive" && mode != "disabled" && mode != "fixed")) {
        throw std::invalid_argument("Invalid parallelism settings");
    }
    max_helpers_ = enabled && mode != "disabled" ? limit - 1 : 0;
    if (mode == "fixed") min_bytes_ = 0;
}

WorkSharing::Batch* WorkSharing::available() {
    // The accepting worker already counts towards the reserve.
    if (idle_ < reserved_) return nullptr;
    for (auto* batch : batches_) {
        if (batch->next < batch->count && batch->running < max_helpers_) return batch;
    }
    return nullptr;
}

void WorkSharing::execute(Batch& batch, std::unique_lock<std::mutex>& lock) {
    const auto position = batch.next++;
    const auto index = batch.order.empty() ? position : batch.order[position];
    lock.unlock();
    try {
        batch.task(index);
    } catch (...) {
        lock.lock();
        if (!batch.failure) batch.failure = std::current_exception();
        batch.next = batch.count;
        return;
    }
    lock.lock();
}

bool WorkSharing::acquire_accept() {
    std::unique_lock lock(mutex_);
    const bool below_reserve = idle_ < reserved_;
    ++idle_;
    if (below_reserve && idle_ >= reserved_) changed_.notify_all();
    while (!stopped_ && accepting_) {
        auto* batch = available();
        if (!batch) {
            changed_.wait(lock);
            continue;
        }
        --idle_;
        ++batch->running;
        ++assisted_;
        execute(*batch, lock);
        --batch->running;
        ++idle_;
        if (batch->running == 0) {
            owners_cv_.notify_all();
            if (batch->next < batch->count) changed_.notify_one();
        } else if (batch->next < batch->count && batch->running < max_helpers_) changed_.notify_one();
    }
    --idle_;
    if (stopped_) return false;
    accepting_ = true;
    return true;
}

void WorkSharing::release_accept() {
    std::lock_guard lock(mutex_);
    accepting_ = false;
    changed_.notify_one();
}

void WorkSharing::stop() {
    std::lock_guard lock(mutex_);
    stopped_ = true;
    changed_.notify_all();
    owners_cv_.notify_all();
}

void WorkSharing::run(std::size_t count, std::size_t bytes, bool ner,
                      const std::function<void(std::size_t)>& task,
                      std::span<const std::size_t> costs) {
    if (!costs.empty() && costs.size() != count) {
        throw std::invalid_argument("Invalid task costs");
    }
    std::vector<std::size_t> order;
    if (parallel_strategy_ != ParallelStrategy::serial) {
        order.resize(count);
        std::iota(order.begin(), order.end(), std::size_t{0});
        if (!costs.empty()) {
            std::stable_sort(order.begin(), order.end(), [&](std::size_t a, std::size_t b) {
                if (costs[a] != costs[b]) return costs[a] > costs[b];
                return a < b;
            });
        }
    }
    if (count < 2 || !max_helpers_ || bytes < min_bytes_ || !(ner ? parallel_ner_ : parallel_regex_)) {
        if (order.empty()) {
            for (std::size_t i = 0; i < count; ++i) task(i);
        } else {
            for (const auto index : order) task(index);
        }
        return;
    }
    Batch batch{task, count, 0, 0, nullptr, std::move(order)};
    std::unique_lock lock(mutex_);
    // The owner takes the first job and never waits on unclaimed work.
    auto position = batches_.insert(batches_.end(), &batch);
    changed_.notify_all();
    while (batch.next < count) execute(batch, lock);
    batches_.erase(position);
    owners_cv_.wait(lock, [&] { return batch.running == 0; });
    if (batch.failure) std::rethrow_exception(batch.failure);
}

} // namespace camo
