// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <atomic>
#include <condition_variable>
#include <functional>
#include <list>
#include <mutex>
#include <span>
#include <vector>
#include "core/json.hpp"
#include "detection/parallel_strategy.hpp"

namespace camo {

// Idle HTTP workers can take individual detection jobs while one worker accepts.
class WorkSharing {
public:
    WorkSharing(const camo::Json& options, unsigned workers);
    bool acquire_accept();
    void release_accept();
    void stop();
    void run(std::size_t count, std::size_t bytes, bool ner,
             const std::function<void(std::size_t)>& task,
             std::span<const std::size_t> costs = {});
    std::size_t assisted() const { return assisted_.load(); }
    bool parallel_regex_enabled() const { return parallel_regex_; }
    ParallelStrategy parallel_strategy() const { return parallel_strategy_; }
    unsigned max_workers_per_request() const { return max_helpers_ + 1; }

private:
    struct Batch;
    Batch* available();
    void execute(Batch& batch, std::unique_lock<std::mutex>& lock);

    std::mutex mutex_;
    std::condition_variable changed_;
    std::condition_variable owners_cv_;
    std::list<Batch*> batches_;
    unsigned idle_ = 0;
    bool accepting_ = false;
    bool stopped_ = false;
    unsigned reserved_;
    unsigned max_helpers_;
    unsigned min_bytes_;
    bool parallel_ner_;
    bool parallel_regex_;
    ParallelStrategy parallel_strategy_ = ParallelStrategy::serial;
    std::atomic_size_t assisted_{0};
};

} // namespace camo
