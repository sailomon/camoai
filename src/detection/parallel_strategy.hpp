// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <stdexcept>
#include <string_view>

namespace camo {

// Detector scheduling strategy shared by pattern construction and WorkSharing.
enum class ParallelStrategy { serial, lpt, adaptive };

inline ParallelStrategy parse_parallel_strategy(std::string_view value) {
    if (value == "serial") return ParallelStrategy::serial;
    if (value == "lpt") return ParallelStrategy::lpt;
    if (value == "adaptive") return ParallelStrategy::adaptive;
    throw std::invalid_argument("Invalid parallelism settings");
}

inline const char* parallel_strategy_name(ParallelStrategy strategy) {
    if (strategy == ParallelStrategy::lpt) return "lpt";
    if (strategy == ParallelStrategy::adaptive) return "adaptive";
    return "serial";
}

} // namespace camo
