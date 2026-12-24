// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#pragma once
#include "masking/masking.hpp"
#include "detection/detection_cache.hpp"
#include <filesystem>
#include <limits>

namespace camo {
void configure_discovery(nlohmann::json& settings, const std::filesystem::path& root, DetectionPolicy& policy);
Detections discover(const Masking& masking, std::string_view text, DetectionCounts* counts,
                    std::size_t max_results = std::numeric_limits<std::size_t>::max());
}
