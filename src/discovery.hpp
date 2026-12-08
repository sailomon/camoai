#pragma once
#include "masking.hpp"
#include "detection_cache.hpp"
#include <filesystem>

namespace camo {
void configure_discovery(nlohmann::json& settings, const std::filesystem::path& root, DetectionPolicy& policy);
Detections discover(const Masking& masking, std::string_view text, DetectionCounts* counts);
}
