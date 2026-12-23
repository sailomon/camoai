// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "masking/masking.hpp"
#include <cstdlib>
#include <fstream>
#include <mutex>
#include <nlohmann/json.hpp>

namespace camo {
// This test proxy serves one benchmark request at a time. Never serialize text or tokens.
void capture_proxy_spans(std::size_t input, std::size_t output, const std::vector<Detection>& spans) {
    const auto path = std::getenv("CAMOAI_TEST_SPAN_FILE");
    if (!path) return;
    auto ranges = nlohmann::json::array();
    for (const auto& span : spans)
        ranges.push_back({span.start, span.end, span.redact});
    static std::mutex mutex;
    std::lock_guard lock(mutex);
    std::ofstream file(path, std::ios::app);
    file.exceptions(std::ios::failbit | std::ios::badbit);
    file << nlohmann::json::array({input, output, ranges}).dump() << '\n';
    file.close();
}
}
