// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "detection/discovery.hpp"
#include "masking/masking.hpp"

#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <nlohmann/json.hpp>
#include <unistd.h>
#include <utility>

int main() {
    using Clock = std::chrono::steady_clock;
    const auto dir = std::filesystem::temp_directory_path() / ("camo-source-bench-" + std::to_string(getpid()));
    std::filesystem::create_directory(dir);
    struct Cleanup {
        std::filesystem::path dir;
        ~Cleanup() { std::error_code ec; std::filesystem::remove_all(dir, ec); }
    } cleanup{dir};
    std::ofstream(dir / "secrets.env") << "TOKEN=benchmark_file_secret\n";
    setenv("CAMO_SOURCE_BENCH_ENV", "benchmark_env_secret", 1);
    constexpr int iterations = 500;
    auto measure = [&](bool cached) {
        auto options = nlohmann::json::parse(
            cached ? R"({"secrets":{"files":["secrets.env"],"env":["CAMO_SOURCE_BENCH_ENV"],"refresh_seconds":60}})"
                   : R"({"secrets":{"files":["secrets.env"],"env":["CAMO_SOURCE_BENCH_ENV"],"refresh_seconds":0}})");
        camo::DetectionPolicy policy{camo::default_patterns()};
        camo::configure_discovery(options, dir, policy);
        std::size_t total = 0;
        const auto begin = Clock::now();
        for (int i = 0; i < iterations; ++i) total += camo::Masking(policy).literal_count();
        const auto elapsed = std::chrono::duration<double, std::micro>(Clock::now() - begin).count();
        return std::pair{elapsed / iterations, total};
    };
    const auto [immediate_us, immediate_count] = measure(false);
    const auto [cached_us, cached_count] = measure(true);
    unsetenv("CAMO_SOURCE_BENCH_ENV");
    std::cout << nlohmann::json{{"iterations", iterations},
        {"immediate_us", immediate_us}, {"cached_us", cached_us},
        {"secrets", immediate_count / iterations}}.dump() << '\n';
    return immediate_count == 0 || cached_count == 0;
}
