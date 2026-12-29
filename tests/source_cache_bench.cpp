// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "detection/discovery.hpp"
#include "masking/masking.hpp"

#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include "core/json.hpp"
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
        auto options = camo::Json::parse(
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
    bool ok = immediate_count > 0 && cached_count > 0;
    if (!(cached_us * 2 < immediate_us)) {
        std::cerr << "cache advantage missing: cached_us=" << cached_us
                  << " immediate_us=" << immediate_us << '\n';
        ok = false;
    }
    auto write_secret = [&](const char* value) {
        std::ofstream(dir / "secrets.env") << "TOKEN=" << value << "\n";
    };
    // Env values stay cached until the TTL expires; changed files force a
    // rotation-aware reload inside the window.
    {
        write_secret("ttl_old_secret");
        setenv("CAMO_SOURCE_BENCH_ENV", "ttl_old_env", 1);
        auto options = camo::Json{{"secrets", {{"files", {"secrets.env"}},
                                                {"env", {"CAMO_SOURCE_BENCH_ENV"}},
                                                {"refresh_seconds", 60}}}};
        camo::DetectionPolicy policy{camo::default_patterns()};
        camo::configure_discovery(options, dir, policy);
        if (!camo::Masking(policy).contains_secret("ttl_old_env")) ok = false;
        setenv("CAMO_SOURCE_BENCH_ENV", "ttl_new_env", 1);
        camo::Masking within_ttl(policy);
        if (within_ttl.contains_secret("ttl_new_env") ||
            !within_ttl.contains_secret("ttl_old_env")) {
            std::cerr << "refresh_seconds=60 reloaded env before TTL\n";
            ok = false;
        }
        write_secret("ttl_new_secret");
        camo::Masking rotated(policy);
        if (!rotated.contains_secret("ttl_new_secret") ||
            rotated.contains_secret("ttl_old_secret")) {
            std::cerr << "changed file was not reloaded inside TTL\n";
            ok = false;
        }
    }
    // refresh_seconds=0 reads the current file and env on every mask construction.
    {
        write_secret("immediate_old_secret");
        setenv("CAMO_SOURCE_BENCH_ENV", "immediate_old_env", 1);
        auto options = camo::Json{{"secrets", {{"files", {"secrets.env"}},
                                                {"env", {"CAMO_SOURCE_BENCH_ENV"}},
                                                {"refresh_seconds", 0}}}};
        camo::DetectionPolicy policy{camo::default_patterns()};
        camo::configure_discovery(options, dir, policy);
        if (!camo::Masking(policy).contains_secret("immediate_old_secret")) ok = false;
        write_secret("immediate_new_secret");
        setenv("CAMO_SOURCE_BENCH_ENV", "immediate_new_env", 1);
        camo::Masking immediate(policy);
        if (!immediate.contains_secret("immediate_new_secret") ||
            immediate.contains_secret("immediate_old_secret") ||
            !immediate.contains_secret("immediate_new_env") ||
            immediate.contains_secret("immediate_old_env")) {
            std::cerr << "refresh_seconds=0 did not reload changed sources\n";
            ok = false;
        }
    }
    unsetenv("CAMO_SOURCE_BENCH_ENV");
    std::cout << camo::Json{{"iterations", iterations},
        {"immediate_us", immediate_us}, {"cached_us", cached_us},
        {"secrets", immediate_count / iterations}}.dump() << '\n';
    return ok ? 0 : 1;
}
