// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "api/protocol.hpp"
#include "detection/detection_cache.hpp"

#include <algorithm>
#include <charconv>
#include <chrono>
#include <cmath>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#if defined(__SANITIZE_THREAD__)
#define CAMOAI_BENCH_THREAD_SANITIZER 1
#elif defined(__has_feature)
#if __has_feature(thread_sanitizer)
#define CAMOAI_BENCH_THREAD_SANITIZER 1
#endif
#endif

namespace {

int positive_option(std::string_view value, std::string_view name) {
    int parsed = 0;
    const auto [end, error] = std::from_chars(value.data(), value.data() + value.size(), parsed);
    if (error != std::errc() || end != value.data() + value.size() || parsed <= 0) {
        std::cerr << "Invalid --" << name << " value: " << value << '\n';
        std::exit(2);
    }
    return parsed;
}

} // namespace

int main(int argc, char** argv) {
    using Clock = std::chrono::steady_clock;
    std::string model_path;
    std::optional<bool> mode_filter;
    std::optional<int> size_filter;
    std::optional<int> iterations_override;
    std::optional<int> warmup_override;
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        auto value_of = [&](std::string_view prefix) -> std::optional<std::string_view> {
            if (arg.rfind(prefix, 0) != 0) return std::nullopt;
            return std::string_view(arg).substr(prefix.size());
        };
        if (const auto value = value_of("--mode=")) {
            if (*value == "cached") mode_filter = true;
            else if (*value == "uncached") mode_filter = false;
            else {
                std::cerr << "Unknown --mode value: " << *value << " (expected cached or uncached)\n";
                return 2;
            }
        } else if (const auto value = value_of("--size=")) {
            size_filter = positive_option(*value, "size");
        } else if (const auto value = value_of("--iterations=")) {
            iterations_override = positive_option(*value, "iterations");
        } else if (const auto value = value_of("--warmup=")) {
            warmup_override = positive_option(*value, "warmup");
        } else if (!arg.empty() && arg[0] != '-') {
            if (!model_path.empty()) {
                std::cerr << "Only one model configuration path may be given\n";
                return 2;
            }
            model_path = arg;
        } else {
            std::cerr << "Usage: camo_bench [model.json] [--mode=cached|uncached] "
                         "[--size=BYTES] [--iterations=N] [--warmup=N]\n";
            return 2;
        }
    }

    camo::DetectionPolicy policy{camo::default_patterns()};
    const bool with_model = !model_path.empty();
    if (with_model) {
        const std::filesystem::path file(model_path);
        std::ifstream input(file);
        auto settings = camo::Json::parse(input);
        policy.detector = camo::load_ner(settings.at("ner"), file.parent_path());
    }

    const std::vector<bool> modes = mode_filter ? std::vector<bool>{*mode_filter}
                                                : std::vector<bool>{false, true};
    const std::vector<int> sizes = size_filter ? std::vector<int>{*size_filter}
                                               : std::vector<int>{2048, 8192, 32768};
    for (const bool cached : modes) {
        if (cached) policy.cache = std::make_shared<camo::DetectionCache>(camo::Json::object());
        std::cout << (with_model ? "NER + RE2 " : "RE2 ") << (cached ? "warm cache" : "uncached") << '\n';
        for (const auto size : sizes) {
            if (with_model && size > 2048) continue;

            int iterations = with_model ? 5 : 2000;
            int warmup = with_model ? 1 : 100;
#ifdef CAMOAI_BENCH_THREAD_SANITIZER
            // TSan slows masking by an order of magnitude. Keep each cache mode and
            // prompt size slice bounded while still collecting median/percentiles.
            if (!with_model) {
                if (size <= 2048) {
                    iterations = 60;
                    warmup = 5;
                } else if (size <= 8192) {
                    iterations = 15;
                    warmup = 3;
                } else {
                    iterations = 6;
                    warmup = 2;
                }
            }
#elif defined(CAMOAI_BENCH_COVERAGE)
            // Coverage builds compile camo_core at -O0 with instrumentation; keep
            // the benchmark suite bounded while still gathering percentiles.
            if (!with_model) {
                iterations = 100;
                warmup = 10;
            }
#elif !defined(NDEBUG)
            // Debug builds are not used for published timings; cap their runtime.
            if (!with_model) {
                if (size <= 2048) {
                    iterations = 600;
                    warmup = 30;
                } else if (size <= 8192) {
                    iterations = 400;
                    warmup = 20;
                } else {
                    iterations = 250;
                    warmup = 10;
                }
            }
#endif
            if (iterations_override) iterations = *iterations_override;
            if (warmup_override) warmup = *warmup_override;

            std::string text = "Contact: ala@example.org; key: sk-proj-0123456789abcdefghijklmnop. ";
            const std::string paragraph = "Summarize this report and list actions for next week. "
                                          "Focus on the steps that need a review. ";
            while (text.size() < static_cast<std::size_t>(size)) text += paragraph;
            text.resize(size);
            const auto payload = camo::Json{
                {"model", "gpt-4.1-mini"},
                {"messages", camo::Json::array({{{"role", "user"}, {"content", text}}})}
            }.dump();

            std::size_t cache_hits = 0;
            auto mask_payload = [&] {
                auto body = camo::parse_json(payload);
                camo::Masking masking(policy);
                camo::mask_request(body, masking);
                cache_hits += masking.counts.hits;
                return body.dump().size();
            };
            std::size_t total_bytes = 0;
            for (int i = 0; i < warmup; ++i) total_bytes += mask_payload();

            cache_hits = 0;
            std::vector<double> samples;
            samples.reserve(iterations);
            for (int i = 0; i < iterations; ++i) {
                const auto start = Clock::now();
                total_bytes += mask_payload();
                samples.push_back(std::chrono::duration<double, std::micro>(Clock::now() - start).count());
            }
            if (cached ? cache_hits < static_cast<std::size_t>(iterations) : cache_hits != 0) {
                std::cerr << "Cache state did not match benchmark mode for " << size << " bytes\n";
                return 1;
            }
            std::sort(samples.begin(), samples.end());
            auto percentile = [&](int percent) {
                const auto index = static_cast<std::size_t>(
                    (static_cast<long long>(samples.size()) * percent + 99) / 100);
                return samples[std::max<std::size_t>(index, 1) - 1];
            };
            std::cout << size << " B prompt  p50 " << std::fixed << std::setprecision(1)
                      << percentile(50) << " us";
            if (!with_model) {
                std::cout << "  p95 " << percentile(95) << " us  p99 "
                          << percentile(99) << " us";
            }
            std::cout << "  (" << total_bytes << " output bytes)\n";
        }
    }
}
