// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "api/protocol.hpp"
#include "detection/detection_cache.hpp"

#include <algorithm>
#include <chrono>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <vector>

#if defined(__SANITIZE_THREAD__)
#define CAMOAI_BENCH_THREAD_SANITIZER 1
#elif defined(__has_feature)
#if __has_feature(thread_sanitizer)
#define CAMOAI_BENCH_THREAD_SANITIZER 1
#endif
#endif

int main(int argc, char** argv) {
    using Clock = std::chrono::steady_clock;
    camo::DetectionPolicy policy{camo::default_patterns()};
    const bool with_model = argc == 2;
    if (with_model) {
        const std::filesystem::path file(argv[1]);
        std::ifstream input(file);
        auto settings = camo::Json::parse(input);
        policy.detector = camo::load_ner(settings.at("ner"), file.parent_path());
    }
#ifdef CAMOAI_BENCH_THREAD_SANITIZER
    // TSan slows masking by an order of magnitude; keep the benchmark within
    // the CTest timeout while still sampling enough iterations for p99.
    const int iterations = with_model ? 5 : 100;
#else
    const int iterations = with_model ? 5 : 2000;
#endif
    for (bool cached : {false, true}) {
        if (cached) policy.cache = std::make_shared<camo::DetectionCache>(camo::Json::object());
        std::cout << (with_model ? "NER + RE2 " : "RE2 ") << (cached ? "warm cache" : "uncached") << '\n';
        for (const auto size : {2048, 8192, 32768}) {
            if (with_model && size > 2048) break;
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
            for (int i = 0; i < (with_model ? 1 : 100); ++i) total_bytes += mask_payload();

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
            std::cout << size << " B prompt  p50 " << std::fixed << std::setprecision(1)
                      << samples[(iterations - 1) / 2] << " us";
            if (!with_model) {
                std::cout << "  p95 " << samples[iterations * 95 / 100 - 1] << " us  p99 "
                          << samples[iterations * 99 / 100 - 1] << " us";
            }
            std::cout << "  (" << total_bytes << " output bytes)\n";
        }
    }
}
