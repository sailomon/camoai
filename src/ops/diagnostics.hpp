// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#pragma once
#include "app/config.hpp"
#include <algorithm>
#include <charconv>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <optional>
#include <stdexcept>
#include <sys/utsname.h>

namespace camo {
class ConfigEnvironmentGuard {
    std::optional<std::string> previous_;
    bool changed_ = false;
public:
    explicit ConfigEnvironmentGuard(const char* path) {
        if (!path) return;
        if (!*path) throw std::invalid_argument("Invalid diagnostic arguments");
        if (const char* previous = std::getenv("CAMOAI_CONFIG")) previous_ = previous;
        if (setenv("CAMOAI_CONFIG", path, 1)) throw std::invalid_argument("Invalid diagnostic arguments");
        changed_ = true;
    }
    ~ConfigEnvironmentGuard() {
        if (!changed_) return;
        if (previous_) setenv("CAMOAI_CONFIG", previous_->c_str(), 1);
        else unsetenv("CAMOAI_CONFIG");
    }
    ConfigEnvironmentGuard(const ConfigEnvironmentGuard&) = delete;
    ConfigEnvironmentGuard& operator=(const ConfigEnvironmentGuard&) = delete;
};
inline bool emit_diagnostics(std::ostream& output, std::string_view line) {
    output << line << '\n' << std::flush;
    return static_cast<bool>(output);
}
inline int diagnostics(int argc,char** argv) {
    if (argc < 2 || !argv || !argv[1]) {
        emit_diagnostics(std::cerr, "Check arguments, configuration, local model files and key references.");
        return 2;
    }
    const bool benchmark = std::string_view(argv[1]) == "benchmark";
    bool json = false;
    unsigned iterations = 1000;
    unsigned warmup = 1;
    bool iterations_set = false;
    bool warmup_set = false;
    const char* path = nullptr;
    const char* input_file = nullptr;
    auto invalid = []{ throw std::invalid_argument("Invalid diagnostic arguments"); };
    try {
        for (int i=2;i<argc;++i) {
            std::string_view arg(argv[i]);
            if (arg == "--json") json = true;
            else if (arg == "--config" && !path && i+1<argc) path = argv[++i];
            else if (benchmark && arg == "--file" && !input_file && i+1<argc) input_file = argv[++i];
            else if (benchmark && (arg == "--iterations" || arg == "--warmup") && i+1<argc) {
                const bool warming = arg == "--warmup";
                auto& seen = warming ? warmup_set : iterations_set;
                auto& count = warming ? warmup : iterations;
                if (seen) invalid();
                std::string_view number(argv[++i]);
                auto [end,error] = std::from_chars(number.data(),number.data()+number.size(),count);
                if (error != std::errc{} || end != number.data()+number.size() || count < 1 || count > 100000) invalid();
                seen = true;
            } else invalid();
        }
        ConfigEnvironmentGuard config_environment(path);
        auto cfg = config_from_env({}, false, false);
        utsname platform{};
        if (uname(&platform)) invalid();
        Json report = {{"system",platform.sysname},{"architecture",platform.machine},{"configuration_valid",true},
                       {"workers",cfg.server.workers},{"max_concurrent_requests",cfg.server.max_concurrent_requests},
                       {"routes",cfg.routes.size()},{"projects",cfg.projects.size()},{"ner",bool(cfg.detection.detector)},
                       {"management",!cfg.management.bearer.empty()},{"discovery",bool(cfg.observation)},
                       {"background_jobs",bool(cfg.jobs)},{"stable_tokens",cfg.pseudonym_key.has_value()}};
        std::string sample = "Please send the synthetic release report to person@example.org and confirm.";
        if (input_file) {
            std::ifstream input(input_file, std::ios::binary);
            if (!input) invalid();
            std::string data(1024 * 1024 + 1, '\0');
            input.read(data.data(), static_cast<std::streamsize>(data.size()));
            if (!input.eof() || input.bad() || input.gcount() > 1024 * 1024) invalid();
            data.resize(static_cast<std::size_t>(input.gcount()));
            if (data.empty()) invalid();
            sample = std::move(data);
        }
        if (!benchmark) {
            report["port"] = cfg.server.port;
            report["http_capacity_reserved"] = cfg.server.max_concurrent_requests < cfg.server.workers;
            Masking test(cfg.detection);
            report["selected_secrets"] = test.literal_count();
            report["encoded_guard"] = test.decode_depth > 0;
            try {
                auto masked = test.mask(sample);
                report["synthetic_email"] = masked == sample ? "unchanged" : test.restore(masked) == sample ? "reversible" : "redacted";
            } catch (const PolicyBlocked&) { report["synthetic_email"] = "blocked"; }
        } else {
            using Clock = std::chrono::steady_clock;
            std::vector<double> latency;
            latency.reserve(iterations);
            unsigned blocked = 0;
            if (warmup_set) report["warmup"] = warmup;
            for (unsigned i=0;i<warmup+iterations;++i) {
                auto begin = Clock::now();
                Masking context(cfg.detection,cfg.pseudonym_key,"synthetic-benchmark");
                try {
                    auto masked = context.mask(sample);
                    if (context.decode_depth) context.inspect_encoded(masked);
                    (void)context.restore(masked);
                } catch (const PolicyBlocked&) { if (i >= warmup) ++blocked; }
                if (i >= warmup) latency.push_back(std::chrono::duration<double,std::micro>(Clock::now()-begin).count());
            }
            double total_us = 0;
            for (auto value : latency) total_us += value;
            std::sort(latency.begin(),latency.end());
            auto percentile = [&](size_t p){return latency[(p*latency.size()+99)/100-1];};
            report.update(Json{{"iterations",iterations},{"sample_bytes",sample.size()},{"blocked",blocked},
                         {"p50_us",percentile(50)},{"p95_us",percentile(95)},{"p99_us",percentile(99)},
                         {"total_us",total_us},
                         {"throughput_per_s",total_us>0 ? iterations/(total_us/1e6) : 0.0}});
        }
        if (!emit_diagnostics(std::cout, report.dump(json ? -1 : 2))) return 1;
        return 0;
    } catch (...) {
        const bool written = json
            ? emit_diagnostics(std::cout, R"({"error":"Invalid arguments, configuration or local detector failure"})")
            : emit_diagnostics(std::cerr, "Check arguments, configuration, local model files and key references.");
        return written ? 2 : 1;
    }
}
}
