// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "app/config.hpp"
#include <algorithm>
#include <cstdlib>
#include <iostream>
#include <nlohmann/json.hpp>
#include <re2/re2.h>

namespace camo {
bool skip_test_inflections = false;
void capture_test_spans(const std::vector<Detection>& spans) {
    auto result = nlohmann::json::array();
    for (const auto& span : spans)
        result.push_back({span.start, span.end, span.redact ? "redact" : "mask"});
    std::cout << result.dump() << std::endl;
}
}

int main(int argc, char** argv) try {
    camo::DetectionPolicy policy;
    auto& patterns = policy.patterns;
    if (argc == 2 && std::string_view(argv[1]) == "--test") {
        patterns.emplace_back().expression = std::make_shared<re2::RE2>("Alice / x|Alice|Bob|東京");
        patterns.emplace_back().expression = std::make_shared<re2::RE2>("秘密");
        patterns.back().action = camo::PatternAction::redact;
    } else if (argc == 1) {
        if (std::getenv("CAMOAI_CONFIG")) policy = camo::config_from_env({}, true).detection;
        else patterns = camo::default_patterns();
    } else if (argc == 3 && std::string_view(argv[1]) == "--ablate") {
        const std::string_view off(argv[2]);
        policy = camo::config_from_env({}, true).detection;
        policy.cache.reset();
        if (off == "regex" || off == "context") {
            const auto removed = std::erase_if(patterns, [&](const auto& pattern) {
                return pattern.credential_pattern == (off == "context");
            });
            if (!removed || patterns.empty()) return 2;
        } else if (off == "inflection") camo::skip_test_inflections = true;
        else if (off == "repeated") policy.privacy.repeated_mentions = false;
        else if (off != "all" && off != "model" && off != "recheck") return 2;
        for (std::string line; std::getline(std::cin, line);) {
            camo::Masking request(policy);
            auto parts = nlohmann::json::parse(line).get<std::vector<std::string>>();
            for (const auto& part : parts) (void)request.mask(part, true);
        }
        return std::cin.bad() || !std::cout;
    } else return 2;
    for (std::string line; std::getline(std::cin, line);) {
        auto text = nlohmann::json::parse(line).get<std::string>();
        (void)camo::Masking(policy).mask(text, true);
    }
    return std::cin.bad() || !std::cout;
} catch (...) {
    std::cerr << "Span extraction failed\n";
    return 1;
}
