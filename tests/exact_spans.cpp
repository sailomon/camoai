#include "config.hpp"
#include <cstdlib>
#include <iostream>
#include <nlohmann/json.hpp>
#include <re2/re2.h>

namespace camo {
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
