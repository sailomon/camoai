#include "masking.hpp"
#include <chrono>
#include <iostream>
#include <nlohmann/json.hpp>

namespace {
struct Sample { std::string kind, text, secret; };
constexpr auto random_key = "Tr9Xa62jLp8Vuk4Fm0yGcN7WbQs5";
constexpr auto literal = "private_fixture_value";
constexpr auto email = "person@example.org";
const std::vector<Sample> corpus = {
    {"prompt", "Email person@example.org today", email},
    {"code", "auto owner = \"person@example.org\";", email},
    {"tool_call", R"({"name":"Write","content":"private_fixture_value"})", literal},
    {"tool_output", "auth: private_fixture_value", literal},
    {"prompt", std::string("my key is ") + random_key, random_key},
    {"tool_call", std::string("{\"command\":\"login ") + random_key + "\"}", random_key},
    {"code", "auto hash = \"acf21934ac748017acfd089112ac7654\";", ""},
    {"lockfile", std::string("integrity: sha512-") + random_key, ""},
    {"code", std::string("generated_") + random_key, ""},
    {"tool_output", std::string("public_id=") + random_key, ""},
    {"prompt", "Explain recursion", ""}
};
}

int main() {
    using Clock = std::chrono::steady_clock;
    constexpr int repeats = 100;
    bool failed = false;
    for (std::string mode : {"regex", "project_secret", "entropy", "combined"}) {
        bool all = mode == "combined";
        int tp = 0, fp = 0, fn = 0, wrong = 0, samples = 0;
        Clock::duration elapsed{};
        for (auto& sample : corpus) {
            if (!all && !sample.secret.empty() && sample.secret !=
                (mode == "regex" ? email : mode == "entropy" ? random_key : literal)) continue;
            ++samples;
            for (int i = 0; i < repeats; ++i) {
                camo::Masking m(all || mode == "regex" ? camo::default_patterns() : camo::Patterns{});
                if (all || mode == "entropy") m.entropy_threshold = 4;
                if (all || mode == "project_secret") m.literals = {literal};
                auto start = Clock::now();
                auto masked = m.mask(sample.text);
                elapsed += Clock::now() - start;
                if (i) continue;
                if (m.restore(masked) != sample.text) ++wrong;
                if (sample.secret.empty()) fp += masked != sample.text;
                else if (masked.contains(sample.secret)) ++fn;
                else ++tp;
            }
        }
        failed |= fp || fn || wrong;
        std::cout << nlohmann::json{{"detector",mode},{"samples",samples},{"precision",double(tp)/std::max(1,tp+fp)},
            {"recall",double(tp)/(tp+fn)},{"leaks",fn},{"false_positives",fp},{"incorrect_restorations",wrong},
            {"mean_mask_us",std::chrono::duration<double,std::micro>(elapsed).count()/(samples*repeats)}}.dump() << '\n';
    }
    return failed;
}
