// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "masking/masking.hpp"
#include <algorithm>
#include <array>
#include <chrono>
#include <iostream>
#include <string_view>
#include "core/json.hpp"

namespace {
struct Sample { std::string kind, text, secret; bool reversible = true; };
constexpr auto random_key = "Tr9Xa62jLp8Vuk4Fm0yGcN7WbQs5";
constexpr auto literal = "private_fixture_value";
constexpr auto email = "person@example.org";
std::vector<Sample> reference_samples() {
    std::vector<Sample> corpus = {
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
    for (std::pair<std::string, bool> entry : {
             std::pair{"first.last+tag@corp.example.org", true}, std::pair{"a@b.co", true},
             std::pair{"support_17@sub.example.net", true}, std::pair{"git-user@team.example.com", true},
             std::pair{"person@example.org", true}, std::pair{"DEV@EXAMPLE.ORG", true},
             std::pair{"postgres://demo:fixture@localhost/db", false}, std::pair{"Password=fixture-only", false},
             std::pair{"ghp_0123456789abcdefghijklmnop", false}, std::pair{"AKIA0123456789ABCDEF", false}}) {
        for (std::string prefix : {"", "Contact: ", "\n", "\t", "日本語 ", "📂 ", "item = "}) {
            const std::string suffix = entry.second ? std::string{} : std::string{" trailing"};
            corpus.push_back({"regex", prefix + entry.first + suffix, entry.first, entry.second});
        }
    }
    for (std::string value : {"plain text", "mail@localhost", "@example.org", "v1.2.3", "team@example.c",
                              "127.0.0.1", "import module", "AKIA1234", "request-id=123", "🌍", ""})
        for (std::string prefix : {"", "// ", "π "}) corpus.push_back({"control",prefix+value,""});
    for (std::string prefix : {"note: ", "\n", "\t", "value = ", "🧪 "})
        corpus.push_back({"project_secret",prefix+literal+" / "+literal,literal});
    return corpus;
}
}

int main(int argc, char** argv) {
    using Clock = std::chrono::steady_clock;
    const auto corpus = reference_samples();
    constexpr int repeats = 100;
    bool failed = false;
    std::vector<std::string> selected;
    constexpr std::array<std::string_view, 4> valid_modes = {
        "regex", "project_secret", "entropy", "combined"};
    for (int i = 1; i < argc; ++i) {
        std::string argument = argv[i];
        if (std::find(valid_modes.begin(), valid_modes.end(), argument) == valid_modes.end()) {
            std::cerr << "Unknown detector mode: " << argument << '\n';
            return 2;
        }
        selected.push_back(std::move(argument));
    }
    for (const char* candidate : {"regex", "project_secret", "entropy", "combined"}) {
        if (!selected.empty() &&
            std::find(selected.begin(), selected.end(), candidate) == selected.end()) continue;
        std::string mode = candidate;
        bool all = mode == "combined";
        int tp = 0, fp = 0, fn = 0, wrong = 0, imperfect_redactions = 0, samples = 0;
        Clock::duration elapsed{};
        for (auto& sample : corpus) {
            if (sample.kind == "regex" && !all && mode != "regex") continue;
            if (sample.kind != "regex" && !all && !sample.secret.empty() && sample.secret !=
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
                if (sample.reversible ? m.restore(masked) != sample.text : m.restore(masked) != masked) ++wrong;
                if (!sample.reversible && !sample.secret.empty()) {
                    const auto secret_pos = sample.text.find(sample.secret);
                    if (secret_pos == std::string::npos) {
                        ++imperfect_redactions;
                    } else {
                        const auto expected = sample.text.substr(0, secret_pos) + "[REDACTED]" +
                                              sample.text.substr(secret_pos + sample.secret.size());
                        imperfect_redactions += masked != expected;
                    }
                }
                if (sample.secret.empty()) fp += masked != sample.text;
                else if (masked.contains(sample.secret)) ++fn;
                else ++tp;
            }
        }
        if (samples <= 0) {
            std::cerr << "No samples selected for detector: " << mode << '\n';
            failed = true;
            continue;
        }
        failed |= fp || fn || wrong || imperfect_redactions;
        std::cout << camo::Json{{"detector",mode},{"samples",samples},{"precision",double(tp)/std::max(1,tp+fp)},
            {"recall",double(tp)/std::max(1,tp+fn)},{"leaks",fn},{"false_positives",fp},{"incorrect_restorations",wrong},
            {"imperfect_redactions",imperfect_redactions},
            {"mean_mask_us",std::chrono::duration<double,std::micro>(elapsed).count()/(samples*repeats)}}.dump() << '\n';
    }
    return failed;
}
