// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#pragma once
#include "api/adapters.hpp"
#include "app/config.hpp"
#include <algorithm>
#include <array>
#include <fstream>
#include <iostream>
#include "core/json.hpp"
#include <optional>

namespace camo {
namespace detail {
inline std::optional<std::string> read_limited(std::istream& stream, std::size_t limit) {
    constexpr std::size_t chunk_size = 64 * 1024;
    std::array<char, chunk_size> buffer{};
    std::string data;
    while (true) {
        const std::size_t remaining = limit - data.size();
        const std::size_t want = remaining == 0 ? 1 : std::min(chunk_size, remaining);
        stream.read(buffer.data(), static_cast<std::streamsize>(want));
        const auto got = static_cast<std::size_t>(stream.gcount());
        if (got > remaining) return std::nullopt;
        data.append(buffer.data(), got);
        if (stream.bad()) return std::nullopt;
        if (stream.eof()) return data;
        if (got < want) return std::nullopt;
    }
}
} // namespace detail

inline int offline(int argc, char** argv) {
    using Json = camo::Json;
    if (std::string_view(argv[1]) == "cursor-hook") {
        bool allow = false;
        try {
            if (argc != 2) throw std::invalid_argument("Unexpected hook argument");
            auto cfg = config_from_env({}, false, false);
            const auto bytes = detail::read_limited(std::cin, 4 * 1024 * 1024);
            if (!bytes) throw std::invalid_argument("Invalid hook input");
            auto event = Json::parse(*bytes);
            auto& text = event.at("prompt").get_ref<const std::string&>();
            Masking m(cfg.detection);
            const auto scanned = adapters::scan_text(m, text);
            allow = !scanned.blocked && scanned.preview == text;
        } catch (...) { allow = false; }
        Json reply = {{"continue",allow}};
        if (!allow) reply["user_message"] = "CamoAI blocked this prompt. Check the input and local policy.";
        std::cout << reply.dump() << '\n';
        return 0;
    }
    bool json = false;
    const bool validate = argc >= 3 && std::string_view(argv[1]) == "config" &&
                          std::string_view(argv[2]) == "validate";
    try {
        std::string_view command(argv[1]);
        bool strict = false;
        bool stdin_input = false;
        const char* file = nullptr;
        const char* config = nullptr;
        auto usage = [] { throw std::invalid_argument("Invalid option"); };
        if (!validate && command != "scan") usage();
        for (int i = validate ? 3 : 2; i < argc; ++i) {
            std::string_view arg(argv[i]);
            if (arg == "--json") json = true;
            else if (validate && arg == "--strict") strict = true;
            else if (arg == "--config" && !config && i + 1 < argc) config = argv[++i];
            else if (!validate && arg == "--file" && !file && i + 1 < argc) file = argv[++i];
            else if (!validate && arg == "--stdin" && !stdin_input) stdin_input = true;
            else usage();
        }
        if (config && (!*config || setenv("CAMOAI_CONFIG", config, 1))) usage();
        if (!validate && stdin_input == bool(file)) usage();
        auto cfg = config_from_env({}, true, false);
        if (validate) {
            std::vector<std::string> warnings;
            if (cfg.server.max_concurrent_requests == cfg.server.workers)
                warnings.emplace_back("No spare worker for new connections at the request limit");
            const bool valid = !strict || warnings.empty();
            if (json) {
                Json result{{"valid",valid}};
                if (!warnings.empty()) result["warnings"] = warnings;
                std::cout << result.dump() << '\n';
            } else {
                for (auto& warning : warnings) std::cerr << "Warning: " << warning << '\n';
                std::cout << (valid ? "Configuration valid" : "Strict validation failed") << '\n';
            }
            return valid ? 0 : 2;
        }
        std::ifstream input;
        if (file) input.open(file, std::ios::binary);
        std::istream& stream = file ? input : std::cin;
        constexpr std::size_t max_scan_bytes = 16 * 1024 * 1024;
        const auto data = detail::read_limited(stream, max_scan_bytes);
        if (!data) usage();
        const bool ner_enabled = static_cast<bool>(cfg.detection.detector);
        Masking masking(cfg.detection);
        auto scanned = adapters::scan_text(masking, *data);
        const bool blocked = scanned.blocked;
        std::string preview = std::move(scanned.preview);
        const auto& c = masking.counts;
        Json rules = c.types;
        if (c.ner) rules["ner"] = c.ner;
        Json spans = Json::array();
        for (const auto& span : scanned.spans) {
            const char* action = span.block ? "block" : span.flag ? "flag" :
                                 span.redact ? "redact" : "mask";
            spans.push_back({{"start", span.start}, {"end", span.end},
                             {"label", span.label.empty() ? std::string("unknown") : span.label},
                             {"action", action}});
        }
        Json report = {{"blocked",blocked},{"masked",c.masked},{"ner_enabled",ner_enabled},
                       {"redacted",c.redacted},{"regex_matches",c.regex},{"rules",rules},
                       {"spans",spans},{"preview",preview}};
        if (json) std::cout << report.dump() << '\n';
        else std::cout << (blocked ? "Blocked" : preview) << "\nRules: " << rules.dump()
                       << "\nRegex matches: " << c.regex << ", masked: " << c.masked << ", redacted: " << c.redacted << '\n';
        return blocked || c.masked || c.redacted ? 1 : 0;
    } catch (const ConfigErrors& error) {
        if (json) {
            if (validate)
                std::cout << Json{{"valid", false}, {"errors", error.issues()}}.dump() << '\n';
            else
                std::cout << R"({"error":"Invalid arguments, configuration or input"})" << '\n';
        } else {
            for (const auto& issue : error.issues()) std::cerr << "Error: " << issue << '\n';
        }
        return 2;
    } catch (...) {
        if (json) std::cout << R"({"error":"Invalid arguments, configuration or input"})" << '\n';
        else std::cerr << "Invalid arguments, configuration or input. See camoai --help.\n";
        return 2;
    }
}
}
