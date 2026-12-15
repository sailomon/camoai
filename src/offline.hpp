#pragma once
#include "adapters.hpp"
#include "config.hpp"
#include <fstream>
#include <iostream>
#include <nlohmann/json.hpp>

namespace camo {
inline int offline(int argc, char** argv) {
    using Json = nlohmann::json;
    if (std::string_view(argv[1]) == "cursor-hook") {
        bool allow = false;
        try {
            if (argc != 2) throw std::invalid_argument("Unexpected hook argument");
            auto cfg = config_from_env();
            std::string bytes(4 * 1024 * 1024 + 1,'\0');
            std::cin.read(bytes.data(),bytes.size());
            if (!std::cin.eof() || std::cin.bad()) throw std::invalid_argument("Invalid hook input");
            bytes.resize(std::cin.gcount());
            auto event = Json::parse(bytes);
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
    const bool validate_command = argc >= 3 && std::string_view(argv[1]) == "config" &&
                                  std::string_view(argv[2]) == "validate";
    try {
        std::string_view command(argv[1]);
        bool validate = command == "config" && argc >= 3 && std::string_view(argv[2]) == "validate";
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
        auto cfg = config_from_env({}, true);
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
        constexpr size_t max_scan_bytes = 16 * 1024 * 1024;
        std::string data(max_scan_bytes + 1, '\0');
        stream.read(data.data(), data.size());
        if (!stream.eof() || stream.bad() || stream.gcount() > max_scan_bytes) usage();
        data.resize(stream.gcount());
        Masking masking(cfg.detection);
        auto scanned = adapters::scan_text(masking, data);
        const bool blocked = scanned.blocked;
        std::string preview = std::move(scanned.preview);
        const auto& c = masking.counts;
        Json rules = c.types;
        if (c.ner) rules["ner"] = c.ner;
        Json report = {{"blocked",blocked},{"masked",c.masked},{"redacted",c.redacted},
                       {"regex_matches",c.regex},{"rules",rules},{"preview",preview}};
        if (json) std::cout << report.dump() << '\n';
        else std::cout << (blocked ? "Blocked" : preview) << "\nRules: " << rules.dump()
                       << "\nRegex matches: " << c.regex << ", masked: " << c.masked << ", redacted: " << c.redacted << '\n';
        return blocked || c.masked || c.redacted ? 1 : 0;
    } catch (const ConfigErrors& error) {
        if (json) {
            if (validate_command)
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
