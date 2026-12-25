// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#pragma once
#include <nlohmann/json.hpp>

#include <algorithm>
#include <cctype>
#include <charconv>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <ranges>
#include <sstream>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

namespace camo::init_detail {

using Json = nlohmann::json;

struct Tool {
    std::string id;
    std::string name;
    std::vector<std::string> commands;
    std::vector<std::string> markers;
    std::string executable;
    std::string marker;
    bool detected = false;
    bool selected = false;
};

struct Options {
    std::string config = "camoai.json";
    bool config_set = false;
    unsigned port = 8080;
    bool port_set = false;
    bool yes = false;
    bool force = false;
    bool dry_run = false;
    bool json = false;
    bool help = false;
};

inline std::string trim(std::string value) {
    const auto first = value.find_first_not_of(" \t\r\n");
    if (first == std::string::npos) return {};
    const auto last = value.find_last_not_of(" \t\r\n");
    return value.substr(first, last - first + 1);
}

inline std::string shell_quote(std::string_view value) {
    static constexpr std::string_view special = " \t\n'\"\\$`!&|;<>()*?[]{}";
    if (value.find_first_of(special) == std::string_view::npos) return std::string(value);
    std::string quoted = "'";
    for (const char c : value) {
        if (c == '\'') quoted += "'\\''";
        else quoted += c;
    }
    quoted += '\'';
    return quoted;
}

inline std::string expand_home(std::string value) {
    if (value == "~" || value.starts_with("~/")) {
        if (const char* home = std::getenv("HOME"); home && *home)
            return std::string(home) + value.substr(1);
    }
    return value;
}

inline bool executable_file(const std::filesystem::path& path) {
    struct stat status {};
    return ::stat(path.c_str(), &status) == 0 && S_ISREG(status.st_mode) && ::access(path.c_str(), X_OK) == 0;
}

inline std::string find_on_path(const std::vector<std::string>& commands) {
    const char* path_env = std::getenv("PATH");
    if (!path_env || !*path_env) return {};
    const std::string_view search = path_env;
    std::vector<std::string> directories;
    std::size_t start = 0;
    while (start <= search.size()) {
        const auto end = search.find(':', start);
        const auto part = search.substr(start, end == std::string_view::npos ? std::string_view::npos : end - start);
        if (!part.empty()) directories.emplace_back(part);
        if (end == std::string_view::npos) break;
        start = end + 1;
    }
    for (const auto& directory : directories) {
        for (const auto& command : commands) {
            const auto candidate = std::filesystem::path(directory) / command;
            if (executable_file(candidate)) return candidate.string();
        }
    }
    return {};
}

inline std::string find_marker(const std::vector<std::string>& markers) {
    const char* home_env = std::getenv("HOME");
    const std::string home = home_env ? home_env : "";
    for (const auto& marker : markers) {
        std::filesystem::path path;
        if (marker.starts_with('/')) path = marker;
        else if (!home.empty()) path = std::filesystem::path(home) / marker;
        else continue;
        std::error_code error;
        if (std::filesystem::exists(path, error) && !error) return path.string();
    }
    return {};
}

inline std::vector<Tool> detect_tools() {
    std::vector<Tool> tools = {
        {"claude", "Claude Code", {"claude"}, {".claude"}},
        {"codex", "Codex CLI", {"codex"}, {".codex"}},
        {"cursor", "Cursor", {"cursor-agent", "cursor"},
         {".cursor", ".config/Cursor", "/Applications/Cursor.app",
          "/usr/share/cursor/cursor", "/opt/Cursor/cursor", "/opt/cursor/cursor", "/usr/bin/cursor"}},
        {"cline", "Cline", {"cline"},
         {".cline",
          "Library/Application Support/Code/User/globalStorage/saoudrizwan.claude-dev",
          ".config/Code/User/globalStorage/saoudrizwan.claude-dev",
          ".config/Code - Insiders/User/globalStorage/saoudrizwan.claude-dev"}},
        {"ollama", "Ollama", {"ollama"}, {".ollama"}},
    };
    for (auto& tool : tools) {
        tool.executable = find_on_path(tool.commands);
        tool.marker = find_marker(tool.markers);
        tool.detected = !tool.executable.empty() || !tool.marker.empty();
    }
    return tools;
}

inline unsigned parse_port(std::string_view text, bool& valid) {
    unsigned value = 0;
    const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), value);
    valid = error == std::errc{} && end == text.data() + text.size() && value >= 1 && value <= 65535;
    return value;
}

inline bool parse_selection(std::string input, std::size_t count, std::vector<bool>& selected) {
    input = trim(std::move(input));
    std::string lower;
    lower.reserve(input.size());
    for (const char c : input) lower += static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    selected.assign(count, false);
    if (lower == "a" || lower == "all") {
        std::fill(selected.begin(), selected.end(), true);
        return true;
    }
    if (lower == "0" || lower == "none" || lower.empty()) return true;
    bool any = false;
    std::string token;
    auto apply = [&](const std::string& item) {
        if (item.empty()) return true;
        const auto dash = item.find('-');
        const auto parse_one = [&](std::string_view part, std::size_t& index) {
            unsigned value = 0;
            const auto [end, error] = std::from_chars(part.data(), part.data() + part.size(), value);
            if (error != std::errc{} || end != part.data() + part.size() || value < 1 || value > count) return false;
            index = value - 1;
            return true;
        };
        if (dash == std::string::npos) {
            std::size_t index = 0;
            if (!parse_one(item, index)) return false;
            selected[index] = true;
            any = true;
            return true;
        }
        if (item.find('-', dash + 1) != std::string::npos) return false;
        std::size_t from = 0, to = 0;
        if (!parse_one(std::string_view(item).substr(0, dash), from) ||
            !parse_one(std::string_view(item).substr(dash + 1), to) || from > to)
            return false;
        for (std::size_t index = from; index <= to; ++index) selected[index] = true;
        any = true;
        return true;
    };
    for (const char c : input) {
        if (c == ',' || c == ' ' || c == '\t' || c == ';') {
            if (!apply(token)) return false;
            token.clear();
        } else {
            token += c;
        }
    }
    if (!apply(token)) return false;
    return any;
}

inline bool any_selected(const std::vector<Tool>& tools, std::string_view id) {
    return std::ranges::any_of(tools, [&](const Tool& tool) { return tool.selected && tool.id == id; });
}

inline std::vector<std::string> selected_ids(const std::vector<Tool>& tools) {
    std::vector<std::string> ids;
    for (const auto& tool : tools)
        if (tool.selected) ids.push_back(tool.id);
    return ids;
}

inline void display_tools(const std::vector<Tool>& tools) {
    std::cout << "Detected tools:\n";
    for (std::size_t index = 0; index < tools.size(); ++index) {
        const auto& tool = tools[index];
        std::cout << "  [" << index + 1 << "] " << tool.name;
        if (!tool.executable.empty()) {
            std::cout << " - installed (" << tool.executable << ")";
        } else if (!tool.marker.empty()) {
            std::cout << " - detected (" << tool.marker << ")";
        } else {
            std::cout << " - not found";
        }
        std::cout << '\n';
    }
}

inline std::string ask(std::string_view prompt, const std::string& fallback, bool& eof) {
    std::cout << prompt << std::flush;
    std::string line;
    if (!std::getline(std::cin, line)) {
        std::cout << '\n';
        eof = true;
        return fallback;
    }
    line = trim(std::move(line));
    return line.empty() ? fallback : line;
}

inline std::string executable_path(const char* argv0) {
    if (!argv0 || !*argv0) return "camoai";
    const std::filesystem::path path(argv0);
    if (path.has_parent_path()) {
        std::error_code error;
        const auto absolute = std::filesystem::absolute(path, error);
        if (!error) return absolute.lexically_normal().string();
    } else {
        const auto found = find_on_path({argv0});
        if (!found.empty()) return found;
    }
    return argv0;
}

inline bool parse_options(int argc, char** argv, Options& options, std::string& error) {
    for (int i = 2; i < argc; ++i) {
        if (argv[i] && std::string_view(argv[i]) == "--json") options.json = true;
    }
    for (int i = 2; i < argc; ++i) {
        const std::string_view arg = argv[i] ? argv[i] : "";
        if (arg == "--yes" || arg == "-y") options.yes = true;
        else if (arg == "--force" || arg == "-f") options.force = true;
        else if (arg == "--dry-run") options.dry_run = true;
        else if (arg == "--json") options.yes = true;
        else if (arg == "--help" || arg == "-h") options.help = true;
        else if (arg == "--config") {
            if (options.config_set || i + 1 >= argc || !argv[i + 1] || !*argv[i + 1] ||
                argv[i + 1][0] == '-') {
                error = "Expected --config PATH";
                return false;
            }
            options.config = argv[++i];
            options.config_set = true;
        } else if (arg == "--port") {
            if (options.port_set || i + 1 >= argc || !argv[i + 1] || argv[i + 1][0] == '-') {
                error = "Expected --port PORT";
                return false;
            }
            bool valid = false;
            options.port = parse_port(argv[++i], valid);
            if (!valid) {
                error = "Port must be between 1 and 65535";
                return false;
            }
            options.port_set = true;
        } else {
            error = "Unknown init option: " + std::string(arg);
            return false;
        }
    }
    return true;
}

inline void print_usage(std::ostream& out) {
    out << "Usage: camoai init [--config PATH] [--port PORT] [--yes] [--force] [--dry-run] [--json]\n"
           "Detect installed coding tools, generate a ready CamoAI configuration file and print client environment variables.\n"
           "  --config PATH  Output configuration path (default: camoai.json)\n"
           "  --port PORT    Local proxy port (default: 8080)\n"
           "  --yes, -y      Use detected tools and defaults without prompting\n"
           "  --force, -f    Overwrite an existing configuration file\n"
           "  --dry-run      Print the result without writing the file\n"
           "  --json         Print a machine-readable report (implies --yes)\n";
}

inline int init_command(int argc, char** argv) {
    Options options;
    std::string error;
    if (!parse_options(argc, argv, options, error)) {
        if (options.json) std::cout << Json{{"error", error}}.dump() << '\n';
        else std::cerr << "CamoAI init: " << error << "\nSee camoai init --help.\n";
        return 2;
    }
    if (options.help) {
        print_usage(std::cout);
        return 0;
    }

    auto tools = detect_tools();
    if (!options.json) {
        std::cout << "CamoAI init\n\n";
        display_tools(tools);
        std::cout << '\n';
    }

    std::vector<bool> selection(tools.size(), false);
    for (std::size_t i = 0; i < tools.size(); ++i) selection[i] = tools[i].detected;
    if (options.yes) {
        for (std::size_t i = 0; i < tools.size(); ++i) tools[i].selected = selection[i];
    } else {
        std::ostringstream default_list;
        bool first = true;
        for (std::size_t i = 0; i < tools.size(); ++i) {
            if (!selection[i]) continue;
            if (!first) default_list << ',';
            default_list << (i + 1);
            first = false;
        }
        const std::string fallback = default_list.str();
        bool eof = false;
        while (true) {
            const auto prompt = "Select tools [" + fallback + "] (comma separated, 'a'=all, '0'=none): ";
            const auto input = ask(prompt, fallback, eof);
            if (eof) {
                if (!parse_selection(fallback, tools.size(), selection)) std::fill(selection.begin(), selection.end(), false);
                break;
            }
            if (parse_selection(input, tools.size(), selection)) break;
            std::cout << "Enter numbers from 1 to " << tools.size() << ", for example 1,2 or 'a'.\n";
        }
        for (std::size_t i = 0; i < tools.size(); ++i) tools[i].selected = selection[i];
    }

    unsigned port = options.port;
    if (!options.yes && !options.port_set) {
        bool eof = false;
        while (true) {
            const auto input = ask("Port [" + std::to_string(port) + "]: ", std::to_string(port), eof);
            bool valid = true;
            const unsigned parsed = parse_port(input, valid);
            if (valid) {
                port = parsed;
                break;
            }
            std::cout << "Port must be between 1 and 65535.\n";
            if (eof) break;
        }
    }

    std::string config_path = expand_home(options.config);
    if (!options.yes && !options.config_set) {
        bool eof = false;
        config_path = expand_home(ask("Configuration file [" + options.config + "]: ", options.config, eof));
    }
    std::filesystem::path path(config_path);
    std::error_code path_error;
    const auto absolute_path = std::filesystem::absolute(path, path_error);
    const std::string display_path = path_error ? config_path : absolute_path.lexically_normal().string();

    const bool claude = any_selected(tools, "claude");
    const bool codex = any_selected(tools, "codex");
    const bool cursor = any_selected(tools, "cursor");
    const bool cline = any_selected(tools, "cline");
    const bool ollama = any_selected(tools, "ollama");
    const bool openai_compatible = codex || cursor || cline;
    bool want_openai = openai_compatible;
    const bool want_anthropic = claude;
    const bool want_ollama = ollama;
    if (!want_openai && !want_anthropic && !want_ollama) want_openai = true;

    Json providers = Json::object();
    if (want_openai) {
        providers["openai"] = Json{{"base_url", "https://api.openai.com/v1"},
                                   {"api_key_env", "OPENAI_API_KEY"}};
    }
    if (want_anthropic) {
        providers["anthropic"] = Json{{"base_url", "https://api.anthropic.com/v1"},
                                      {"api_key_env", "ANTHROPIC_API_KEY"}};
    }
    if (want_ollama) {
        providers["ollama"] = Json{{"base_url", "http://127.0.0.1:11434/v1"}};
    }
    const std::string default_provider = want_openai ? "openai" : want_ollama ? "ollama" : "anthropic";
    Json configuration = Json::object();
    configuration["server"] = Json{{"port", port}};
    configuration["providers"] = providers;
    configuration["default_provider"] = default_provider;
    if (want_openai) configuration["responses"] = "openai";
    if (want_anthropic) configuration["messages"] = "anthropic";

    if (!options.dry_run) {
        std::error_code exists_error;
        const bool exists = std::filesystem::exists(path, exists_error);
        if (exists && !options.force) {
            bool overwrite = false;
            if (options.yes) {
                if (options.json)
                    std::cout << Json{{"error", "Configuration file already exists (use --force to overwrite)"},
                                      {"config_path", display_path}}.dump() << '\n';
                else
                    std::cerr << "CamoAI init: configuration file already exists (use --force to overwrite): "
                              << display_path << '\n';
                return 2;
            }
            bool eof = false;
            const auto answer = ask("Configuration file already exists. Overwrite? [y/N]: ", "n", eof);
            std::string lower;
            for (const char c : answer) lower += static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            overwrite = lower == "y" || lower == "yes";
            if (!overwrite) {
                if (options.json)
                    std::cout << Json{{"cancelled", true}, {"config_path", display_path}}.dump() << '\n';
                else
                    std::cout << "Cancelled; configuration file was not changed: " << display_path << '\n';
                return 0;
            }
        }
        if (const auto parent = path.parent_path(); !parent.empty()) {
            std::error_code create_error;
            std::filesystem::create_directories(parent, create_error);
            if (create_error) {
                if (options.json) std::cout << Json{{"error", "Cannot create configuration directory"}}.dump() << '\n';
                else std::cerr << "CamoAI init: cannot create configuration directory: " << parent.string() << '\n';
                return 2;
            }
        }
        const auto temporary = path.parent_path() / (path.filename().string() + ".tmp." + std::to_string(::getpid()));
        {
            std::ofstream output(temporary, std::ios::binary | std::ios::trunc);
            const std::string content = configuration.dump(2) + '\n';
            if (!output || !(output << content) || !output.flush()) {
                std::error_code remove_error;
                std::filesystem::remove(temporary, remove_error);
                if (options.json) std::cout << Json{{"error", "Cannot write configuration file"}}.dump() << '\n';
                else std::cerr << "CamoAI init: cannot write configuration file: " << display_path << '\n';
                return 2;
            }
        }
        std::error_code rename_error;
        std::filesystem::rename(temporary, path, rename_error);
        if (rename_error) {
            std::error_code remove_error;
            std::filesystem::remove(temporary, remove_error);
            if (options.json) std::cout << Json{{"error", "Cannot write configuration file"}}.dump() << '\n';
            else std::cerr << "CamoAI init: cannot write configuration file: " << display_path << '\n';
            return 2;
        }
    }

    const std::string base = "http://127.0.0.1:" + std::to_string(port);
    const std::string openai_base = base + "/v1";
    const std::string ollama_base = want_openai ? base + "/ollama/v1" : base + "/v1";
    const std::string executable = executable_path(argc > 0 ? argv[0] : nullptr);

    Json environment = Json::object();
    if (claude) {
        environment["ANTHROPIC_BASE_URL"] = base;
        environment["ANTHROPIC_API_KEY"] = "camoai-local";
    }
    if (codex || cursor || cline) {
        environment["OPENAI_BASE_URL"] = openai_base;
        environment["OPENAI_API_KEY"] = "camoai-local";
    }
    if (ollama && !(codex || cursor || cline)) {
        environment["OPENAI_BASE_URL"] = ollama_base;
    }
    if (!claude && !codex && !cursor && !cline && !ollama) {
        environment["OPENAI_BASE_URL"] = openai_base;
    }

    std::vector<std::string> provider_keys;
    if (want_openai) provider_keys.emplace_back("OPENAI_API_KEY");
    if (want_anthropic) provider_keys.emplace_back("ANTHROPIC_API_KEY");

    Json report = Json::object();
    report["config_path"] = display_path;
    report["written"] = !options.dry_run;
    report["port"] = port;
    report["base_url"] = base;
    report["openai_base_url"] = openai_base;
    report["default_provider"] = default_provider;
    report["providers"] = [&] {
        Json list = Json::array();
        for (const auto& entry : providers.items()) list.push_back(entry.key());
        return list;
    }();
    report["provider_api_keys"] = provider_keys;
    report["environment"] = environment;
    Json tool_report = Json::array();
    for (const auto& tool : tools) {
        Json entry = Json{{"id", tool.id}, {"name", tool.name},
                          {"detected", tool.detected}, {"selected", tool.selected}};
        if (!tool.executable.empty()) entry["executable"] = tool.executable;
        if (!tool.marker.empty()) entry["marker"] = tool.marker;
        tool_report.push_back(std::move(entry));
    }
    report["tools"] = std::move(tool_report);
    if (cursor) {
        const std::string command = "CAMOAI_CONFIG=" + shell_quote(display_path) + " " +
                                    shell_quote(executable) + " cursor-hook";
        report["cursor_hook"] = Json{{"version", 1},
                                     {"hooks", Json{{"beforeSubmitPrompt",
                                                     Json::array({Json{{"command", command}}})}}}};
    }

    if (options.json) {
        std::cout << report.dump(2) << '\n';
        return 0;
    }

    std::cout << (options.dry_run ? "Would write configuration: " : "Wrote configuration: ")
              << display_path << '\n';
    std::cout << "Start CamoAI:\n";
    for (const auto& key : provider_keys)
        std::cout << "  export " << key << "=...   # your upstream provider key\n";
    std::cout << "  export CAMOAI_CONFIG=" << shell_quote(display_path) << '\n'
              << "  camoai\n";

    if (!environment.empty()) {
        std::cout << "\nClient environment (run in the client terminal):\n";
        for (const auto& [key, value] : environment.items())
            std::cout << "  export " << key << "=" << value.get<std::string>() << '\n';
    }

    if (claude) {
        std::cout << "\nClaude Code:\n"
                  << "  export ANTHROPIC_BASE_URL=" << base << '\n'
                  << "  export ANTHROPIC_API_KEY=camoai-local\n"
                  << "  claude\n";
    }
    if (codex) {
        std::cout << "\nCodex CLI - merge into ~/.codex/config.toml:\n"
                  << "model_provider = \"camoai\"\n\n"
                  << "[model_providers.camoai]\n"
                  << "name = \"CamoAI\"\n"
                  << "base_url = \"" << openai_base << "\"\n"
                  << "wire_api = \"responses\"\n"
                  << "supports_websockets = true\n"
                  << "requires_openai_auth = false\n"
                  << "\nOr use environment overrides:\n"
                  << "  export OPENAI_BASE_URL=" << openai_base << '\n'
                  << "  export OPENAI_API_KEY=camoai-local\n";
    }
    if (cline) {
        std::cout << "\nCline:\n"
                  << "  export OPENAI_BASE_URL=" << openai_base << '\n'
                  << "  export OPENAI_API_KEY=camoai-local\n"
                  << "  cline auth openai -m gpt-4o -k local -b " << openai_base << '\n';
    }
    if (cursor) {
        std::cout << "\nCursor:\n"
                  << "  export OPENAI_BASE_URL=" << openai_base << '\n'
                  << "  Native Cursor inference through CamoAI is unverified; for prompt checks add this user hook:\n"
                  << "  " << report["cursor_hook"].dump() << '\n';
    }
    if (ollama) {
        std::cout << "\nOllama:\n"
                  << "  provider \"ollama\" forwards to http://127.0.0.1:11434/v1\n"
                  << "  use base URL " << ollama_base << '\n'
                  << "  export OPENAI_BASE_URL=" << openai_base << '\n';
    }
    if (claude && !want_openai && !want_ollama) {
        std::cout << "\nNote: only Claude Code is selected, so default_provider is anthropic. "
                     "The /v1/chat/completions route is not usable with the Anthropic API; "
                     "select an OpenAI-compatible client to configure it.\n";
    }
    return 0;
}

} // namespace camo::init_detail

namespace camo {
inline int init_command(int argc, char** argv) {
    return init_detail::init_command(argc, argv);
}
} // namespace camo
