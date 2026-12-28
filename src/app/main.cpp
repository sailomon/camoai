// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "app/config.hpp"
#include "app/init.hpp"
#include "app/server.hpp"
#include "app/offline.hpp"
#include "ops/diagnostics.hpp"

#include <curl/curl.h>

#include <csignal>
#include <iostream>
#include <stdexcept>
#include <string_view>

namespace {

struct CurlRuntime {
    CurlRuntime() {
        if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK) {
            throw std::runtime_error("Cannot initialize libcurl");
        }
    }

    ~CurlRuntime() { curl_global_cleanup(); }
};

} // namespace

int main(int argc, char** argv) {
    if (argc > 1 && std::string_view(argv[1]) == "init")
        return camo::init_command(argc, argv);
    if (argc > 1 && (std::string_view(argv[1]) == "doctor" || std::string_view(argv[1]) == "benchmark"))
        return camo::diagnostics(argc,argv);
    if (argc > 1 && std::string_view(argv[1]) != "--help") return camo::offline(argc, argv);
    if (argc > 1) std::cout << "camoai init [--config PATH] [--port PORT] [--yes] [--force] [--dry-run] [--json]\n"
                               "camoai doctor [--config PATH] [--json]\n"
                               "camoai benchmark [--config PATH] [--file PATH] [--iterations N] [--warmup N] [--json]\n"
                               "camoai cursor-hook < event.json\n";
    if (argc != 1) {
        std::cout << "camoai scan (--stdin | --file PATH) [--config PATH] [--json]\n"
                     "camoai config validate [--config PATH] [--json] [--strict]\n";
        std::cout << "CamoAI - local text Chat Completions privacy proxy\n"
                     "Configuration: CAMOAI_CONFIG, CAMOAI_HOST, CAMOAI_PORT, CAMOAI_UPSTREAM, CAMOAI_API_KEY\n";
        return std::string_view(argv[1]) == "--help" && argc == 2 ? 0 : 1;
    }
    std::signal(SIGPIPE, SIG_IGN);
    try {
        const CurlRuntime runtime;
        auto config = camo::config_from_env();
        camo::serve(config);
    } catch (const std::exception& error) {
        std::cerr << "CamoAI: " << error.what() << '\n';
        return 1;
    }
}
