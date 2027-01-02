// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "app/config_parse.hpp"
#include "core/json.hpp"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <exception>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace {

bool controlled(const std::exception& error, const char* operation) {
    if (dynamic_cast<const std::invalid_argument*>(&error) ||
        dynamic_cast<const std::length_error*>(&error) ||
        dynamic_cast<const std::runtime_error*>(&error))
        return true;
    std::fprintf(stderr, "unexpected exception in %s: %s\n", operation, error.what());
    return false;
}

template <typename Fn>
bool attempt(const char* operation, Fn&& fn) {
    try {
        fn();
        return true;
    } catch (const std::exception& error) {
        if (!controlled(error, operation)) std::abort();
        return false;
    } catch (...) {
        std::fprintf(stderr, "unexpected non-standard exception in %s\n", operation);
        std::abort();
    }
}

void check_issues(const camo::Json& settings) {
    std::vector<std::string> issues;
    if (!attempt("collect_issues", [&] {
            issues = camo::config_parse::collect_issues(settings);
        }))
        return;
    std::vector<std::string> repeated;
    if (!attempt("collect_issues", [&] {
            repeated = camo::config_parse::collect_issues(settings);
        }) ||
        repeated != issues)
        std::abort();
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, std::size_t size) {
    if (!data || size == 0 || size > 64 * 1024) return 0;
    const std::string_view content(reinterpret_cast<const char*>(data), size);

    camo::Json arbitrary;
    if (attempt("Json::parse", [&] {
            arbitrary = camo::Json::parse(content, nullptr, false);
        }) &&
        !arbitrary.is_discarded())
        check_issues(arbitrary);

    std::optional<camo::Json> settings;
    if (!attempt("parse_settings_content", [&] {
            settings = camo::config_parse::parse_settings_content(content);
        }))
        return 0;
    if (!settings || !settings->is_object()) std::abort();

    check_issues(*settings);
    if (settings->contains("server"))
        (void)attempt("parse_server", [&] {
            (void)camo::config_parse::parse_server(settings->at("server"));
        });
    if (settings->contains("management"))
        (void)attempt("parse_management", [&] {
            (void)camo::config_parse::parse_management(settings->at("management"));
        });
    if (settings->contains("gateway"))
        (void)attempt("parse_gateway", [&] {
            (void)camo::config_parse::parse_gateway(settings->at("gateway"));
        });
    if (settings->contains("privacy"))
        (void)attempt("parse_privacy", [&] {
            (void)camo::config_parse::parse_privacy(settings->at("privacy"));
        });
    return 0;
}
