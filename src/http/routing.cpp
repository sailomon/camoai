// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "http/routing.hpp"
#include "core/constants.hpp"

#include <boost/beast/core.hpp>

namespace camo::routing {

std::expected<Scope, RequestError> parse_scope(std::string target, const Config& config) {
    Scope scope;
    scope.target = std::move(target);
    if (scope.target.starts_with("/projects/")) {
        auto slash = scope.target.find('/', 10);
        if (slash == std::string::npos) return std::unexpected(errors::not_found);
        scope.project = scope.target.substr(10, slash - 10);
        const auto project = config.projects.find(scope.project);
        if (project == config.projects.end()) return std::unexpected(errors::not_found);
        scope.project_rules = &project->second;
        scope.target.erase(0, slash);
    }
    if (scope.target.starts_with("/apps/")) {
        auto slash = scope.target.find('/', 6);
        if (slash == std::string::npos) return std::unexpected(errors::not_found);
        scope.application = scope.target.substr(6, slash - 6);
        const auto app = config.applications.find(scope.application);
        if (app == config.applications.end()) return std::unexpected(errors::not_found);
        scope.app_rules = &app->second;
        scope.target.erase(0, slash);
    }
    return scope;
}

ManagementKind management_kind(std::string_view path) {
    if (path == "/logs" || path == "/logs/stream") return ManagementKind::logs;
    if (path == "/audit" || path == "/audit/stream") return ManagementKind::audit;
    if (path == "/traces" || path == "/traces/stream") return ManagementKind::traces;
    if (path == "/stats") return ManagementKind::stats;
    if (path == "/version") return ManagementKind::version;
    return ManagementKind::none;
}

bool is_discovery_target(std::string_view target) {
    return target.starts_with("/discovery");
}

bool local_host(std::string_view host, unsigned short port) {
    const auto port_suffix = ":" + std::to_string(port);
    return boost::beast::iequals(host, "localhost") ||
           boost::beast::iequals(host, "localhost" + port_suffix) ||
           host == defaults::loopback_address || host == defaults::loopback_address + port_suffix;
}

bool media_is(std::string_view header, std::string_view expected) {
    auto type = header.substr(0, header.find(';'));
    const auto first = type.find_first_not_of(" \t");
    if (first == std::string_view::npos) return false;
    type = type.substr(first, type.find_last_not_of(" \t") - first + 1);
    return boost::beast::iequals(type, expected);
}

bool valid_model_query(std::string_view query, const Masking& masking) {
    while (!query.empty()) {
        const auto separator = query.find('&');
        const auto pair = query.substr(0, separator);
        const auto equal = pair.find('=');
        if (equal == std::string_view::npos) return false;
        const auto name = pair.substr(0, equal);
        const auto value = pair.substr(equal + 1);
        if (name != "limit" && name != "before_id" && name != "after_id" && name != "beta") return false;
        if (value.empty() || value.find_first_not_of(characters::model_query_value) != std::string_view::npos)
            return false;
        masking.protect_field(value, ProtectedField::Kind::identifier);
        if (separator == std::string_view::npos) break;
        query.remove_prefix(separator + 1);
    }
    return true;
}

} // namespace camo::routing
