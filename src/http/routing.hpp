// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include "app/config.hpp"
#include "core/errors.hpp"
#include "masking/masking.hpp"

#include <expected>
#include <string>
#include <string_view>

namespace camo::routing {

struct Scope {
    std::string target;
    std::string project;
    std::string application;
    const Patterns* project_rules = nullptr;
    const Patterns* app_rules = nullptr;
};

enum class ManagementKind { none, logs, audit, traces, stats, version };

std::expected<Scope, RequestError> parse_scope(std::string target, const Config& config);
ManagementKind management_kind(std::string_view path);
bool is_discovery_target(std::string_view target);
bool local_host(std::string_view host, unsigned short port);
bool media_is(std::string_view header, std::string_view expected);
bool valid_model_query(std::string_view query, const Masking& masking);

} // namespace camo::routing
