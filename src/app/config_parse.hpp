// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include "app/config.hpp"
#include "core/json.hpp"
#include "core/json_policy.hpp"

#include <vector>

namespace camo::config_parse {

using Json = camo::Json;

std::string env_value(const char* name, const char* fallback = "");
Json parse_settings_content(std::string_view content);
Json load_settings_file(const char* path);
ServerSettings parse_server(Json options);
ManagementSettings parse_management(Json options);
GatewaySettings parse_gateway(Json options);
PrivacySettings parse_privacy(Json options);
Provider make_provider(std::string base, std::string key);
Provider parse_provider(const Json& entry);

std::vector<std::string> collect_issues(const Json& settings);

} // namespace camo::config_parse
