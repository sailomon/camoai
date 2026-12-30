// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include "http/client.hpp"
#include "app/config.hpp"
#include "ops/management.hpp"

#include <boost/beast/http.hpp>

#include <memory>

namespace camo::routes {

bool handle_management(const std::shared_ptr<Client>& client, Management& management,
                       const ManagementSettings& settings,
                       const boost::beast::http::request<boost::beast::http::string_body>& request,
                       unsigned active, unsigned active_streams);

bool handle_inspect(const std::shared_ptr<Client>& client, const Config& config, std::string_view body);
bool handle_doctor(const std::shared_ptr<Client>& client, const Config& config, std::string_view body);

bool handle_discovery(const std::shared_ptr<Client>& client, const Config& config,
                      Management& management,
                      const boost::beast::http::request<boost::beast::http::string_body>& request);

} // namespace camo::routes
