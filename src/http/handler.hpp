// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include "http/client.hpp"
#include "app/config.hpp"
#include "ops/management.hpp"

#include <atomic>
#include <cstddef>
#include <curl/curl.h>
#include <functional>
#include <memory>

namespace camo {

class StreamPool;

struct ConnectionStats {
    unsigned active = 0;
    unsigned keep_alive_clients = 0;
    std::size_t keep_alive_buffer_bytes = 0;
};

using ConnectionStatsProvider = std::function<ConnectionStats()>;

void handle_request(const std::shared_ptr<Client>& connection,
                    const std::shared_ptr<const Config>& config, CURL* curl,
                    std::atomic_uint& active, Management& management, StreamPool& streams,
                    const ConnectionStatsProvider& connection_stats,
                    const ConfigReloadCallback& reload = {});

} // namespace camo
