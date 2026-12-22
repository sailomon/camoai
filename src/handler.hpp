// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include "client.hpp"
#include "config.hpp"
#include "management.hpp"

#include <atomic>
#include <curl/curl.h>
#include <memory>

namespace camo {

class StreamPool;

void handle_request(const std::shared_ptr<Client>& connection,
                    const std::shared_ptr<const Config>& config, CURL* curl,
                    std::atomic_uint& active, Management& management, StreamPool& streams);

} // namespace camo
