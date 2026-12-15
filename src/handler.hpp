#pragma once

#include "client.hpp"
#include "config.hpp"
#include "management.hpp"

#include <atomic>
#include <curl/curl.h>
#include <memory>

namespace camo {

void handle_request(const std::shared_ptr<Client>& connection, CURL* curl, const Config& config,
                    std::atomic_uint& active, Management& management);

} // namespace camo
