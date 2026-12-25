// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <curl/curl.h>

#include <algorithm>
#include <cstddef>
#include <string_view>

namespace camo {

struct UploadObservation {
    curl_off_t sent = 0;
    bool measured = false;

    void observe(curl_off_t attempt_sent, bool attempt_measured) {
        if (!attempt_measured) return;
        measured = true;
        sent = std::max(sent, attempt_sent);
    }

    std::string_view outcome(std::size_t payload_size) const {
        if (!measured) return "unknown";
        if (sent == 0) return "failed";
        if (sent < static_cast<curl_off_t>(payload_size)) return "partial";
        return "forwarded";
    }
};

} // namespace camo
