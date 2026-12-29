// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include "app/config.hpp"
#include "core/errors.hpp"
#include "api/mcp.hpp"
#include "api/protocol.hpp"

#include <expected>
#include <string>
#include <string_view>

namespace camo::adapters {

struct PreparedRequest {
    std::string payload;
    bool streaming;
    std::string model;
    std::string effort;
    bool fast_path = false;
};

struct ScanResult {
    bool blocked = false;
    std::string preview;
    std::vector<Detection> spans;
};

struct ChatCompletionsAdapter {
    static bool prepare(Json& body, Masking& masking);
    static void restore(Json& response, Masking& masking);
};

struct ResponsesAdapter {
    static bool prepare(Json& body, Masking& masking);
    static void restore(Json& response, Masking& masking);
};

struct MessagesAdapter {
    static bool prepare(Json& body, Masking& masking);
    static void restore(Json& response, Masking& masking);
};

struct GeminiAdapter {
    static bool prepare(Json& body, Masking& masking);
    static void restore(Json& response, Masking& masking);
};

struct McpAdapter {
    static bool prepare(Json& body, Masking& masking);
    static void protect(Json& response, Masking& masking, const Json& id);
};

std::expected<PreparedRequest, RequestError>
prepare(std::string_view input, Api api, Operation operation, Masking& masking,
        RequestTelemetry* telemetry = nullptr);

void restore(Api api, Json& response, Masking& masking);

ScanResult scan_text(Masking& masking, std::string_view text);

} // namespace camo::adapters
