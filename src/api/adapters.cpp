// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "api/adapters.hpp"
#include "api/fast_response.hpp"

#include <stdexcept>

namespace camo::adapters {
namespace {
PreparedRequest shadow_prepared(std::string_view input, Operation operation) {
    bool streaming = false;
    try {
        const auto body = Json::parse(input, nullptr, false);
        if (!body.is_discarded() && body.is_object()) {
            const auto it = body.find("stream");
            if (it != body.end() && it->is_boolean()) streaming = it->get<bool>();
        }
    } catch (...) {
    }
    if (operation != Operation::generate) streaming = false;
    return PreparedRequest{std::string(input), streaming, {}, {}};
}
} // namespace

bool ChatCompletionsAdapter::prepare(Json& body, Masking& masking) {
    return mask_request(body, masking);
}

void ChatCompletionsAdapter::restore(Json& response, Masking& masking) {
    restore_response(response, masking);
}

bool ResponsesAdapter::prepare(Json& body, Masking& masking) {
    return mask_native(body, masking, Api::responses);
}

void ResponsesAdapter::restore(Json& response, Masking& masking) {
    restore_native(response, masking);
}

bool MessagesAdapter::prepare(Json& body, Masking& masking) {
    return mask_native(body, masking, Api::messages);
}

void MessagesAdapter::restore(Json& response, Masking& masking) {
    restore_native(response, masking);
}

bool GeminiAdapter::prepare(Json& body, Masking& masking) {
    return mask_native(body, masking, Api::gemini);
}

void GeminiAdapter::restore(Json& response, Masking& masking) {
    restore_native(response, masking);
}

bool McpAdapter::prepare(Json& body, Masking& masking) {
    return prepare_mcp(body, masking);
}

void McpAdapter::protect(Json& response, Masking& masking, const Json& id) {
    protect_mcp_result(response, masking, id);
}

std::expected<PreparedRequest, RequestError>
prepare(std::string_view input, Api api, Operation operation, Masking& masking,
        RequestTelemetry* telemetry) {
    using errors::invalid;
    if (telemetry) *telemetry = {};
    try {
        if (api == Api::chat && !masking.shadow() && masking.decode_depth == 0) {
            std::string payload;
            std::string model;
            if (prepare_chat_request_fast(input, masking, payload, model)) {
                RequestTelemetry extracted;
                extracted.model = normalize_telemetry_value(model, limits::max_model_name_bytes);
                if (telemetry) *telemetry = extracted;
                return PreparedRequest{std::move(payload), false, std::move(extracted.model),
                                       std::move(extracted.effort)};
            }
        }
        auto body = parse_json(input);
        bool streaming = false;
        switch (api) {
            case Api::chat: streaming = ChatCompletionsAdapter::prepare(body, masking); break;
            case Api::responses: streaming = ResponsesAdapter::prepare(body, masking); break;
            case Api::messages: streaming = MessagesAdapter::prepare(body, masking); break;
            case Api::gemini: streaming = GeminiAdapter::prepare(body, masking); break;
            case Api::mcp: streaming = McpAdapter::prepare(body, masking); break;
        }
        if (streaming && operation != Operation::generate) return std::unexpected(invalid);
        masking.inspect_encoded(body);
        auto extracted = request_telemetry(body, api);
        sanitize_telemetry(extracted, masking);
        if (telemetry) *telemetry = extracted;
        return PreparedRequest{body.dump(), streaming, std::move(extracted.model), std::move(extracted.effort)};
    } catch (const ToolInjection&) {
        if (masking.shadow()) {
            ++masking.counts.would_blocked;
            return shadow_prepared(input, operation);
        }
        return std::unexpected(errors::injection);
    } catch (const ProtectedField& field) {
        if (masking.shadow()) {
            ++masking.counts.would_blocked;
            return shadow_prepared(input, operation);
        }
        return std::unexpected(errors::field(field.kind));
    } catch (const PolicyBlocked&) {
        if (masking.shadow()) {
            ++masking.counts.would_blocked;
            return shadow_prepared(input, operation);
        }
        return std::unexpected(errors::policy);
    } catch (const InferenceFailed&) {
        if (masking.shadow()) {
            ++masking.counts.shadow_errors;
            return shadow_prepared(input, operation);
        }
        return std::unexpected(errors::detector);
    } catch (const Json::exception&) {
        return std::unexpected(invalid);
    } catch (const std::invalid_argument&) {
        return std::unexpected(invalid);
    } catch (const std::length_error&) {
        return std::unexpected(invalid);
    }
}

void restore(Api api, Json& response, Masking& masking) {
    switch (api) {
        case Api::chat: ChatCompletionsAdapter::restore(response, masking); break;
        case Api::responses: ResponsesAdapter::restore(response, masking); break;
        case Api::messages: MessagesAdapter::restore(response, masking); break;
        case Api::gemini: GeminiAdapter::restore(response, masking); break;
        case Api::mcp: throw std::invalid_argument("MCP results use protect_mcp_result");
    }
}

ScanResult scan_text(Masking& masking, std::string_view text) {
    try {
        std::vector<Detection> spans;
        auto preview = masking.mask(text, true, &spans);
        if (masking.decode_depth) masking.inspect_encoded(preview);
        return {false, std::move(preview), std::move(spans)};
    } catch (const PolicyBlocked&) {
        return {true, {}, {}};
    }
}

} // namespace camo::adapters
