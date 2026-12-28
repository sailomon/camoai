// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include "core/json.hpp"
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

namespace camo {

struct PrivacySettings {
    enum class UnknownFields { inspect, reject };
    enum class Media { inspect, reject, strip };
    UnknownFields unknown_fields = UnknownFields::inspect;
    Media media = Media::inspect;
    std::vector<std::string> ocr_command;
    unsigned ocr_timeout_ms = 5000;
    unsigned ocr_max_output_bytes = 1024 * 1024;
    std::string profile;
    bool repeated_mentions = true;
    bool relax_strict_detection = false;
    bool operator==(const PrivacySettings&) const = default;
};

namespace json_policy {

// Protocol fields understood by the HTTP, WebSocket, MCP and Gemini adapters.
// Free-form tool arguments, outputs and schema properties are handled as data.
inline bool known_field(std::string_view key) {
    static const std::unordered_set<std::string_view> names{
        "model", "messages", "input", "contents", "stream", "stream_options",
        "stream_id", "generate", "sequence_number",
        "include_usage", "include_obfuscation", "stop", "temperature", "top_p",
        "frequency_penalty", "presence_penalty", "max_tokens", "max_completion_tokens",
        "seed", "n", "tools", "tool_choice", "parallel_tool_calls", "response_format",
        "system", "instructions", "previous_response_id", "background", "metadata",
        "include", "reasoning", "text", "format", "jsonrpc", "id", "method", "params",
        "name", "arguments", "args", "description", "parameters", "properties",
        "required", "type", "function", "role", "content", "refusal", "tool_calls",
        "tool_call_id", "call_id", "tool_use_id", "status", "output", "output_text",
        "input_text", "parts", "inlineData", "fileData", "inline_data", "file_data",
        "file", "image", "document", "input_image", "input_file", "input_audio",
        "tool_result", "tool_use", "function_call", "function_call_output",
        "custom_tool_call", "custom_tool_call_output", "mcp_call", "mcp_call_output",
        "thinking", "redacted_thinking", "signature", "thoughtSignature",
        "encrypted_content", "summary", "reasoning_content", "annotations", "citations",
        "usage", "service_tier", "system_fingerprint", "max_output_tokens", "store", "truncation", "user",
        "top_logprobs", "logprobs", "logit_bias", "modalities", "audio", "prediction",
        "web_search_options", "prompt_cache_key", "safety_identifier", "max_tool_calls",
        "conversation", "prompt", "functions",
        "stop_sequences", "cache_control", "source", "title", "context", "media_type",
        "data", "url", "blob", "mimeType", "uri", "mime_type", "content_type",
        "filename", "file_url", "file_uri", "imageUri", "fileUri", "base64", "bytes",
        "video", "functionResponse",
        "function_response", "functionCall", "functionDeclarations", "toolConfig",
        "systemInstruction", "generationConfig", "safetySettings", "candidates",
        "promptFeedback", "usageMetadata", "modelVersion", "finishReason", "index",
        "response", "error", "result", "code", "message", "isError", "structuredContent", "item",
        "items", "additionalProperties", "enum", "oneOf", "anyOf", "default",
        "nullable", "minimum", "maximum", "minItems", "maxItems", "uniqueItems",
        "propertyOrdering", "control", "json_schema", "strict", "choice", "slug",
        "display_name", "codex_models", "call", "tool",
        "reasoning_effort", "verbosity", "delta", "finish_reason", "choices", "object", "created",
        "input_schema", "top_k", "disable_parallel_tool_use", "budget_tokens", "mcp_servers",
        "container", "effort", "generate_summary", "output_index", "content_index", "summary_text",
        "summary_index", "item_id", "partial_json", "content_block", "content_block_index",
        "content_block_start", "content_block_delta", "content_block_stop", "message_stop",
        "phase", "client_metadata", "output_schema", "response_schema",
        "maxOutputTokens", "topP", "topK", "candidateCount", "stopSequences", "presencePenalty",
        "frequencyPenalty", "responseMimeType", "responseSchema", "responseModalities",
        "thinkingConfig", "thinkingLevel", "thinkingBudget", "includeThoughts", "output_config", "category", "threshold",
        "probability", "severity", "functionCallingConfig", "mode", "allowedFunctionNames",
        "retrievalConfig", "cachedContent", "executableCode", "codeExecutionResult", "language",
        "outcome", "videoMetadata", "startOffset", "endOffset", "fps", "responseLogprobs",
        "logprobsResult", "tokenCount", "googleSearch",
        "codeExecution", "safetyRatings", "blockReason", "responseId",
        "protocolVersion", "capabilities", "clientInfo", "version", "websiteUrl", "icons", "src",
        "sizes", "roots", "listChanged", "sampling", "resources", "prompts", "logging",
        "elicitation", "cursor", "_meta", "serverInfo", "nextCursor", "resource",
        "resourceLink", "progressToken", "experimental", "tasks", "task", "supports",
        "schema", "is_error", "enabled", "thought", "inputSchema", "outputSchema",
        "image_url", "detail", "file_id", "cache_creation", "cache_read_input_tokens"
    };
    return names.contains(key);
}

inline bool opaque_field(std::string_view key) {
    return key == "encrypted_content" || key == "signature" || key == "thoughtSignature";
}

inline bool signed_block(const camo::Json& value) {
    return value.contains("type") &&
        (value.at("type") == "redacted_thinking" ||
         (value.at("type") == "thinking" && value.contains("signature")));
}

} // namespace json_policy
} // namespace camo
