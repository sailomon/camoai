// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#pragma once
#include "masking/media.hpp"
#include "api/protocol.hpp"

namespace camo {
// Stateless MCP over HTTP. Treat results as untrusted tool output, never restore
// arguments into a result or forward client credentials to the tool server.
inline bool is_mcp_media(const Json& node) {
    if (!node.is_object()) return false;
    const auto type = node.value("type", Json());
    if (type == "image" || type == "audio" || type == "resource")
        return node.contains("data") || node.contains("blob");
    return node.contains("uri") && node.contains("blob");
}

inline void inspect_mcp_impl(Json& node, Masking& masking, bool result, unsigned depth,
                             bool data_object, bool& saw_media, std::vector<std::string>& path,
                             bool credential_context = false) {
    if (result && node.is_array()) check_tool_blocks(node, masking);
    if (depth > 64) throw std::invalid_argument("MCP nesting limit");
    if (node.is_string()) {
        auto& text = node.get_ref<std::string&>();
        if (result) masking.check_tool(text);
        if (credential_context) {
            const auto protected_value = masking.mask_credential(text);
            text = protected_value != text ? protected_value : masking.mask(text);
        } else text = masking.mask(text);
    } else if (node.is_number() && credential_context) {
        const auto raw = node.dump();
        if (result) masking.check_tool(raw);
        const auto protected_value = masking.mask_credential(raw);
        if (protected_value != raw) node = protected_value;
    } else if (node.is_structured()) {
        if (!masking.shadow() && is_mcp_media(node)) throw std::invalid_argument("Unsupported MCP binary content");
        if (node.is_array()) {
            const bool had_items = !node.empty();
            Json kept = Json::array();
            for (std::size_t index = 0; index < node.size(); ++index) {
                Json item = std::move(node[index]);
                if (is_mcp_media(item)) {
                    saw_media = true;
                    const bool safe = media::inspect(item, masking, true);
                    if (!masking.shadow() && (masking.privacy.media == PrivacySettings::Media::strip || !safe)) continue;
                    kept.push_back(std::move(item));
                    continue;
                }
                path.push_back(std::to_string(index));
                struct Pop { std::vector<std::string>& path; ~Pop() { path.pop_back(); } } pop{path};
                inspect_mcp_impl(item, masking, result, depth + 1, data_object, saw_media, path,
                                 credential_context);
                kept.push_back(std::move(item));
            }
            node = std::move(kept);
            if (had_items && node.empty()) throw std::invalid_argument("Unsupported media-only content");
            return;
        }
        std::vector<std::string> erase_keys;
        for (auto& [key,value] : node.items()) {
            if (is_mcp_media(value)) {
                saw_media = true;
                const bool safe = media::inspect(value, masking, true);
                if (!masking.shadow() && (masking.privacy.media == PrivacySettings::Media::strip || !safe)) erase_keys.push_back(key);
                continue;
            }
            masking.protect_field(key,ProtectedField::Kind::key);
            if (!masking.shadow() && !data_object && masking.privacy.unknown_fields == PrivacySettings::UnknownFields::reject &&
                !json_policy::known_field(key))
                throw std::invalid_argument("Unsupported MCP field");
            const bool nested_credential = credential_context || masking.is_credential_field(key);
            if ((value.is_string() || value.is_number()) && nested_credential) {
                const auto raw = value.is_string() ? value.get<std::string>() : value.dump();
                if (result) masking.check_tool(raw);
                const auto protected_value = masking.mask_credential(raw);
                if (protected_value != raw) {
                    value = protected_value;
                    continue;
                }
            }
            path.push_back(key);
            struct Pop { std::vector<std::string>& path; ~Pop() { path.pop_back(); } } pop{path};
            if ((data_object || result) && (value.is_string() || value.is_number())) {
                if (const auto* field = masking.json_context_field(key, path)) {
                    const auto raw = value.is_string() ? value.get<std::string>() : value.dump();
                    if (result) masking.check_tool(raw);
                    value = masking.mask_context(raw, field->action, field->name);
                    continue;
                }
            }
            const bool nested = data_object || key == "arguments" || key == "structuredContent" ||
                key == "metadata" || key == "_meta" || key == "capabilities" ||
                key == "inputSchema" || key == "outputSchema" || key == "schema";
            if (key == "arguments" && value.is_string()) {
                const auto& text = value.get_ref<const std::string&>();
                const auto first = text.find_first_not_of(" \t\n\r");
                if (first != std::string::npos && (text[first] == '{' || text[first] == '[')) {
                    Json embedded;
                    try {
                        embedded = parse_json(text);
                    } catch (const Json::parse_error&) {
                        throw;
                    }
                    std::vector<std::string> embedded_path;
                    inspect_mcp_impl(embedded, masking, result, depth + 1, true, saw_media,
                                     embedded_path, nested_credential);
                    value = embedded.dump();
                    continue;
                }
            }
            inspect_mcp_impl(value, masking, result, depth + 1, nested, saw_media, path,
                             nested_credential);
        }
        for (const auto& key : erase_keys) node.erase(key);
    }
}

inline bool inspect_mcp(Json& node, Masking& masking, bool result, unsigned depth = 0,
                        bool data_object = false) {
    std::vector<std::string> path;
    bool saw_media = false;
    inspect_mcp_impl(node, masking, result, depth, data_object, saw_media, path);
    return saw_media;
}
inline bool prepare_mcp(Json& body, Masking& masking) {
    if (!body.is_object() || body.at("jsonrpc") != "2.0" || body.size() > 4) throw std::invalid_argument("Invalid MCP request");
    for (auto& [k,v] : body.items()) if (k != "jsonrpc" && k != "id" && k != "method" && k != "params") throw std::invalid_argument("Unexpected MCP field");
    const auto method = body.at("method").get<std::string>();
    if (method != "initialize" && method != "notifications/initialized" && method != "ping" && method != "tools/list" && method != "tools/call")
        throw std::invalid_argument("Unsupported MCP method");
    if (method == "notifications/initialized") {
        if (body.contains("id")) throw std::invalid_argument("Notification with id");
    } else {
        auto& id = body.at("id");
        if (!id.is_number_integer() && !id.is_string()) throw std::invalid_argument("Invalid MCP id");
        masking.protect_field(id.dump(),ProtectedField::Kind::identifier);
    }
    if (method == "tools/call") {
        auto& p = body.at("params");
        if (!p.at("name").is_string() || p.at("name").empty() || (p.contains("arguments") && !p.at("arguments").is_object()))
            throw std::invalid_argument("Invalid tool call");
        masking.protect_field(p.at("name").get<std::string>(),ProtectedField::Kind::identifier);
    }
    if (body.contains("params")) {
        if (!body.at("params").is_object()) throw std::invalid_argument("Invalid MCP params");
        if (inspect_mcp(body.at("params"), masking, false) && !masking.shadow() &&
            masking.privacy.media == PrivacySettings::Media::reject)
            throw std::invalid_argument("Unsupported MCP binary content");
    }
    return false;
}
inline void protect_mcp_result(Json& body, Masking& masking, const Json& id) {
    if (id.is_null() || body.at("jsonrpc") != "2.0" || body.at("id") != id || body.size() != 3 ||
        body.contains("result") == body.contains("error")) throw std::invalid_argument("Invalid MCP result");
    auto& result = body.at(body.contains("result") ? "result" : "error");
    if (!result.is_object()) throw std::invalid_argument("Invalid MCP result body");
    if (inspect_mcp(result, masking, true) && !masking.shadow() &&
        masking.privacy.media == PrivacySettings::Media::reject)
        throw std::invalid_argument("Unsupported MCP binary content");
    masking.inspect_encoded(result);
}
}
