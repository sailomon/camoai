#pragma once
#include "protocol.hpp"

namespace camo {
// Stateless MCP over HTTP. Treat results as untrusted tool output, never restore
// arguments into a result or forward client credentials to the tool server.
inline void inspect_mcp(Json& node, Masking& masking, bool result, unsigned depth = 0,
                        bool data_object = false) {
    if (result && node.is_array()) check_tool_blocks(node, masking);
    if (depth > 64) throw std::invalid_argument("MCP nesting limit");
    if (node.is_string()) {
        auto& text = node.get_ref<std::string&>();
        if (result) masking.check_tool(text);
        text = masking.mask(text);
    } else if (node.is_structured()) {
        if (node.is_object() && (node.contains("blob") || node.contains("data") &&
            (node.value("type",Json()) == "image" || node.value("type",Json()) == "audio")))
            throw std::invalid_argument("Unsupported MCP binary content");
        for (auto& [key,value] : node.items()) {
            if (node.is_object()) {
                masking.protect_field(key,ProtectedField::Kind::key);
                if (!data_object && masking.privacy.unknown_fields == PrivacySettings::UnknownFields::reject &&
                    !json_policy::known_field(key))
                    throw std::invalid_argument("Unsupported MCP field");
                if ((value.is_string() || value.is_number()) && masking.is_credential_field(key)) {
                    const auto raw = value.is_string() ? value.get<std::string>() : value.dump();
                    if (result) masking.check_tool(raw);
                    const auto protected_value = masking.mask_credential(raw);
                    if (protected_value != raw) {
                        value = protected_value;
                        continue;
                    }
                }
            }
            inspect_mcp(value,masking,result,depth+1,
                        data_object || key == "arguments" || key == "structuredContent" ||
                        key == "metadata" || key == "_meta" || key == "capabilities" ||
                        key == "inputSchema" || key == "outputSchema" || key == "schema");
        }
    }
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
        inspect_mcp(body.at("params"),masking,false);
    }
    return false;
}
inline void protect_mcp_result(Json& body, Masking& masking, const Json& id) {
    if (id.is_null() || body.at("jsonrpc") != "2.0" || body.at("id") != id || body.size() != 3 ||
        body.contains("result") == body.contains("error")) throw std::invalid_argument("Invalid MCP result");
    auto& result = body.at(body.contains("result") ? "result" : "error");
    if (!result.is_object()) throw std::invalid_argument("Invalid MCP result body");
    inspect_mcp(result,masking,true);
    masking.inspect_encoded(result);
}
}
