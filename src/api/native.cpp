// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "core/constants.hpp"
#include "masking/media.hpp"
#include "api/protocol.hpp"

namespace camo {
namespace {

using json_policy::opaque_field;
using json_policy::signed_block;

struct PathPop {
    std::vector<std::string>& path;
    ~PathPop() { path.pop_back(); }
};

bool is_media_object(const Json& value) {
    if (!value.is_object()) return false;
    if (value.contains("inlineData") || value.contains("fileData") ||
        value.contains("inline_data") || value.contains("file_data")) return true;
    const auto type = value.find("type");
    if (type == value.end() || !type->is_string()) return false;
    const auto& kind = type->get_ref<const std::string&>();
    return kind == "image" || kind == "document" || kind == "input_image" ||
        kind == "input_file" || kind == "input_audio" || kind == "image_url" ||
        kind == "audio" || kind == "video" || kind == "file";
}

void mask_values_impl(Json& value, Masking& masking, bool decode_tools,
                      bool tool_result, bool data_object, bool& saw_media,
                      std::vector<std::string>& path, bool credential_context = false) {
    if (value.is_string()) {
        const auto raw = value.get_ref<const std::string&>();
        if (credential_context) {
            const auto protected_value = masking.mask_credential(raw);
            value = protected_value != raw ? protected_value : masking.mask(raw);
        } else value = masking.mask(raw);
    } else if (value.is_number() && credential_context) {
        const auto raw = value.dump();
        const auto protected_value = masking.mask_credential(raw);
        if (protected_value != raw) value = protected_value;
    } else if (value.is_array()) {
        const bool had_items = !value.empty();
        Json kept = Json::array();
        for (std::size_t index = 0; index < value.size(); ++index) {
            Json item = std::move(value[index]);
            if (is_media_object(item)) {
                saw_media = true;
                const bool safe = media::inspect(item, masking);
                if (!masking.shadow() && (masking.privacy.media == PrivacySettings::Media::strip || !safe)) continue;
                kept.push_back(std::move(item));
                continue;
            }
            path.push_back(std::to_string(index));
            PathPop guard{path};
            mask_values_impl(item, masking, decode_tools, tool_result, data_object, saw_media, path,
                             credential_context);
            kept.push_back(std::move(item));
        }
        value = std::move(kept);
        if (had_items && value.empty())
            throw std::invalid_argument("Unsupported media-only content");
    } else if (value.is_object()) {
        if (is_media_object(value)) {
            if (masking.shadow()) { media::inspect(value, masking); return; }
            throw std::invalid_argument("Unsupported media");
        }
        auto type = value.find("type");
        tool_result = tool_result || value.contains("functionResponse") || value.contains("function_response") || (type != value.end() && (*type == "tool_result" ||
            *type == "function_call_output" || *type == "custom_tool_call_output" ||
            *type == "mcp_call_output")) || (value.contains("role") && value.at("role") == "tool");
        if (signed_block(value)) {
            // Editing signed history invalidates the provider's signature.
            for (const auto& [key, field] : value.items()) {
                if (!field.is_string()) throw std::invalid_argument("Invalid signed history");
                const auto& text = field.get_ref<const std::string&>();
                path.push_back(key);
                PathPop path_guard{path};
                if (!masking.shadow() && !data_object && masking.privacy.unknown_fields == PrivacySettings::UnknownFields::reject &&
                    !json_policy::known_field(key))
                    throw std::invalid_argument("Unsupported request field");
                masking.protect_field(key,ProtectedField::Kind::key);
                masking.protect_field(text,ProtectedField::Kind::signed_history);
                const bool nested_credential = credential_context || masking.is_credential_field(key);
                if (nested_credential) {
                    const auto protected_value = masking.mask_credential(text);
                    if (protected_value != text) throw ProtectedField(ProtectedField::Kind::signed_history);
                }
                if ((data_object || tool_result)) {
                    if (const auto* context = masking.json_context_field(key, path)) {
                        const auto protected_value = masking.mask_context(text, context->action, context->name);
                        if (protected_value != text) throw ProtectedField(ProtectedField::Kind::signed_history);
                    }
                }
            }
            return;
        }
        std::vector<std::string> erase_keys;
        for (auto& [key, item] : value.items()) {
            if (is_media_object(item)) {
                saw_media = true;
                const bool safe = media::inspect(item, masking);
                if (!masking.shadow() && (masking.privacy.media == PrivacySettings::Media::strip || !safe)) erase_keys.push_back(key);
                continue;
            }
            masking.protect_field(key,ProtectedField::Kind::key);
            if (!masking.shadow() && !data_object && masking.privacy.unknown_fields == PrivacySettings::UnknownFields::reject &&
                !json_policy::known_field(key))
                throw std::invalid_argument("Unsupported request field");
            if (opaque_field(key) && item.is_string()) {
                masking.protect_field(item.get_ref<const std::string&>(),ProtectedField::Kind::opaque);
                continue;
            }
            const bool nested_credential = credential_context || masking.is_credential_field(key);
            if ((item.is_string() || item.is_number()) && nested_credential) {
                const auto raw = item.is_string() ? item.get<std::string>() : item.dump();
                const auto protected_value = masking.mask_credential(raw);
                if (protected_value != raw) {
                    item = protected_value;
                    continue;
                }
            }
            path.push_back(key);
            PathPop path_guard{path};
            if ((data_object || tool_result) && (item.is_string() || item.is_number())) {
                if (const auto* field = masking.json_context_field(key, path)) {
                    const auto raw = item.is_string() ? item.get<std::string>() : item.dump();
                    item = masking.mask_context(raw, field->action, field->name);
                    continue;
                }
            }
            // Tool input can itself be a serialized JSON document. Decode once so
            // escaped characters cannot hide secrets from the detectors.
            if (decode_tools && item.is_string() && (key == "arguments" || key == "output" ||
                (key == "content" && tool_result))) {
                const auto& text = item.get_ref<const std::string&>();
                const auto first = text.find_first_not_of(" \t\n\r");
                if (first != std::string::npos && (text[first] == '{' || text[first] == '[')) {
                    Json embedded;
                    try {
                        embedded = parse_json(text);
                    } catch (const Json::parse_error&) {
                        // A tool may return ordinary text starting with punctuation.
                        if (key == "arguments") throw;
                    }
                    if (embedded.is_structured()) {
                        std::vector<std::string> embedded_path;
                        mask_values_impl(embedded, masking, false, tool_result, true, saw_media,
                                         embedded_path, nested_credential);
                        item = embedded.dump();
                        continue;
                    }
                }
            }
            const bool nested_data = data_object || key == "arguments" || key == "output" ||
                key == "args" || key == "properties" || key == "parameters" || key == "metadata" ||
                key == "input_schema" || key == "json_schema" || key == "response_schema" ||
                key == "responseSchema" || key == "schema" || key == "output_schema" ||
                key == "inputSchema" || key == "outputSchema" ||
                key == "capabilities" || (key == "input" && item.is_object()) ||
                (key == "content" && tool_result);
            const bool collection = item.is_array() && !item.empty();
            mask_values_impl(item, masking, decode_tools, tool_result, nested_data, saw_media, path,
                             nested_credential);
            if (collection && item.empty() && (key == "content" || key == "parts"))
                throw std::invalid_argument("Unsupported media-only content");
        }
        for (const auto& key : erase_keys) value.erase(key);
    }
}

bool mask_values(Json& value, Masking& masking) {
    std::vector<std::string> path;
    bool saw_media = false;
    mask_values_impl(value, masking, true, false, false, saw_media, path);
    return saw_media;
}

} // namespace

void mask_tool_fields(Json& value, Masking& masking) {
    if (mask_values(value, masking) && !masking.shadow() &&
        masking.privacy.media == PrivacySettings::Media::reject)
        throw std::invalid_argument("Unsupported media");
}

bool mask_native(Json& body, Masking& masking, Api api) {
    if (api == Api::gemini) {
        if (!body.at("contents").is_array()) throw std::invalid_argument("Missing contents");
        if (mask_values(body, masking) && !masking.shadow() && masking.privacy.media == PrivacySettings::Media::reject)
            throw std::invalid_argument("Unsupported media");
        return false;
    }
    if (!body.is_object() || !body.at("model").is_string() || body.at("model").get_ref<const std::string&>().empty()) {
        throw std::invalid_argument("Invalid model");
    }
    masking.protect_field(body.at("model").get_ref<const std::string&>(),ProtectedField::Kind::identifier);
    const auto& input = body.at(api == Api::messages ? "messages" : "input");
    if (!input.is_array() && !(api == Api::responses && input.is_string())) {
        throw std::invalid_argument("Unsupported input");
    }
    if (mask_values(body, masking) && !masking.shadow() && masking.privacy.media == PrivacySettings::Media::reject)
        throw std::invalid_argument("Unsupported media");
    return body.value("stream", false);
}

void restore_arguments(Json& value, Masking& masking, const std::string& tool, bool encoded) {
    if (!masking.restore_enabled()) return;
    const auto& rules = masking.restore_rules;
    if (!rules.allows(tool, "arguments", true) || (masking.scoped() && tool.empty())) return;
    if (encoded && value.is_string()) {
        auto args = Json::parse(value.get_ref<const std::string&>(), nullptr, false);
        if (args.is_discarded()) {
            if (!masking.scoped()) {
                std::string pending;
                value = masking.restore_fragment(value.get_ref<const std::string&>(), pending, true, true);
            }
            return;
        }
        restore_arguments(args, masking, tool, false);
        value = args.dump();
    } else if (value.is_string()) {
        value = masking.restore(value.get_ref<const std::string&>());
    } else if (value.is_structured()) {
        for (auto& [key, child] : value.items())
            if (rules.allows(tool, key, true)) restore_arguments(child, masking, tool, false);
    }
}

void restore_native(Json& body, Masking& masking) {
    if (!masking.restore_enabled()) return;
    if (body.is_string()) {
        if (masking.restore_rules.text) body = masking.restore(body.get_ref<const std::string&>());
    } else if (body.is_structured()) {
        if (signed_block(body)) return;
        for (auto& [name, item] : body.items()) {
            if (name == "arguments" || name == "args" || (name == "input" && body.contains("name"))) {
                restore_arguments(item, masking, body.value("name", ""), name == "arguments");
            } else if (opaque_field(name) || name == "name") {
                continue;
            } else {
                restore_native(item, masking);
            }
        }
    }
}

void SseResponse::gemini_event(std::string_view data) {
    auto chunk = parse_json(data);
    capture_usage(chunk, input_tokens, output_tokens);
    if (!chunk.is_object() || !chunk.contains("candidates")) {
        restore_native(chunk, masking_);
        return emit_json(chunk);
    }
    auto& candidates = chunk.at("candidates");
    if (!candidates.is_array()) {
        chunk.erase("candidates");
        restore_native(chunk, masking_);
        return emit_json(chunk);
    }
    Json kept = Json::array();
    for (auto& candidate : candidates) {
        if (!candidate.is_object()) continue;
        std::size_t index = 0;
        if (candidate.contains("index")) {
            const auto& value = candidate.at("index");
            if (!value.is_number_integer()) continue;
            if (value.is_number_unsigned()) {
                const auto raw = value.get<Json::number_unsigned_t>();
                if (raw >= choice_limit) throw std::invalid_argument("Invalid candidate");
                index = static_cast<std::size_t>(raw);
            } else {
                const auto raw = value.get<Json::number_integer_t>();
                if (raw < 0) continue;
                if (static_cast<Json::number_unsigned_t>(raw) >= choice_limit)
                    throw std::invalid_argument("Invalid candidate");
                index = static_cast<std::size_t>(raw);
            }
        }
        auto& pending = pending_[index].content;
        if (candidate.contains("content")) {
            auto& content = candidate.at("content");
            if (!content.is_object()) {
                candidate.erase("content");
            } else if (content.contains("parts")) {
                auto& parts = content.at("parts");
                if (!parts.is_array()) {
                    content.erase("parts");
                } else {
                    Json kept_parts = Json::array();
                    for (auto& part : parts) {
                        if (!part.is_object()) continue;
                        if (part.contains("text")) {
                            if (!part.at("text").is_string()) {
                                part.erase("text");
                                if (!part.empty()) kept_parts.push_back(std::move(part));
                                continue;
                            }
                            auto& text = part.at("text").get_ref<std::string&>();
                            if (masking_.restore_rules.text) text = masking_.restore_fragment(text, pending, false);
                        } else {
                            restore_native(part, masking_);
                        }
                        kept_parts.push_back(std::move(part));
                    }
                    parts = std::move(kept_parts);
                }
            }
        }
        if (candidate.contains("finishReason") && !pending.empty()) {
            if (!candidate.contains("content") || !candidate.at("content").is_object())
                candidate["content"] = Json::object();
            auto& content = candidate.at("content");
            if (!content.contains("parts") || !content.at("parts").is_array())
                content["parts"] = Json::array();
            content["role"] = "model";
            content["parts"].push_back({{"text",masking_.restore_fragment({}, pending, true)}});
        }
        kept.push_back(std::move(candidate));
    }
    candidates = std::move(kept);
    emit_json(chunk);
}

void SseResponse::native_event(std::string_view event, std::string_view data) {
    auto chunk = parse_json(data);
    capture_usage(chunk, input_tokens, output_tokens);
    const auto send = [&](const Json& value, std::string_view event_name) {
        emit_((event_name.empty() ? "" : std::string(event_name) + "\n") + "data: " + value.dump() + "\n\n");
    };
    if (!chunk.is_object() || !chunk.contains("type") || !chunk.at("type").is_string()) return;
    const auto type = chunk.at("type").get<std::string>();
    const bool messages = api_ == Api::messages;
    const bool terminal = messages ? type == "message_stop" :
        type == "response.completed" || type == "response.incomplete" || type == "response.failed";
    const bool error = type == "error" || type == "response.failed";
    if (error) {
        fragments_.clear();
        names_.clear();
        send(chunk, event);
        done_ = true;
        return;
    }

    const auto slot_key = [messages](const Json& event) {
        return messages
            ? Json::array({event.value("index", 0u), event.value("content_block_index", 0)}).dump()
            : std::to_string(event.value("output_index", 0u));
    };
    const auto slot = slot_key(chunk);
    if (masking_.scoped() && (type == "content_block_start" || type == "response.output_item.added")) {
        const auto block = messages ? "content_block" : "item";
        if (names_.contains(slot)) throw std::invalid_argument("Duplicate active output slot");
        if (names_.size() >= limits::max_pending_deltas) throw std::length_error("Too many tools");
        std::string name = chunk.value(block, Json::object()).value("name", "");
        auto lease = budget_.lease(name.size(), "Tool names too large");
        names_.emplace(slot, NativeName{std::move(name), std::move(lease)});
    }
    const bool delta = messages ? type == "content_block_delta" : type.ends_with(".delta");
    if (delta && chunk.contains("delta")) {
        auto& payload = chunk.at("delta");
        if (messages ? !payload.is_object() : (!payload.is_string() && !payload.is_structured())) return;
        std::string field;
        if (messages) {
            for (auto name : {"text", "partial_json"}) {
                if (payload.contains(name)) field = name;
            }
        }
        if ((!messages && payload.is_string()) || (!field.empty() && payload.at(field).is_string())) {
            const auto key = messages ? slot :
                Json::array({type, chunk.value("output_index", 0), chunk.value("content_index", 0), chunk.value("summary_index", 0),
                             chunk.value("item_id", "")}).dump();
            auto& text = (messages ? payload.at(field) : payload).get_ref<std::string&>();
            std::string pending;
            ByteBudget::Lease lease;
            if (auto previous = fragments_.find(key); previous != fragments_.end()) {
                pending = std::move(previous->second.pending);
                lease = std::move(previous->second.lease);
                fragments_.erase(previous);
            }
            const bool escaped = field == "partial_json" || (type == "response.function_call_arguments.delta" || type == "response.mcp_call_arguments.delta");
            if (escaped && masking_.scoped() && masking_.restore_rules.arguments) {
                lease.grow(budget_, text.size(), "Tool arguments too large");
                pending += text;
                text.clear();
            } else if (escaped ? masking_.restore_rules.arguments : masking_.restore_rules.text) {
                text = masking_.restore_fragment(text, pending, false, escaped);
            }
            if (!pending.empty()) {
                if (fragments_.size() >= limits::max_pending_deltas) throw std::length_error("Too many pending deltas");
                auto copy = chunk;
                if (messages) copy["delta"][field] = pending;
                else copy["delta"] = pending;
                fragments_.emplace(key, Fragment{std::move(pending), std::move(copy),
                                                 std::string(event), std::move(lease)});
            }
        }
    } else {
        for (auto it = fragments_.begin(); it != fragments_.end();) {
            auto& fragment = it->second;
            const bool end_block = messages && type == "content_block_stop" &&
                chunk.value("index", 0u) == fragment.chunk.value("index", 0u) &&
                (!chunk.contains("content_block_index") ||
                 chunk.value("content_block_index", 0) == fragment.chunk.value("content_block_index", 0));
            const bool end_output = !messages && type.ends_with(".done") &&
                chunk.value("output_index", 0) == fragment.chunk.value("output_index", 0) &&
                (type == "response.output_item.done" ||
                 (fragment.chunk.at("type") == type.substr(0, type.size() - 5) + ".delta" &&
                  chunk.value("content_index", 0) == fragment.chunk.value("content_index", 0) &&
                  chunk.value("summary_index", 0) == fragment.chunk.value("summary_index", 0)));
            if (terminal || end_block || end_output) {
                auto& part = fragment.chunk.at("delta");
                if (masking_.scoped() && (messages ? part.contains("partial_json") :
                    fragment.chunk.at("type").get<std::string>().ends_with("_arguments.delta"))) {
                    const auto id = slot_key(fragment.chunk);
                    fragment.lease.release();
                    if (names_.contains(id))
                        restore_arguments(messages ? part.at("partial_json") : part, masking_, names_.at(id).value, true);
                }
                send(fragment.chunk, fragment.event);
                it = fragments_.erase(it);
            } else {
                ++it;
            }
        }
        if (masking_.scoped() && chunk.contains("arguments") && names_.contains(slot))
            restore_arguments(chunk.at("arguments"), masking_, names_.at(slot).value, true);
        else restore_native(chunk, masking_);
        if (type == "content_block_stop" || type == "response.output_item.done") {
            if (messages && !chunk.contains("content_block_index")) {
                const auto prefix = "[" + std::to_string(chunk.value("index", 0u)) + ",";
                for (auto it = names_.lower_bound(prefix);
                     it != names_.end() && it->first.starts_with(prefix);)
                    it = names_.erase(it);
            } else {
                names_.erase(slot);
            }
        }
    }
    if (terminal) {
        fragments_.clear();
        names_.clear();
    }
    send(chunk, event);
    if (terminal) done_ = true;
}

} // namespace camo
