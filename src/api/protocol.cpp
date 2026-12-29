// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "core/constants.hpp"
#include "masking/media.hpp"
#include "api/protocol.hpp"

#include <algorithm>
#include <stdexcept>
#include <utility>

namespace camo {
namespace {

void require(bool condition) {
    if (!condition) throw std::invalid_argument("Unsupported Chat Completions payload");
}

bool flag(const Json& value) {
    require(value.is_boolean());
    return value.get<bool>();
}

bool allowed_role(const Json& role) {
    return role == "system" || role == "developer" || role == "user" || role == "assistant";
}

bool media_part_type(const Json& part) {
    if (!part.is_object()) return false;
    const auto type = part.find("type");
    if (type == part.end() || !type->is_string()) return false;
    const auto& kind = type->get_ref<const std::string&>();
    return kind == "image_url" || kind == "input_image" || kind == "input_file" ||
        kind == "input_audio" || kind == "image" || kind == "document" ||
        kind == "audio" || kind == "file";
}

void mask_string(Json& value, Masking& masking) {
    require(value.is_string());
    value = masking.mask(value.get_ref<const std::string&>());
}

void restore_field(Json& object, const char* field, Masking& masking) {
    auto value = object.find(field);
    if (value != object.end() && !value->is_null()) {
        require(value->is_string());
        *value = masking.restore(value->get_ref<const std::string&>());
    }
}

void restore_delta(Json& delta, const char* field, std::string& pending,
                   bool final, Masking& masking) {
    auto value = delta.find(field);
    if (value != delta.end() && !value->is_null()) {
        require(value->is_string());
        *value = masking.restore_fragment(value->get_ref<const std::string&>(), pending, final);
    } else if (final && !pending.empty()) {
        delta[field] = masking.restore_fragment({}, pending, true);
    }
}

const Json& choices(const Json& payload) {
    require(payload.is_object() && !payload.contains("error"));
    const auto& result = payload.at("choices");
    require(result.is_array() && result.size() <= choice_limit);
    return result;
}

std::string string_field(const Json& object, const char* key) {
    if (!object.is_object()) return {};
    const auto it = object.find(key);
    if (it == object.end() || !it->is_string()) return {};
    return it->get<std::string>();
}

std::string scalar_field(const Json& object, const char* key) {
    if (!object.is_object()) return {};
    const auto it = object.find(key);
    if (it == object.end() || it->is_null()) return {};
    if (it->is_string()) return it->get<std::string>();
    if (it->is_number()) return it->dump();
    return {};
}

bool tool_index(const Json& tool, std::size_t& index) {
    if (!tool.is_object() || !tool.contains("index")) return false;
    const auto& value = tool.at("index");
    if (!value.is_number_integer()) return false;
    if (value.is_number_unsigned()) {
        const auto raw = value.get<Json::number_unsigned_t>();
        if (raw >= limits::max_pending_deltas) return false;
        index = static_cast<std::size_t>(raw);
        return true;
    }
    const auto raw = value.get<Json::number_integer_t>();
    if (raw < 0 || static_cast<Json::number_unsigned_t>(raw) >= limits::max_pending_deltas)
        return false;
    index = static_cast<std::size_t>(raw);
    return true;
}

} // namespace

std::string normalize_telemetry_value(std::string_view value, std::size_t limit) {
    auto space = [](unsigned char c) {
        return c == ' ' || c == '\t' || c == '\n' || c == '\r';
    };
    while (!value.empty() && space(static_cast<unsigned char>(value.front()))) value.remove_prefix(1);
    while (!value.empty() && space(static_cast<unsigned char>(value.back()))) value.remove_suffix(1);
    if (!limit) return {};
    std::string out;
    out.reserve(std::min(value.size(), limit));
    for (std::size_t i = 0; i < value.size();) {
        const unsigned char c = static_cast<unsigned char>(value[i]);
        if (c < 0x20 || c == 0x7f) { ++i; continue; }
        std::size_t length = 1;
        if (c >= 0x80) {
            if ((c & 0xe0) == 0xc0) length = 2;
            else if ((c & 0xf0) == 0xe0) length = 3;
            else if ((c & 0xf8) == 0xf0) length = 4;
            else { ++i; continue; }
            if (i + length > value.size()) break;
            bool valid = true;
            for (std::size_t j = 1; j < length; ++j) {
                const unsigned char next = static_cast<unsigned char>(value[i + j]);
                if ((next & 0xc0) != 0x80) { valid = false; break; }
            }
            if (!valid) { ++i; continue; }
        }
        if (out.size() + length > limit) break;
        out.append(value.data() + i, length);
        i += length;
    }
    while (!out.empty() && space(static_cast<unsigned char>(out.back()))) out.pop_back();
    return out;
}

RequestTelemetry request_telemetry(const Json& body, Api api) {
    RequestTelemetry result;
    if (!body.is_object()) return result;
    auto model = [&] {
        result.model = normalize_telemetry_value(string_field(body, "model"), limits::max_model_name_bytes);
    };
    switch (api) {
        case Api::chat:
            model();
            result.effort = normalize_telemetry_value(string_field(body, "reasoning_effort"), limits::max_effort_bytes);
            break;
        case Api::responses: {
            model();
            const auto reasoning = body.find("reasoning");
            if (reasoning != body.end() && reasoning->is_object())
                result.effort = normalize_telemetry_value(string_field(*reasoning, "effort"), limits::max_effort_bytes);
            if (result.effort.empty())
                result.effort = normalize_telemetry_value(string_field(body, "reasoning_effort"), limits::max_effort_bytes);
            break;
        }
        case Api::messages: {
            model();
            const auto output = body.find("output_config");
            if (output != body.end() && output->is_object())
                result.effort = normalize_telemetry_value(string_field(*output, "effort"), limits::max_effort_bytes);
            if (result.effort.empty()) {
                const auto thinking = body.find("thinking");
                if (thinking != body.end() && thinking->is_object()) {
                    result.effort = normalize_telemetry_value(string_field(*thinking, "type"), limits::max_effort_bytes);
                    if (result.effort.empty())
                        result.effort = normalize_telemetry_value(scalar_field(*thinking, "budget_tokens"), limits::max_effort_bytes);
                }
            }
            break;
        }
        case Api::gemini: {
            // Gemini selects its model from the URL path rather than the body.
            const auto generation = body.find("generationConfig");
            if (generation != body.end() && generation->is_object()) {
                const auto thinking = generation->find("thinkingConfig");
                if (thinking != generation->end() && thinking->is_object()) {
                    result.effort = normalize_telemetry_value(string_field(*thinking, "thinkingLevel"), limits::max_effort_bytes);
                    if (result.effort.empty())
                        result.effort = normalize_telemetry_value(scalar_field(*thinking, "thinkingBudget"), limits::max_effort_bytes);
                }
            }
            break;
        }
        case Api::mcp:
            break;
    }
    return result;
}

void sanitize_telemetry(RequestTelemetry& telemetry, Masking& masking) {
    if (!masking.shadow()) return;
    auto safe = [&](std::string& value) {
        if (value.empty()) return;
        try {
            const auto errors = masking.counts.shadow_errors;
            const bool sensitive = masking.contains_secret(value);
            if (sensitive || masking.counts.shadow_errors != errors) value.clear();
        } catch (...) {
            value.clear();
        }
    };
    safe(telemetry.model);
    safe(telemetry.effort);
}

Json parse_json(std::string_view input) {
    return Json::parse(input, [](int depth, Json::parse_event_t, Json&) {
        require(depth <= limits::max_json_depth);
        return true;
    });
}

bool mask_request(Json& request, Masking& masking) {
    require(request.is_object());
    require(request.contains("model") && request.at("model").is_string());
    const auto& model = request.at("model").get_ref<const std::string&>();
    require(!model.empty() && model.size() <= limits::max_model_name_bytes &&
            model.find_first_not_of(camo::characters::model_name) == std::string::npos);
    masking.protect_field(model,ProtectedField::Kind::identifier);

    require(request.contains("messages"));
    auto& messages = request.at("messages");
    require(messages.is_array() && !messages.empty());
    const bool streaming = request.contains("stream") && flag(request.at("stream"));

    for (auto& [key, value] : request.items()) {
        if (key == "model" || key == "messages" || key == "stream") continue;
        if (key == "tools" || key == "tool_choice" || key == "response_format") {
            if (key == "tools") require(value.is_array() && !value.empty());
            mask_tool_fields(value, masking);
        } else if (key == "parallel_tool_calls") {
            require(value.is_boolean());
        } else if (key == "stream_options") {
            require(streaming && value.is_object());
            for (const auto& [option, setting] : value.items()) {
                require((option == "include_usage" || option == "include_obfuscation") &&
                        setting.is_boolean());
            }
        } else if (key == "stop") {
            if (value.is_array()) {
                require(value.size() <= limits::max_stop_sequences);
                for (auto& stop : value) mask_string(stop, masking);
            } else if (!value.is_null()) {
                mask_string(value, masking);
            }
        } else if (key == "temperature" || key == "top_p" || key == "frequency_penalty" ||
                   key == "presence_penalty") {
            require(value.is_number() || value.is_null());
        } else if (key == "max_tokens" || key == "max_completion_tokens" || key == "seed") {
            require(value.is_number_integer() || value.is_null());
        } else if (key == "n") {
            require(value.is_number_integer() && value >= 1 && value <= choice_limit);
        } else if (key == "reasoning_effort") {
            require(value.is_string() || value.is_null());
            if (value.is_string()) {
                const auto& raw = value.get_ref<const std::string&>();
                require(raw.size() <= limits::max_effort_bytes);
                auto normalized = normalize_telemetry_value(raw, limits::max_effort_bytes);
                require(!normalized.empty() &&
                        normalized.find_first_not_of(characters::provider_name) == std::string::npos);
                masking.protect_field(normalized, ProtectedField::Kind::identifier);
                if (!masking.shadow()) value = std::move(normalized);
            }
        } else {
            require(false);
        }
    }

    bool saw_media = false;
    bool media_only = false;
    for (auto& message : messages) {
        require(message.is_object());
        require(message.contains("role") && message.at("role").is_string());
        const auto& role = message.at("role");
        require(allowed_role(role) || role == "tool");
        for (const auto& [key, field] : message.items()) {
            require(key == "role" || key == "content" || (key == "tool_call_id" && role == "tool") ||
                    (key == "tool_calls" && role == "assistant"));
        }
        if (message.contains("tool_calls")) require(message.at("tool_calls").is_array());
        if (!message.contains("content") || message.at("content").is_null()) require(message.contains("tool_calls"));
        else if (message.at("content").is_array()) {
            auto& content = message.at("content");
            const bool had_parts = !content.empty();
            Json kept = Json::array();
            for (auto& part : content) {
                require(part.is_object() && part.contains("type") && part.at("type").is_string());
                if (part.at("type") == "text") {
                    require(part.contains("text") && part.at("text").is_string());
                    kept.push_back(part);
                } else if (media_part_type(part)) {
                    saw_media = true;
                    const bool safe = media::inspect(part, masking);
                    if (!masking.shadow() && (masking.privacy.media == PrivacySettings::Media::strip || !safe)) continue;
                    kept.push_back(std::move(part));
                } else {
                    require(false);
                }
            }
            content = std::move(kept);
            if (had_parts && content.empty()) media_only = true;
        } else require(message.at("content").is_string());
        if (role == "tool") mask_tool_fields(message, masking);
        else {
            if (message.contains("content")) mask_tool_fields(message.at("content"), masking);
            if (message.contains("tool_calls")) mask_tool_fields(message.at("tool_calls"), masking);
        }
    }
    if (media_only && !masking.shadow()) throw std::invalid_argument("Unsupported media-only content");
    if (saw_media && !masking.shadow() && masking.privacy.media == PrivacySettings::Media::reject)
        throw std::invalid_argument("Unsupported media");
    return streaming;
}

void restore_response(Json& response, Masking& masking) {
    choices(response);
    for (auto& choice : response.at("choices")) {
        auto& message = choice.at("message");
        require(message.is_object());
        if (masking.restore_rules.text) {
            restore_field(message, "content", masking);
            restore_field(message, "refusal", masking);
        }
        if (masking.restore_rules.arguments && message.contains("tool_calls") && message.at("tool_calls").is_array()) {
            for (auto& call : message.at("tool_calls")) {
                if (!call.is_object() || !call.contains("function") || !call.at("function").is_object()) continue;
                auto& fn = call.at("function");
                if (!fn.contains("arguments")) continue;
                const auto name = fn.contains("name") && fn.at("name").is_string()
                    ? fn.at("name").get<std::string>() : std::string();
                restore_arguments(fn.at("arguments"), masking, name, true);
            }
        }
    }
}

namespace {

std::uint64_t usage_number(const Json& object, const char* key) {
    if (!object.is_object()) return 0;
    const auto it = object.find(key);
    if (it == object.end()) return 0;
    if (it->is_number_unsigned()) return it->get<std::uint64_t>();
    if (it->is_number_integer()) {
        const auto value = it->get<std::int64_t>();
        return value > 0 ? static_cast<std::uint64_t>(value) : 0;
    }
    return 0;
}

void capture_usage_object(const Json& usage, std::uint64_t& input, std::uint64_t& output) {
    if (!usage.is_object()) return;
    input = std::max({input, usage_number(usage, "prompt_tokens"), usage_number(usage, "input_tokens"),
                      usage_number(usage, "promptTokenCount")});
    output = std::max({output, usage_number(usage, "completion_tokens"), usage_number(usage, "output_tokens"),
                       usage_number(usage, "candidatesTokenCount")});
}

} // namespace

void capture_usage(const Json& payload, std::uint64_t& input, std::uint64_t& output) {
    if (!payload.is_object()) return;
    if (const auto it = payload.find("usage"); it != payload.end()) capture_usage_object(*it, input, output);
    if (const auto it = payload.find("usageMetadata"); it != payload.end()) capture_usage_object(*it, input, output);
    for (const auto* wrapper : {"message", "response"}) {
        const auto it = payload.find(wrapper);
        if (it == payload.end() || !it->is_object()) continue;
        const auto usage = it->find("usage");
        if (usage != it->end()) capture_usage_object(*usage, input, output);
    }
}

void ShadowUsageParser::feed(std::string_view bytes) {
    std::size_t pos = 0;
    while (pos < bytes.size()) {
        if (skip_lf_) {
            skip_lf_ = false;
            if (bytes[pos] == '\n') { ++pos; continue; }
        }
        const auto newline = bytes.find_first_of("\r\n", pos);
        const auto stop = newline == std::string_view::npos ? bytes.size() : newline;
        if (stop > pos) {
            const auto length = stop - pos;
            if (!skipping_ && line_.size() + length <= limit_)
                line_.append(bytes.data() + pos, length);
            else {
                line_.clear();
                skipping_ = true;
            }
            pos = stop;
        }
        if (newline == std::string_view::npos) return;
        const char delimiter = bytes[pos++];
        if (!skipping_) line(line_);
        line_.clear();
        skipping_ = false;
        skip_lf_ = delimiter == '\r';
    }
}

void ShadowUsageParser::line(std::string_view value) {
    if (!value.starts_with("data:")) return;
    value.remove_prefix(5);
    if (value.starts_with(' ')) value.remove_prefix(1);
    if (value.empty() || value == "[DONE]") return;
    try {
        const auto payload = Json::parse(value, nullptr, false);
        if (!payload.is_discarded()) capture_usage(payload, input_tokens, output_tokens);
    } catch (...) {
    }
}

SseResponse::SseResponse(Masking& masking, Emit emit, Api api, std::size_t event_limit)
    : masking_(masking), emit_(std::move(emit)), api_(api), budget_(event_limit),
      framer_(event_limit,
              [this](std::string_view event_line, std::string_view data) { process_event(event_line, data); },
              [this] { emit_(": keepalive\n\n"); },
              [this] { return done_; }) {}

void SseResponse::feed(std::string_view bytes) {
    if (done_) return;
    try {
        framer_.feed(bytes);
    } catch (...) {
        framer_.reset();
        for (auto& pending : pending_) pending.reset();
        fragments_.clear();
        names_.clear();
        throw;
    }
}

void SseResponse::emit_json(const Json& chunk) {
    emit_("data: " + chunk.dump() + "\n\n");
}

void SseResponse::flush_arguments(Pending& pending, Json& delta) {
    for (auto& [i, part] : pending.arguments) {
        if (part.empty()) continue;
        if (!delta.contains("tool_calls") || !delta.at("tool_calls").is_array())
            delta["tool_calls"] = Json::array();
        Json value = part;
        if (masking_.scoped()) restore_arguments(value, masking_, pending.names[i], true);
        delta["tool_calls"].push_back({{"index",i},{"function",{{"arguments",value}}}});
    }
    pending.clear_streaming();
}

void SseResponse::process_event(std::string_view event_line, std::string_view data) {
    if (api_ == Api::gemini) return gemini_event(data);
    if (api_ != Api::chat) return native_event(event_line, data);
    if (process_chat_event_fast(data)) return;
    if (data == "[DONE]") {
        auto leftover = Json::array();
        for (std::size_t index = 0; index < pending_.size(); ++index) {
            auto& pending = pending_[index];
            auto delta = Json::object();
            flush_arguments(pending, delta);
            if (pending.content.empty() && pending.refusal.empty() && delta.empty()) continue;
            if (masking_.restore_rules.text) {
                restore_delta(delta, "content", pending.content, true, masking_);
                restore_delta(delta, "refusal", pending.refusal, true, masking_);
            }
            leftover.push_back({{"index", index}, {"delta", std::move(delta)}, {"finish_reason", nullptr}});
        }
        if (!leftover.empty()) {
            last_metadata_["choices"] = std::move(leftover);
            emit_json(last_metadata_);
        }
        emit_("data: [DONE]\n\n");
        done_ = true;
        return;
    }

    auto chunk = parse_json(data);
    capture_usage(chunk, input_tokens, output_tokens);
    choices(chunk);
    for (auto& choice : chunk.at("choices")) {
        const auto& index = choice.at("index");
        require(index.is_number_integer() && index >= 0 && index < choice_limit);
        auto& pending = pending_[index.get<std::size_t>()];
        auto& delta = choice.at("delta");
        const bool final = choice.contains("finish_reason") && !choice.at("finish_reason").is_null();
        if (final && delta.is_null()) delta = Json::object();
        require(delta.is_object());
        if (masking_.restore_rules.text) {
            restore_delta(delta, "content", pending.content, final, masking_);
            restore_delta(delta, "refusal", pending.refusal, final, masking_);
        }
        if (delta.contains("tool_calls")) {
            auto& calls = delta.at("tool_calls");
            if (!calls.is_array()) {
                delta.erase("tool_calls");
            } else {
                Json kept = Json::array();
                for (auto& tool : calls) {
                    std::size_t i = 0;
                    if (!tool_index(tool, i)) continue;
                    if (tool.contains("function")) {
                        auto& fn = tool.at("function");
                        if (!fn.is_object()) {
                            tool.erase("function");
                        } else {
                            if (fn.contains("name") && !fn.at("name").is_string()) fn.erase("name");
                            if (fn.contains("arguments") && !fn.at("arguments").is_string())
                                fn.erase("arguments");
                        }
                    }
                    kept.push_back(std::move(tool));
                }
                calls = std::move(kept);
            }
        }
        if (delta.contains("tool_calls") && delta.at("tool_calls").is_array()) {
            for (auto& tool : delta.at("tool_calls")) {
                std::size_t i = 0;
                if (!tool_index(tool, i)) continue;
                if (tool.contains("function") && tool.at("function").is_object()) {
                    auto& fn = tool.at("function");
                    if (fn.contains("name") && fn.at("name").is_string()) {
                        const auto& name = fn.at("name").get_ref<const std::string&>();
                        if (masking_.scoped() && !name.empty()) {
                            pending.name_leases[i].grow(budget_, name.size(), "Tool name too large");
                            pending.names[i] += name;
                        }
                    }
                    if (fn.contains("arguments") && fn.at("arguments").is_string()) {
                        auto& args = fn.at("arguments").get_ref<std::string&>();
                        if (!masking_.restore_rules.arguments) continue;
                        if (masking_.scoped()) {
                            pending.argument_leases[i].grow(budget_, args.size(), "Tool arguments too large");
                            pending.arguments[i] += args;
                            args.clear();
                        } else args = masking_.restore_fragment(args, pending.arguments[i], final, true);
                    }
                }
            }
        }
        if (final) flush_arguments(pending, delta);
    }
    for (const auto* key : {"id", "object", "created", "model", "system_fingerprint", "service_tier"}) {
        const auto field = chunk.find(key);
        if (field != chunk.end()) last_metadata_[key] = *field;
    }
    emit_json(chunk);
}

} // namespace camo
