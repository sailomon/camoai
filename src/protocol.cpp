#include "constants.hpp"
#include "protocol.hpp"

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

} // namespace

Json parse_json(std::string_view input) {
    return Json::parse(input, [](int depth, Json::parse_event_t, Json&) {
        require(depth <= limits::max_json_depth);
        return true;
    });
}

bool mask_request(Json& request, Masking& masking) {
    require(request.is_object());
    const auto& model = request.at("model").get_ref<const std::string&>();
    require(!model.empty() && model.size() <= limits::max_model_name_bytes &&
            model.find_first_not_of(camo::characters::model_name) == std::string::npos);
    masking.protect_field(model,ProtectedField::Kind::identifier);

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
        } else {
            require(false);
        }
    }

    for (auto& message : messages) {
        require(message.is_object());
        const auto& role = message.at("role");
        require(allowed_role(role) || role == "tool");
        for (const auto& [key, field] : message.items()) {
            require(key == "role" || key == "content" || (key == "tool_call_id" && role == "tool") ||
                    (key == "tool_calls" && role == "assistant"));
        }
        if (message.contains("tool_calls")) require(message.at("tool_calls").is_array());
        if (!message.contains("content") || message.at("content").is_null()) require(message.contains("tool_calls"));
        else if (message.at("content").is_array()) {
            for (const auto& part : message.at("content"))
                require(part.at("type") == "text" && part.at("text").is_string());
        } else require(message.at("content").is_string());
        if (role == "tool") mask_tool_fields(message, masking);
        else {
            if (message.contains("content")) mask_tool_fields(message.at("content"), masking);
            if (message.contains("tool_calls")) mask_tool_fields(message.at("tool_calls"), masking);
        }
    }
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
        if (masking.restore_rules.arguments && message.contains("tool_calls")) {
            for (auto& call : message.at("tool_calls")) {
                if (call.contains("function")) {
                    auto& fn = call.at("function");
                    restore_arguments(fn.at("arguments"), masking, fn.value("name", ""), true);
                }
            }
        }
    }
}

SseResponse::SseResponse(Masking& masking, Emit emit, Api api, std::size_t event_limit)
    : masking_(masking), emit_(std::move(emit)), api_(api), event_limit_(event_limit) {}

void SseResponse::feed(std::string_view bytes) {
    for (const char byte : bytes) {
        if (done_) return;
        if (skip_lf_) {
            skip_lf_ = false;
            if (byte == '\n') continue;
        }
        if (byte == '\n' || byte == '\r') {
            process_line();
            line_.clear();
            skip_lf_ = byte == '\r';
        } else {
            if (line_.size() == event_limit_) throw std::length_error("SSE line exceeds limit");
            line_ += byte;
        }
    }
}

void SseResponse::process_line() {
    std::string_view line = line_;
    if (first_line_) {
        first_line_ = false;
        if (line.starts_with("\xEF\xBB\xBF")) line.remove_prefix(3);
    }
    if (line.empty()) {
        if (!data_.empty()) process_event();
        event_.clear();
        data_.clear();
        return;
    }
    if (line.starts_with(':')) {
        emit_(": keepalive\n\n");
        return;
    }
    const auto colon = line.find(':');
    if (api_ != Api::chat && line.starts_with("event:")) {
        event_ = line;
        return;
    }
    if (line.substr(0, colon) != "data") return;

    auto value = colon == std::string_view::npos ? std::string_view{} : line.substr(colon + 1);
    if (value.starts_with(' ')) value.remove_prefix(1);
    if (data_.size() + value.size() + 1 > event_limit_) {
        throw std::length_error("SSE event exceeds limit");
    }
    data_.append(value);
    data_ += '\n';
}

void SseResponse::emit_json(const Json& chunk) {
    emit_("data: " + chunk.dump() + "\n\n");
}

void SseResponse::flush_arguments(Pending& pending, Json& delta) {
    for (auto& [i, part] : pending.arguments) {
        if (part.empty()) continue;
        Json value = part;
        if (masking_.scoped()) {
            buffered_ -= part.size();
            restore_arguments(value, masking_, pending.names[i], true);
        }
        delta["tool_calls"].push_back({{"index",i},{"function",{{"arguments",value}}}});
    }
    pending.arguments.clear();
    for (const auto& [index,name] : pending.names) buffered_ -= name.size();
    pending.names.clear();
}

void SseResponse::process_event() {
    data_.pop_back();
    if (api_ == Api::gemini) return gemini_event();
    if (api_ != Api::chat) return native_event();
    if (data_ == "[DONE]") {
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

    auto chunk = parse_json(data_);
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
            for (auto& tool : delta.at("tool_calls")) {
                auto i = tool.at("index").get<unsigned>();
                require(i < limits::max_pending_deltas);
                std::string tool_name;
                if (tool.contains("function") && tool.at("function").contains("name")) tool_name = tool.at("function").at("name").get<std::string>();
                if (masking_.scoped() && !tool_name.empty()) {
                    if ((buffered_ += tool_name.size()) > event_limit_) throw std::length_error("Tool name too large");
                    pending.names[i] += tool_name;
                }
                if (tool.contains("function") && tool.at("function").contains("arguments")) {
                    auto& args = tool.at("function").at("arguments").get_ref<std::string&>();
                    if (!masking_.restore_rules.arguments) continue;
                    if (masking_.scoped()) {
                        if ((buffered_ += args.size()) > event_limit_) throw std::length_error("Tool arguments too large");
                        pending.arguments[i] += args;
                        args.clear();
                    } else args = masking_.restore_fragment(args, pending.arguments[i], final, true);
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
