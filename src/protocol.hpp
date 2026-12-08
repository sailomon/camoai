#pragma once

#include "constants.hpp"

#include "masking.hpp"

#include <nlohmann/json.hpp>

#include <array>
#include <functional>
#include <map>
#include <string>
#include <string_view>

namespace camo {

using Json = nlohmann::json;


enum class Api { chat, responses, messages, gemini, mcp };
inline void check_tool_blocks(const Json& blocks, const Masking& masking) {
    if (!blocks.is_array() || blocks.size() < 2) return;
    std::string joined;
    auto flush = [&] { if (!joined.empty()) masking.check_tool(joined); joined.clear(); };
    for (auto& block : blocks) {
        const auto& text = block.contains("text") ? block.at("text") : block;
        if (text.is_string()) joined += text.get_ref<const std::string&>();
        else flush();
    }
    flush();
}
void mask_tool_fields(Json& value, Masking& masking);
bool mask_native(Json& body, Masking& masking, Api api);
void restore_arguments(Json& value, Masking& masking, const std::string& tool, bool encoded);
void restore_native(Json& body, Masking& masking);

Json parse_json(std::string_view input);
bool mask_request(Json& request, Masking& masking);
void restore_response(Json& response, Masking& masking);

class SseResponse {
public:
    using Emit = std::function<void(std::string_view)>;

    SseResponse(Masking& masking, Emit emit, Api api = Api::chat,
                std::size_t event_limit = defaults::sse_event_bytes);
    void feed(std::string_view bytes);
    bool done() const { return done_; }

private:
    struct Pending {
        std::string content;
        std::string refusal;
        std::map<unsigned, std::string> arguments, names;
    };

    void flush_arguments(Pending&, Json&);
    std::map<unsigned, std::string> names_;
    std::size_t buffered_ = 0;
    Api api_;
    std::size_t event_limit_;
    struct Fragment {
        std::string pending;
        Json chunk;
        std::string event;
    };
    std::map<std::string, Fragment> fragments_;
    std::string event_;
    void gemini_event();
    void native_event();
    void process_line();
    void process_event();
    void emit_json(const Json& chunk);

    Masking& masking_;
    Emit emit_;
    std::array<Pending, choice_limit> pending_;
    Json last_metadata_ = Json::object();
    std::string line_;
    std::string data_;
    bool skip_lf_ = false;
    bool first_line_ = true;
    bool done_ = false;
};

} // namespace camo
