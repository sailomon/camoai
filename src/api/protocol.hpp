// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include "core/constants.hpp"

#include "masking/masking.hpp"
#include "api/streaming.hpp"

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

struct RequestTelemetry {
    std::string model;
    std::string effort;
};

std::string normalize_telemetry_value(std::string_view value, std::size_t limit);
RequestTelemetry request_telemetry(const Json& body, Api api);
void sanitize_telemetry(RequestTelemetry& telemetry, Masking& masking);

Json parse_json(std::string_view input);
void capture_usage(const Json& payload, std::uint64_t& input, std::uint64_t& output);

// Best-effort token usage reader for raw shadow SSE streams. Never throws on
// malformed or oversized upstream data and never rewrites forwarded bytes.
class ShadowUsageParser {
public:
    void feed(std::string_view bytes);
    std::uint64_t input_tokens = 0, output_tokens = 0;
private:
    void line(std::string_view value);
    static constexpr std::size_t limit_ = 64 * 1024;
    std::string line_;
    bool skipping_ = false;
    bool skip_lf_ = false;
};
bool mask_request(Json& request, Masking& masking);
void restore_response(Json& response, Masking& masking);

class SseResponse {
public:
    using Emit = std::function<void(std::string_view)>;

    SseResponse(Masking& masking, Emit emit, Api api = Api::chat,
                std::size_t event_limit = defaults::sse_event_bytes);
    void feed(std::string_view bytes);
    bool done() const { return done_; }
    std::size_t buffered_bytes() const { return budget_.used(); }
    std::uint64_t input_tokens = 0, output_tokens = 0;

private:
    struct Pending {
        std::string content;
        std::string refusal;
        std::map<unsigned, std::string> arguments, names;
        std::map<unsigned, ByteBudget::Lease> argument_leases, name_leases;
        void clear_streaming() noexcept {
            arguments.clear();
            names.clear();
            argument_leases.clear();
            name_leases.clear();
        }
        void reset() noexcept {
            content.clear();
            refusal.clear();
            clear_streaming();
        }
    };
    struct NativeName {
        std::string value;
        ByteBudget::Lease lease;
    };
    struct Fragment {
        std::string pending;
        Json chunk;
        std::string event;
        ByteBudget::Lease lease;
    };

    void flush_arguments(Pending&, Json&);
    void gemini_event(std::string_view data);
    void native_event(std::string_view event, std::string_view data);
    bool process_chat_event_fast(std::string_view data);
    void process_event(std::string_view event, std::string_view data);
    void emit_json(const Json& chunk);

    Masking& masking_;
    Emit emit_;
    Api api_;
    ByteBudget budget_;
    SseFramer framer_;
    std::array<Pending, choice_limit> pending_;
    std::map<std::string, Fragment> fragments_;
    std::map<std::string, NativeName> names_;
    Json last_metadata_ = Json::object();
    bool done_ = false;
};

} // namespace camo
