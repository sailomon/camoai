// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include <boost/asio/ip/tcp.hpp>
#include <boost/beast/core.hpp>
#include <boost/beast/http.hpp>
#include <iostream>
#include "core/json.hpp"
#include <regex>
using J = camo::Json;
using tcp = boost::asio::ip::tcp;
namespace h = boost::beast::http;
int main() {
    boost::asio::io_context io;
    tcp::acceptor a(io, {boost::asio::ip::address_v4::loopback(), 0});
    std::cout << a.local_endpoint().port() << std::endl;
    for (;;)
        try {
            auto s = a.accept();
            boost::beast::flat_buffer b;
            h::request<h::string_body> req;
            h::read(s, b, req);
            auto json_reply = [&](const J& data, h::status status = h::status::ok) {
                h::response<h::string_body> result{status,11};
                result.set(h::field::content_type,"application/json");
                result.body() = data.dump();
                result.prepare_payload();
                h::write(s,result);
            };
            if (req.target() == "/v1/models") {
                json_reply({{"data",J::array({{{"id","gateway-fixture"},{"type","model"}}})}});
                continue;
            }
            auto j = J::parse(req.body());
            if (j.value("model","") == "camoai-invalid-test-model") {
                json_reply(J::object(),h::status::bad_request);
                continue;
            }
            if (j.value("model","") == "gateway-fixture") {
                std::smatch token;
                if (!std::regex_search(req.body(),token,std::regex("CAMO_(?:[a-f0-9]{24}|[a-f0-9]{12}_[0-9a-f]{3})_")) || req.body().contains("person@example.org")) {
                    json_reply(J::object(),h::status::forbidden);
                    continue;
                }
                J item = {{"type","tool_use"},{"id","call-1"},{"name","lookup"},{"input",{{"address",token.str()}}}};
                if (req.body().contains("Synthetic success")) item = {{"type","text"},{"text","OK"}};
                json_reply({{"content",J::array({item})}});
                continue;
            }
            bool claude = j.contains("messages");
            std::smatch m;
            const std::string txt = req.body();
            const std::regex token_re("(CAMO_(?:[a-f0-9]{24}|[a-f0-9]{12}_[0-9a-f]{3})_)");
            bool ok = false;
            for (auto it = std::sregex_iterator(txt.begin(), txt.end(), token_re);
                 it != std::sregex_iterator(); ++it) {
                const auto pos = static_cast<std::size_t>(it->position(0));
                if (pos > 0 && (txt[pos - 1] == ' ' || txt[pos - 1] == '\n' || txt[pos - 1] == '\t')) {
                    m = *it;
                    ok = true;
                    break;
                }
            }
            if (!ok) ok = std::regex_search(txt, m, token_re);
            bool follow = txt.find("function_call_output") != std::string::npos ||
                          txt.find("\"type\":\"tool_result\"") != std::string::npos;
            std::cout << "follow=" << follow << " ";
            for (auto &t : j["tools"])
                std::cout << t.value("name", "") << " ";
            std::cout << std::endl;
            bool leak = txt.find("smoke@example.org") != std::string::npos;
            std::cout << req.target() << " stream=" << j.value("stream", false)
                      << " tools=" << j.value("tools", J::array()).size() << " masked=" << ok
                      << " leak=" << leak << std::endl;
            std::string answer = ok && !leak ? "Verified " + m.str(1) : "mask failed";
            if (follow && txt.find("TEST_FILE_OK") == std::string::npos)
                answer = "file unavailable";
            std::string path = "./" + m.str();
            std::string wire;
            if (req.target() == "/v1/chat/completions" || j.contains("contents")) {
                const bool gemini = j.contains("contents");
                const bool read = txt.contains("CAMO_READ") && ok;
                const bool returned = txt.contains("TEST_FILE_OK");
                std::string tool;
                for (const auto& entry : j["tools"]) {
                    auto name = entry.value("function",J::object()).value("name","");
                    if (read && name.find("ead") != std::string::npos) std::cout << "read schema: " << entry.at("function").value("parameters",J::object()).value("required",J::array()) << ' ' << name << std::endl;
                    if (name == "read" || name == "read_file" || name == "read_files") tool = name;
                }
                if (gemini && txt.contains("read_file")) tool = "read_file";
                std::cout << "read=" << read << " tool=" << tool << " returned=" << returned << std::endl;
                if (read && returned && tool == "read_files") {
                    J fn = {{"name","attempt_completion"},{"arguments",J{{"result",answer}}.dump()}};
                    J call = {{"index",0},{"id","call_finish_fixture"},{"type","function"},{"function",fn}};
                    J delta = {{"role","assistant"},{"tool_calls",J::array({call})}};
                    J choice = {{"index",0},{"delta",delta},{"finish_reason","tool_calls"}};
                    J frame = {{"id","chatcmpl-demo"},{"choices",J::array({choice})},{"model","mock"},{"created",1730000000},{"object","chat.completion.chunk"}};
                    wire = "data: " + frame.dump() + "\n\n";
                } else if (read && !returned && !tool.empty() && !txt.contains("call_read_fixture")) {
                    J args = {{tool == "read" ? "filePath" : gemini ? "file_path" : "path",path}};
                    J frame;
                    if (tool == "read_files") args = {{"files",J::array({{{"path",path}}})}};
                    if (gemini) {
                        J part = {{"functionCall",{{"name",tool},{"args",args}}}};
                        J candidate = {{"index",0},{"content",{{"role","model"},{"parts",J::array({part})}}},{"finishReason","STOP"}};
                        frame = {{"candidates",J::array({candidate})},{"modelVersion","gemini-2.5-flash"}};
                    } else {
                        J call = {{"index",0},{"id","call_read_fixture"},{"type","function"},{"function",{{"name",tool},{"arguments",args.dump()}}}};
                        J delta = {{"role","assistant"},{"tool_calls",J::array({call})}};
                        J choice = {{"index",0},{"delta",delta},{"finish_reason","tool_calls"}};
                        frame = {{"id","chatcmpl-demo"},{"choices",J::array({choice})},{"model","mock"},{"created",1730000000},{"object","chat.completion.chunk"}};
                    }
                    wire = "data: " + frame.dump() + "\n\n";
                } else {
                    if (read && !returned) answer = "file unavailable";
                }
                const bool tool_frame = !wire.empty();
                for (int i = 0; !tool_frame && i < 2; ++i) {
                    const auto piece = i ? answer.substr(answer.size()/2) : answer.substr(0,answer.size()/2);
                    J frame;
                    if (gemini) {
                        J candidate{{"index",0},{"content",{{"role","model"},{"parts",J::array({{{"text",piece}}})}}}};
                        if (i) candidate["finishReason"] = "STOP";
                        frame = {{"candidates",J::array({candidate})},{"modelVersion","gemini-2.5-flash"}};
                    } else {
                        J choice{{"index",0},{"delta",{{"role","assistant"},{"content",piece}}},
                                 {"finish_reason",i ? J("stop") : J(nullptr)}};
                        frame = {{"id","chatcmpl-demo"},{"choices",J::array({choice})},{"model","mock"},
                                 {"created",1730000000},{"object","chat.completion.chunk"}};
                    }
                    wire += "data: " + frame.dump() + "\n\n";
                }
                if (!gemini) wire += "data: [DONE]\n\n";
                h::response<h::string_body> result{h::status::ok,11};
                result.set(h::field::content_type,"text/event-stream");
                result.body() = std::move(wire);
                result.prepare_payload();
                h::write(s,result);
                continue;
            }

            int seq = 0;
            auto event = [&](std::string type, J data = J::object()) {
                data["type"] = type;
                if (!claude)
                    data["sequence_number"] = seq++;
                wire += "event: " + type + "\ndata: " + data.dump() + "\n\n";
            };
            J u = {{"input_tokens", 10}, {"output_tokens", 4}};
            J message = {
                {"id", "msg_123"}, {"role", "assistant"}, {"type", "message"}, {"content", J::array()}};
            if (claude) {
                message["model"] = j["model"];
                message["usage"] = u;
                message["stop_reason"] = nullptr;
                message["stop_sequence"] = nullptr;
                event("message_start", {{"message", message}});
                if (ok && !follow) {
                    J tool = {
                        {"type", "tool_use"}, {"id", "toolu_123"}, {"name", "Read"}, {"input", J::object()}};
                    event("content_block_start", {{"index", 0}, {"content_block", tool}});
                    std::string arg = J{{"file_path", path}}.dump();
                    for (auto &piece : {arg.substr(0, 28), arg.substr(28)})
                        event("content_block_delta",
                              {{"index", 0},
                               {"delta", {{"type", "input_json_delta"}, {"partial_json", piece}}}});
                    event("content_block_stop", {{"index", 0}});
                    event(
                        "message_delta",
                        {{"delta", {{"stop_reason", "tool_use"}, {"stop_sequence", nullptr}}}, {"usage", u}});
                    event("message_stop");
                    tool["input"] = {{"file_path", path}};
                    message["content"].push_back(tool);
                    message["stop_reason"] = "tool_use";
                } else {
                    event("content_block_start",
                          {{"index", 0}, {"content_block", {{"type", "text"}, {"text", ""}}}});
                    event("content_block_delta",
                          {{"index", 0}, {"delta", {{"type", "text_delta"}, {"text", answer}}}});
                    event("content_block_stop", {{"index", 0}});
                    event(
                        "message_delta",
                        {{"delta", {{"stop_reason", "end_turn"}, {"stop_sequence", nullptr}}}, {"usage", u}});
                    event("message_stop");
                    message["content"].push_back({{"text", answer}, {"type", "text"}});
                    message["stop_reason"] = "end_turn";
                }
                if (!j.value("stream", false))
                    wire = message.dump();
            } else {
                J resp = {{"id", "resp_123"},         {"object", "response"},    {"model", j["model"]},
                          {"created_at", 1790000000}, {"status", "in_progress"}, {"output", J::array()}};
                event("response.created", {{"response", resp}});
                if (ok && !follow) {
                    message = {{"id", "fc_123"},        {"type", "function_call"}, {"name", "exec_command"},
                               {"call_id", "call_123"}, {"arguments", ""},         {"status", "in_progress"}};
                    event("response.output_item.added", {{"output_index", 0}, {"item", message}});
                    std::string arg = J{{"cmd", "cat " + path}}.dump();
                    for (auto &piece : {arg.substr(0, 28), arg.substr(28)})
                        event("response.function_call_arguments.delta",
                              {{"item_id", "fc_123"}, {"output_index", 0}, {"delta", piece}});
                    event("response.function_call_arguments.done",
                          {{"item_id", "fc_123"}, {"output_index", 0}, {"arguments", arg}});
                    message["arguments"] = arg;
                    message["status"] = "completed";
                } else {
                    message["status"] = "in_progress";
                    event("response.output_item.added", {{"output_index", 0}, {"item", message}});
                    event("response.output_text.delta", {{"item_id", "msg_123"},
                                                         {"content_index", 0},
                                                         {"output_index", 0},
                                                         {"delta", answer}});
                    message["status"] = "completed";
                    message["content"].push_back(
                        {{"type", "output_text"}, {"text", answer}, {"annotations", J::array()}});
                }
                event("response.output_item.done", {{"output_index", 0}, {"item", message}});
                resp["output"].push_back(message);
                resp["status"] = "completed";
                u["total_tokens"] = 14;
                resp["usage"] = u;
                event("response.completed", {{"response", resp}});
            }
            h::response<h::string_body> r{h::status::ok, 11};
            r.set(h::field::content_type,
                  j.value("stream", false) ? "text/event-stream" : "application/json");
            r.keep_alive(false);
            r.body() = wire;
            r.prepare_payload();
            h::write(s, r);
        } catch (...) {
            std::cout << "connection closed" << std::endl;
        }
}
