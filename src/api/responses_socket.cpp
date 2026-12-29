// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "api/responses_socket.hpp"
#include <boost/beast/websocket.hpp>
#include <deque>
#include <mutex>
#include <thread>
#include <vector>

namespace camo {
namespace beast = boost::beast;
namespace net = boost::asio;
namespace ws = beast::websocket;
namespace http = beast::http;
namespace {
constexpr unsigned max_histories = 32;
struct History { Json items; std::string id; size_t bytes; };
struct Turn {
    Json input;
    std::string continuation;
    std::mutex mutex;
    std::deque<Json> events;
    size_t queued = 0;
    bool finished = false;
    bool cancelled = false;
    std::jthread worker;
};
}
struct ResponsesSocket::State {
    ws::stream<beast::tcp_stream&> socket;
    net::io_context& io;
    const ServerSettings& settings;
    beast::flat_buffer data;
    bool pending = false, ready = false, closed = false;
    std::map<std::string,History> histories;
    size_t history_bytes = 0;
    std::string stream_id;
    unsigned sequence = 0;

    template<class Operation>
    beast::error_code run(Operation op) {
        beast::error_code error;
        bool complete = false;
        op([&](beast::error_code ec, auto...) { error = ec; complete = true; });
        // restart() is only valid once the context is stopped; with a read still
        // pending (timed-out receive) it would be undefined behaviour.
        if (io.stopped()) io.restart();
        while (!complete) io.run_one();
        return error;
    }
    void write(Json frame) {
        if (!stream_id.empty()) frame["stream_id"] = stream_id;
        auto text = frame.dump();
        auto ec = run([&](auto done) { socket.async_write(net::buffer(text),done); });
        if (ec) throw beast::system_error(ec);
    }
    void receive(bool busy) {
        if (!pending && !ready) {
            data.consume(data.size());
            pending = true;
            socket.async_read(data,[this](beast::error_code ec,size_t){
                pending = false; closed = bool(ec); ready = !closed;
            });
        }
        if (!ready && !closed) {
            if (io.stopped()) io.restart();
            if (busy) io.run_one_for(std::chrono::milliseconds(5));
            else io.run_one();
        }
    }
    void remember(Json input, const Json& response) {
        if (!response.contains("id") || !response.at("id").is_string() ||
            !response.contains("output") || !response.at("output").is_array()) return;
        auto& output = response.at("output");
        for (const auto& item : output)
            if (!item.is_object()) return;
        for (const auto& item : output) input.push_back(item);
        const auto bytes = input.dump().size() + response.at("id").dump().size();
        auto old = histories.find(stream_id);
        const auto existing = old == histories.end() ? 0 : old->second.bytes;
        if (history_bytes - existing + bytes > settings.max_request_bytes) return;
        if (old == histories.end() && histories.size() >= max_histories) return;
        if (old != histories.end()) histories.erase(old);
        histories.emplace(stream_id,History{std::move(input),response.at("id").get<std::string>(),bytes});
        history_bytes = history_bytes - existing + bytes;
    }
};
ResponsesSocket::ResponsesSocket(beast::tcp_stream& stream, net::io_context& io,
        const ServerSettings& settings, const http::request<http::string_body>& request)
    : state_(new State{ws::stream<beast::tcp_stream&>(stream),io,settings}) {
    auto& s = *state_;
    stream.expires_never();
    s.socket.set_option(ws::stream_base::timeout{settings.client_timeout,settings.client_timeout,true});
    s.socket.read_message_max(settings.max_request_bytes);
    s.socket.text(true);
    if (auto ec = s.run([&](auto done){ s.socket.async_accept(request,done); })) throw beast::system_error(ec);
}
ResponsesSocket::~ResponsesSocket() {
    auto& s = *state_;
    if (!s.pending) return;
    beast::error_code ec;
    s.socket.next_layer().socket().close(ec);
    if (s.io.stopped()) s.io.restart();
    while (s.pending && s.io.run_one()) {}
}
void ResponsesSocket::serve(const Process& process, std::atomic_uint& active) {
    auto& s = *state_;
    std::map<std::string,std::unique_ptr<Turn>> turns;
    std::vector<std::unique_ptr<Turn>> retired;
    std::atomic_uint live{0};
    struct Cleanup {
        decltype(turns)& running;
        decltype(retired)& cancelled;
        ~Cleanup() {
            for (auto& [id,t] : running) t->worker.request_stop();
            for (auto& t : cancelled) t->worker.request_stop();
            running.clear();
            cancelled.clear();
        }
    } cleanup{turns,retired};
    while (!s.closed) {
        for (auto it = retired.begin(); it != retired.end();) {
            bool finished;
            {
                std::lock_guard lock((*it)->mutex);
                finished = (*it)->finished;
            }
            if (finished) it = retired.erase(it);
            else ++it;
        }
        for (auto it = turns.begin(); it != turns.end();) {
            s.stream_id = it->first;
            auto& turn = *it->second;
            std::deque<Json> batch;
            bool finished;
            {
                std::lock_guard lock(turn.mutex);
                batch.swap(turn.events); turn.queued = 0; finished = turn.finished;
                // Do not advertise a terminal event until its ID can be reused.
                if (!finished && !batch.empty()) {
                    const auto type = batch.back().value("type", "");
                    if (type == "response.completed" || type == "response.failed" || type == "response.incomplete" ||
                        type == "error" || type == "camo.warmup") {
                        turn.queued = batch.back().dump().size();
                        turn.events.push_back(std::move(batch.back()));
                        batch.pop_back();
                    }
                }
            }
            for (auto& event : batch) {
                if (turn.cancelled) break;
                if (event.at("type") == "camo.warmup") {
                    const auto id = turn.continuation.empty() ? "resp_camoai_" + std::to_string(++s.sequence) : turn.continuation;
                    Json response{{"id",id},{"object","response"},{"output",Json::array()},{"status","completed"}};
                    event = {{"type","response.completed"},{"response",response},{"sequence_number",0}};
                }
                if (event.at("type") == "response.completed" && event.contains("response")) s.remember(std::move(turn.input),event.at("response"));
                s.write(std::move(event));
            }
            if (finished) it = turns.erase(it);
            else ++it;
        }
        s.receive(!turns.empty() || !retired.empty());
        if (!s.ready) continue;
        s.ready = false; s.stream_id.clear();
        try {
            if (!s.socket.got_text()) throw std::invalid_argument("Expected text");
            auto body = parse_json(beast::buffers_to_string(s.data.data()));
            if (body.contains("stream_id")) {
                auto id = body.at("stream_id").get<std::string>();
                if (id.empty() || id.size() > 64 || id.find_first_not_of(characters::provider_name) != id.npos) throw std::invalid_argument("Invalid stream");
                s.stream_id = id; body.erase("stream_id");
            }
            auto found = turns.find(s.stream_id);
            if (body.at("type") == "response.cancel") {
                if (found == turns.end() || found->second->cancelled) throw std::invalid_argument("Unknown stream");
                auto cancelled = std::move(found->second);
                turns.erase(found);
                {
                    std::lock_guard lock(cancelled->mutex);
                    cancelled->cancelled = true;
                }
                cancelled->worker.request_stop();
                retired.push_back(std::move(cancelled));
                s.write({{"type","response.cancelled"}});
                continue;
            }
            if (body.at("type") != "response.create") throw std::invalid_argument("Unsupported event");
            if (found != turns.end()) { fail(errors::stream_busy); continue; }
            if (body.contains("generate") && !body.at("generate").is_boolean())
                throw std::invalid_argument("Invalid generate");
            bool warmup = !body.value("generate",true);
            for (auto k : {"type","generate","client_metadata"}) body.erase(k);
            body["stream"] = true;
            if (!body.contains("input")) body["input"] = Json::array();
            auto& input = body.at("input");
            if (input.is_string()) input = Json::array({{{"role","user"},{"content",input}}});
            if (!input.is_array()) throw std::invalid_argument("Invalid input");
            std::string continuation;
            if (body.contains("previous_response_id") && !body.at("previous_response_id").is_null()) {
                auto found = s.histories.find(s.stream_id);
                if (found == s.histories.end() || found->second.id.empty() ||
                    body.at("previous_response_id") != found->second.id)
                    throw std::invalid_argument("Unknown continuation");
                const auto& history = found->second;
                continuation = history.id;
                input.insert(input.begin(),history.items.begin(),history.items.end());
            }
            body.erase("previous_response_id");
            auto payload = body.dump();
            if (payload.size() > s.settings.max_request_bytes) throw std::length_error("Context limit");
            auto turn = std::make_unique<Turn>();
            turn->input = std::move(input);
            turn->continuation = std::move(continuation);
            auto previous = live.fetch_add(1);
            const bool extra = previous > 0;
            if (extra && active.fetch_add(1) >= s.settings.max_concurrent_requests) {
                --active; --live; fail(errors::overloaded); continue;
            }
            try {
                auto* t = turn.get();
                turns.emplace(s.stream_id,std::move(turn));
                try {
                    t->worker = std::jthread([&,t,warmup,payload=std::move(payload)](std::stop_token stop){
                        struct Done {
                            std::atomic_uint& live;
                            std::atomic_uint& active;
                            ~Done() { if (live.fetch_sub(1) > 1) --active; }
                        } done{live,active};
                        auto emit = [&](Json event) {
                            if (stop.stop_requested()) return;
                            std::lock_guard lock(t->mutex);
                            if (t->cancelled) return;
                            if ((t->queued += event.dump().size()) > s.settings.max_response_bytes) throw std::length_error("Queue limit");
                            t->events.push_back(std::move(event));
                        };
                        try { process(payload,warmup,stop,emit); }
                        catch (...) {
                            std::lock_guard lock(t->mutex);
                            if (!t->cancelled)
                                t->events.push_back({{"type","error"},{"status",502},{"error",{{"code","stream_failed"}}}});
                        }
                        std::lock_guard lock(t->mutex); t->finished = true;
                    });
                } catch (...) {
                    turns.erase(s.stream_id);
                    throw;
                }
            } catch (...) {
                if (extra) --active;
                --live;
                throw;
            }
        } catch (const beast::system_error&) { throw; }
        catch (const std::exception&) { fail(errors::invalid_event); }
    }
}
void ResponsesSocket::fail(const RequestError& error) {
    state_->write({{"type","error"},{"status",static_cast<unsigned>(error.status)},
                   {"error",{{"code",error.code},{"message",error.message},{"type","camoai_error"}}}});
}
} // namespace camo
