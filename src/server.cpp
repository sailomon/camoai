#include "server.hpp"
#include "observation.hpp"
#include "mcp.hpp"
#include "jobs.hpp"
#include "compression.hpp"
#include "responses_socket.hpp"
#include <boost/beast/websocket/rfc6455.hpp>
#include "management.hpp"
#include <poll.h>
#include <unistd.h>
#include <csignal>
#include "dashboard.hpp"
#include "detection_cache.hpp"
#include "work_sharing.hpp"
#include "config.hpp"
#include "constants.hpp"
#include "protocol.hpp"

#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/signal_set.hpp>
#include <algorithm>
#include <cctype>
#include <boost/asio/write.hpp>
#include <boost/beast/core.hpp>
#include <boost/beast/http.hpp>
#include <curl/curl.h>

#include <atomic>
#include <chrono>
#include <expected>
#include <iostream>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <thread>
#include <vector>

namespace camo {
namespace {

namespace net = boost::asio;
namespace beast = boost::beast;
namespace http = beast::http;
using tcp = net::ip::tcp;

bool media_is(std::string_view header, std::string_view expected) {
    auto type = header.substr(0, header.find(';'));
    const auto first = type.find_first_not_of(" \t");
    if (first == std::string_view::npos) return false;
    type = type.substr(first, type.find_last_not_of(" \t") - first + 1);
    return beast::iequals(type, expected);
}

class Client {
    net::io_context io_;
public:
    explicit Client(const ServerSettings& settings) : server(settings), stream(io_) {}
    RequestEvent event;
    // Only the request worker accesses this flag. After handoff the stream owns event.
    bool handed_off = false;
    std::atomic_uint* processing = nullptr;
    void finish_processing() {
        if (processing) { --*processing; processing = nullptr; }
    }
    std::shared_ptr<Observation> observer;
    std::shared_ptr<Jobs> jobs;
    Jobs::Handle job;
    std::string project;

    const ServerSettings& server;

    beast::tcp_stream stream;
    unsigned version = 11;
    ResponsesSocket::Emit emit;
    std::stop_token stop;
    std::unique_ptr<ResponsesSocket> socket;
    void upgrade(const http::request<http::string_body>& request) {
        socket = std::make_unique<ResponsesSocket>(stream, io_, server, request);
    }

    template<class Operation>
    beast::error_code run(Operation operation) {
        beast::error_code error;
        stream.expires_after(server.client_timeout);
        operation([&error](beast::error_code code, std::size_t) { error = code; });
        io_.restart();
        io_.run();
        return error;
    }

    void reply_body(http::status status, std::string payload, const char* type) {
        event.status = static_cast<unsigned>(status);
        http::response<http::string_body> response{status, version};
        response.keep_alive(false);
        response.set(http::field::content_type, type);
        response.set(http::field::cache_control, "no-store");
        response.body() = std::move(payload);
        response.prepare_payload();
        // A sequential client can submit its next request before async_write returns.
        finish_processing();
        if (run([&](auto done) { http::async_write(stream, response, done); }) && event.error_code.empty())
            event.error_code = "client_write_failed";
    }

    void reply(http::status status, const Json& payload) {
        reply_body(status, payload.dump(), "application/json");
    }

    void error(http::status status, std::string_view message, std::string_view code = {}) {
        event.error_code = code;
        if (emit) {
            event.status = static_cast<unsigned>(status);
            return emit({{"type","error"},{"status",event.status},{"error",{{"code",code},{"message",message},{"type","camoai_error"}}}});
        }
        if (socket) {
            event.status = static_cast<unsigned>(status);
            return socket->fail(event.status, code, message);
        }
        reply(status, {{"error", {{"message", message}, {"type", "camoai_error"}}}});
    }

    void begin_sse() {
        event.status = 200;
        if (emit || socket) return;
        http::response<http::empty_body> response{http::status::ok, version};
        response.keep_alive(false);
        response.chunked(true);
        response.set(http::field::content_type, "text/event-stream; charset=utf-8");
        response.set(http::field::cache_control, "no-store");
        http::response_serializer<http::empty_body> serializer{response};
        if (run([&](auto done) { http::async_write_header(stream, serializer, done); })) {
            if (event.error_code.empty()) event.error_code = "client_write_failed";
            throw std::runtime_error("Client disconnected");
        }
    }

    void chunk(std::string_view bytes) {
        if (emit) {
            auto offset = bytes.starts_with("data: ") ? 0 : bytes.find("\ndata: ");
            if (offset != bytes.npos) emit(parse_json(bytes.substr(offset + (offset ? 7 : 6))));
            return;
        }
        const auto chunk = http::make_chunk(net::buffer(bytes.data(), bytes.size()));
        if (run([&](auto done) { net::async_write(stream, chunk, done); })) {
            if (event.error_code.empty()) event.error_code = "client_write_failed";
            throw std::runtime_error("Client disconnected");
        }
    }

    void end_sse() {
        if (emit || socket) return;
        const auto last = http::make_chunk_last();
        if (run([&](auto done) { net::async_write(stream, last, done); }) && event.error_code.empty())
            event.error_code = "client_write_failed";
    }


};

class Transfer {
public:
    Json mcp_id;
    Transfer(CURL* curl, Client& client, camo::Masking& masking, bool streaming, Api api)
        : curl_(curl), client_(client), masking_(masking), streaming_(streaming),
          api_(api), sse_(masking, [&client](std::string_view frame) { client.chunk(frame); }, api, client.server.max_sse_event_bytes) {}

    static std::size_t receive(char* data, std::size_t size, std::size_t count, void* context) noexcept {
        try {
            auto& transfer = *static_cast<Transfer*>(context);
            if (size * count != 0) transfer.consume({data, size * count});
            return size * count;
        } catch (...) {
            return 0;
        }
    }

    void finish(CURLcode result) {
        if (started_) {
            if (sse_.done()) return;
            if (api_ == Api::gemini && result == CURLE_OK) return client_.end_sse();
            if (client_.event.error_code.empty()) client_.event.error_code = "stream_interrupted";
            try {
                Json error{{"message", "Upstream stream interrupted"}, {"type", "camoai_error"}};
                Json frame{{"error", error}};
                if (api_ == Api::messages) frame["type"] = "error";
                if (api_ == Api::responses) {
                    frame = {{"type", "error"}, {"code", "server_error"}, {"message", error.at("message")}};
                }
                const std::string prefix = api_ == Api::chat ? "" : "event: error\n";
                client_.chunk(prefix + "data: " + frame.dump() + "\n\n");
            } catch (...) {
                return;
            }
            client_.end_sse();
            return;
        }

        long status = 0;
        curl_easy_getinfo(curl_, CURLINFO_RESPONSE_CODE, &status);
        if (status >= 400 && status <= 599) {
            client_.error(static_cast<http::status>(status), "Upstream rejected the request", "upstream_http");
            return;
        }
        if (result == CURLE_OPERATION_TIMEDOUT) {
            client_.error(http::status::gateway_timeout, "Upstream timed out", "upstream_timeout");
            return;
        }
        if (result != CURLE_OK && result != CURLE_WRITE_ERROR) {
            client_.error(http::status::bad_gateway, "Invalid upstream response", "upstream_transport");
            return;
        }
        if (api_ == Api::mcp && mcp_id.is_null() && result == CURLE_OK && status == 202)
            return client_.reply_body(http::status::accepted,"","application/json");
        if (result != CURLE_OK || status != 200 || streaming_ || !has_media("application/json")) {
            client_.error(http::status::bad_gateway, "Invalid upstream response", "invalid_upstream_response");
            return;
        }

        Json response;
        try {
            response = camo::parse_json(body_);
            if (client_.job) client_.jobs->protect(response,client_.job);
            if (api_ == Api::chat) camo::restore_response(response, masking_);
            else if (api_ == Api::mcp) {
                protect_mcp_result(response,masking_,mcp_id);
                client_.event.counts = masking_.counts;
            } else camo::restore_native(response, masking_);
        } catch (const PolicyBlocked&) {
            client_.event.blocked = true;
            return client_.error(http::status::forbidden,"MCP result blocked by policy","policy_blocked");
        } catch (const std::exception&) {
            client_.error(http::status::bad_gateway, "Invalid upstream response", "invalid_upstream_response");
            return;
        }
        client_.reply(http::status::ok, response);
    }

private:
    bool has_media(std::string_view expected) const {
        char* content_type = nullptr;
        return curl_easy_getinfo(curl_, CURLINFO_CONTENT_TYPE, &content_type) == CURLE_OK &&
               content_type && media_is(content_type, expected);
    }

    void consume(std::string_view bytes) {
        long status = 0;
        curl_easy_getinfo(curl_, CURLINFO_RESPONSE_CODE, &status);
        if (status != 200) return;

        if (streaming_) {
            if (!started_) {
                if (!has_media("text/event-stream")) {
                    throw std::invalid_argument("Upstream did not return SSE");
                }
                started_ = true;
                client_.begin_sse();
            }
            if (sse_.done()) return;
            sse_.feed(bytes);
            if (sse_.done()) client_.end_sse();
        } else {
            if (bytes.size() > client_.server.max_response_bytes - body_.size()) {
                throw std::length_error("Upstream response exceeds limit");
            }
            body_.append(bytes);
        }
    }

    CURL* curl_;
    Client& client_;
    camo::Masking& masking_;
    bool streaming_;
    Api api_;
    bool started_ = false;
    camo::SseResponse sse_;
    std::string body_;
};

void forward(CURL* curl, Client& client, const Provider& config, std::string_view payload,
             camo::Masking& masking, bool streaming, const http::fields& fields) {
    curl_easy_reset(curl);
    std::unique_ptr<curl_slist, decltype(&curl_slist_free_all)> headers(nullptr, curl_slist_free_all);
    const auto header = [&](const char* value) {
        auto* list = curl_slist_append(headers.get(), value);
        if (!list) throw std::bad_alloc();
        headers.release();
        headers.reset(list);
    };
    header("Content-Type: application/json");
    header(streaming ? "Accept: text/event-stream" : "Accept: application/json");
    header("Expect:");
    if (!config.api_key.empty()) {
        const bool use_key = config.auth == "x-api-key" ||
            (config.auth == "auto" && config.api == Api::messages);
        if (config.api == Api::gemini && config.auth == "auto")
            header(("x-goog-api-key: " + config.api_key).c_str());
        else header(((use_key ? "x-api-key: " : "Authorization: Bearer ") + config.api_key).c_str());
    }
    if (config.api == Api::messages) {
        const auto version = fields["anthropic-version"];
        header(version.empty() ? "anthropic-version: 2023-06-01" :
               ("anthropic-version: " + std::string(version)).c_str());
        if (fields.count("anthropic-beta")) {
            header(("anthropic-beta: " + std::string(fields["anthropic-beta"])).c_str());
        }
    }

    Transfer transfer(curl, client, masking, streaming, config.api);
    if (config.api == Api::mcp) {
        transfer.mcp_id = parse_json(payload).value("id",Json());
        if (fields.count("MCP-Protocol-Version")) {
            std::string version(fields["MCP-Protocol-Version"]);
            if (version.size() != 10 || version.find_first_not_of("0123456789-") != version.npos)
                return client.error(http::status::bad_request,"Invalid MCP version");
            header(("MCP-Protocol-Version: " + version).c_str());
        }
    }
    const auto option = [curl](CURLoption name, auto value) {
        if (curl_easy_setopt(curl, name, value) != CURLE_OK) {
            throw std::runtime_error("Cannot configure upstream connection");
        }
    };
    option(CURLOPT_URL, config.upstream_url.c_str());
#if LIBCURL_VERSION_NUM >= 0x075500
    option(CURLOPT_PROTOCOLS_STR, config.upstream_url.starts_with("https://") ? "https" : "http");
#else
    option(CURLOPT_PROTOCOLS, config.upstream_url.starts_with("https://") ? CURLPROTO_HTTPS : CURLPROTO_HTTP);
#endif
    option(CURLOPT_FOLLOWLOCATION, 0L);
    option(CURLOPT_PROXY, "");
    option(CURLOPT_SSL_VERIFYPEER, 1L);
    option(CURLOPT_SSL_VERIFYHOST, 2L);
    option(CURLOPT_HTTPHEADER, headers.get());
    if (config.operation == Operation::models) {
        option(CURLOPT_HTTPGET, 1L);
    } else {
        option(CURLOPT_POSTFIELDSIZE_LARGE, static_cast<curl_off_t>(payload.size()));
        option(CURLOPT_POSTFIELDS, payload.data());
    }
    option(CURLOPT_CONNECTTIMEOUT, client.server.connect_timeout_seconds);
    option(CURLOPT_TIMEOUT, client.server.upstream_timeout_seconds);
    option(CURLOPT_NOSIGNAL, 1L);
    option(CURLOPT_ACCEPT_ENCODING, "");
    option(CURLOPT_WRITEFUNCTION, &Transfer::receive);
    option(CURLOPT_WRITEDATA, &transfer);
    if (client.stop.stop_possible()) {
        option(CURLOPT_NOPROGRESS,0L);
        option(CURLOPT_XFERINFODATA,&client.stop);
        option(CURLOPT_XFERINFOFUNCTION,+[](void* data,curl_off_t,curl_off_t,curl_off_t,curl_off_t) -> int {
            return static_cast<std::stop_token*>(data)->stop_requested();
        });
    }
    const auto start = Clock::now();
    auto result = curl_easy_perform(curl);
    client.event.upstream_ms = std::chrono::duration<double, std::milli>(Clock::now() - start).count();
    if (client.observer && !payload.empty()) {
        curl_off_t sent = 0;
        auto measured = curl_easy_getinfo(curl,CURLINFO_SIZE_UPLOAD_T,&sent) == CURLE_OK;
        auto outcome = !measured ? "unknown" : sent == 0 ? "failed" :
            sent < static_cast<curl_off_t>(payload.size()) ? "partial" : "forwarded";
        client.observer->submit(payload,config.name,client.event.application,client.project,outcome);
    }
    transfer.finish(result);
}

bool local_host(std::string_view host, unsigned short port) {
    const auto port_suffix = ":" + std::to_string(port);
    return beast::iequals(host, "localhost") || beast::iequals(host, "localhost" + port_suffix) ||
           host == defaults::loopback_address || host == defaults::loopback_address + port_suffix;
}

bool valid_model_query(std::string_view query, const Masking& masking) {
    while (!query.empty()) {
        const auto separator = query.find('&');
        const auto pair = query.substr(0, separator);
        const auto equal = pair.find('=');
        if (equal == std::string_view::npos) return false;
        const auto name = pair.substr(0, equal);
        const auto value = pair.substr(equal + 1);
        if (name != "limit" && name != "before_id" && name != "after_id" && name != "beta") return false;
        if (value.empty() || value.find_first_not_of(characters::model_query_value) != std::string_view::npos ||
            masking.contains_secret(value)) return false;
        if (separator == std::string_view::npos) break;
        query.remove_prefix(separator + 1);
    }
    return true;
}

void stream_events(Client& client, Management& management, const EventQuery& query) {
    client.begin_sse();
    std::optional<std::uint64_t> cursor;
    while (!management.stopping) {
        auto page = management.read(query, cursor);
        if (management.stopping) break;
        if (page.gap) client.chunk("event: gap\ndata: {}\n\n");
        if (page.events.empty()) client.chunk(": keep-alive\n\n");
        for (auto& event : page.events) {
            client.chunk(std::string(query.audit ? "event: audit" : "event: log") +
                         "\ndata: " + event->dump() + "\n\n");
        }
        cursor = page.cursor;
    }
}

bool manage(const std::shared_ptr<Client>& client, Management& management,
            const ManagementSettings& settings, const http::request<http::string_body>& request,
            unsigned active) {
    if (settings.bearer.empty()) return false;
    const auto target = request.target();
    const auto path = target.substr(0, target.find('?'));
    const bool logs = path == "/logs" || path == "/logs/stream";
    const bool audit = path == "/audit" || path == "/audit/stream";
    if (!(logs && settings.logs) && !(audit && settings.audit) && path != "/stats" && path != "/version")
        return false;
    if (request.count(http::field::authorization) != 1 ||
        !management.authorized(request[http::field::authorization])) {
        client->error(http::status::unauthorized, "Management credentials required");
    } else if (request.method() != http::verb::get || request.version() != 11) {
        client->error(http::status::method_not_allowed, "Use HTTP/1.1 GET");
    } else if (target == "/stats") {
        client->reply(http::status::ok, management.stats(active));
    } else if (target == "/version") {
        client->reply(http::status::ok, {{"name", "CamoAI"}, {"version", CAMOAI_VERSION}});
    } else {
        try {
            if (!logs && !audit) throw std::invalid_argument("Unexpected query");
            EventQuery query(target);
            if (query.stream) {
                if (!management.subscribe([client, &management, query] { stream_events(*client, management, query); }))
                    client->error(http::status::service_unavailable, "Stream limit reached");
                else client->handed_off = true;
            } else {
                Json events = Json::array();
                for (auto& event : management.read(query).events) events.push_back(*event);
                client->reply(http::status::ok, {{"events", std::move(events)}});
            }
        } catch (const std::invalid_argument&) {
            client->error(http::status::bad_request, "Invalid management query");
        }
    }
    return true;
}

struct PreparedRequest {
    std::string payload;
    bool streaming;
};

struct RequestError {
    http::status status;
    std::string_view message;
    std::string_view code;
    bool blocked = false;
};

std::expected<PreparedRequest, RequestError>
prepare_request(std::string_view input, const Provider& provider, Masking& masking) {
    constexpr RequestError invalid{http::status::bad_request, "Unsupported text request", "invalid_request"};
    try {
        auto body = parse_json(input);
        const bool streaming = provider.api == Api::mcp ? prepare_mcp(body,masking) :
                               provider.api == Api::chat ? mask_request(body, masking) :
                                                           mask_native(body, masking, provider.api);
        if (streaming && provider.operation != Operation::generate) return std::unexpected(invalid);
        masking.inspect_encoded(body);
        return PreparedRequest{body.dump(), streaming};
    } catch (const ToolInjection&) {
        return std::unexpected(RequestError{http::status::forbidden, "Tool result blocked by local policy",
                                            "tool_injection", true});
    } catch (const PolicyBlocked&) {
        return std::unexpected(RequestError{http::status::forbidden, "Request blocked by local privacy policy",
                                            "policy_blocked", true});
    } catch (const InferenceFailed&) {
        return std::unexpected(RequestError{http::status::service_unavailable, "Local entity detection failed",
                                            "ner_failed"});
    } catch (const Json::exception&) {
        return std::unexpected(invalid);
    } catch (const std::invalid_argument&) {
        return std::unexpected(invalid);
    } catch (const std::length_error&) {
        return std::unexpected(invalid);
    }
}

void handle(const std::shared_ptr<Client>& connection, CURL* curl, const Config& config,
            std::atomic_uint& active, Management& management) {
    auto& client = *connection;
    beast::flat_buffer buffer;
    http::request_parser<http::string_body> parser;
    parser.header_limit(client.server.max_header_bytes);
    parser.body_limit(client.server.max_request_bytes);
    const auto read_header = client.run([&](auto done) {
        http::async_read_header(client.stream, buffer, parser, done);
    });
    if (read_header) {
        if (read_header == http::error::header_limit) {
            client.event.ingress = true;
            client.error(http::status::request_header_fields_too_large, "Request headers exceed configured limit");
        } else if (read_header == http::error::body_limit) {
            client.event.ingress = true;
            client.error(http::status::payload_too_large, "Request body exceeds configured limit", "body_too_large");
        }
        return;
    }

    const auto& request = parser.get();
    client.version = request.version();
    if (request.count(http::field::host) != 1 || !local_host(request[http::field::host], config.server.port) ||
        (request.count(http::field::origin) != 0 && !(config.management.dashboard &&
         request.count(http::field::origin) == 1 && request.method() == http::verb::post &&
         request.target().starts_with("/discovery/findings/") && request.target().ends_with("/dismiss") &&
         request[http::field::origin] == "http://" + std::string(request[http::field::host])))) {
        client.error(http::status::forbidden, "Only direct local clients are allowed");
        return;
    }
    if (request.method() == http::verb::get && request.target() == "/healthz") {
        client.reply(http::status::ok, {{"status", "ok"}});
        return;
    }
    if (config.management.dashboard && request.method() == http::verb::get && request.target() == "/dashboard")
        return client.reply_body(http::status::ok, dashboard_html, "text/html; charset=utf-8");
    if (request.method() == http::verb::get && request.target() == "/metrics") {
        if (config.management.dashboard && (request.count(http::field::authorization) != 1 ||
            !management.authorized(request[http::field::authorization])))
            return client.error(http::status::unauthorized, "Management credentials required");
        const auto& policy = config.detection;
        auto metrics = policy.cache->metrics();
        metrics += "camoai_log_dropped_total " + std::to_string(management.output.dropped.load()) + "\n";
        metrics += "camoai_log_errors_total " + std::to_string(management.output.errors.load()) + "\n";
        if (config.observation) metrics += config.observation->metrics();
        if (policy.detector) metrics += policy.detector->quality_metrics();
        metrics += "camoai_ner_inferences_total " + std::to_string(policy.detector ? policy.detector->inferences() : 0) + "\n";
        metrics += "camoai_assisted_tasks_total " + std::to_string(policy.workers->assisted()) + "\n";
        client.reply_body(http::status::ok, std::move(metrics), "text/plain; version=0.0.4");
        return;
    }
    if (config.observation && request.target().starts_with("/discovery")) {
        auto observer = config.observation;
        if (request.count(http::field::authorization) != 1 || !management.authorized(request[http::field::authorization]))
            return client.error(http::status::unauthorized, "Management credentials required");
        std::string url(request.target());
        auto delimiter = url.find('?');
        auto path = url.substr(0,delimiter);
        auto query = delimiter == url.npos ? std::string{} : url.substr(delimiter+1);
        auto method = request.method();
        constexpr std::string_view prefix = "/discovery/findings/";
        try {
            if (method == http::verb::get) {
                if (url == "/discovery") return client.reply(http::status::ok,observer->summary());
                if (url == "/discovery/recommendations") return client.reply(http::status::ok,observer->recommendations());
                if (path == "/discovery/findings") return client.reply(http::status::ok,observer->page(query));
                if (url == "/discovery/stream") {
                    if (!management.subscribe([connection,observer,&management]{
                        connection->begin_sse();
                        uint64_t cursor = 0;
                        while (!management.stopping) {
                            auto page = observer->page("after=" + std::to_string(cursor));
                            for (auto& item : page.at("findings")) connection->chunk("event: finding\ndata: " + item.dump() + "\n\n");
                            cursor = page.at("cursor").get<uint64_t>();
                            if (page.at("findings").empty()) {
                                connection->chunk(": keep-alive\n\n");
                                std::this_thread::sleep_for(std::chrono::seconds(1));
                            }
                        }
                    })) client.error(http::status::service_unavailable,"Stream limit reached");
                    else client.handed_off = true;
                    return;
                }
            }
            if (method == http::verb::delete_ && url == "/discovery/findings") {
                observer->clear();
                return client.reply(http::status::ok,{{"cleared",true}});
            }
            if (url.starts_with(prefix)) {
                auto id = url.substr(prefix.size());
                bool dismiss = method == http::verb::post && id.ends_with("/dismiss");
                if (dismiss) id.resize(id.size()-8);
                if (dismiss || method == http::verb::get) {
                    auto item = observer->detail(id,dismiss);
                    if (!item.is_null()) return client.reply(http::status::ok,item);
                }
            }
            return client.error(http::status::not_found,"Unknown discovery route");
        } catch (const std::invalid_argument&) {
            return client.error(http::status::bad_request,"Invalid discovery query");
        }
    }
    if (manage(connection, management, config.management, request, active.load())) return;
    client.event.ingress = true;
    auto target = std::string(request.target());
    client.observer = config.observation;
    const Patterns* project_rules = nullptr;
    if (target.starts_with("/projects/")) {
        auto slash = target.find('/',10);
        client.project = target.substr(10,slash-10);
        auto project = config.projects.find(client.project);
        if (slash == target.npos || project == config.projects.end())
            return client.error(http::status::not_found,"Unknown project");
        project_rules = &project->second;
        target.erase(0,slash);
    }
    std::string application;
    const Patterns* app_rules = nullptr;
    if (target.starts_with("/apps/")) {
        const auto slash = target.find('/', 6);
        application = target.substr(6, slash - 6);
        const auto app = config.applications.find(application);
        if (slash == target.npos || app == config.applications.end())
            return client.error(http::status::not_found, "Unknown application route");
        app_rules = &app->second;
        target.erase(0, slash);
    }
    if (request.method() == http::verb::get && target.starts_with("/v1/models?client_version=") &&
        config.routes.contains("/v1/responses")) {
        // Codex uses a different model catalog schema from Anthropic and OpenAI.
        client.reply(http::status::ok, {{"models", config.codex_models}});
        return;
    }
    if (target == "/v1/messages?beta=true" || target == "/v1/messages/count_tokens?beta=true") {
        target.resize(target.find('?'));
    }
    std::string query;
    if (target.starts_with("/v1/models?")) {
        query = target.substr(target.find('?'));
        target.resize(target.find('?'));

    }
    std::string gemini_suffix;
    bool gemini_stream = false;
    if (target.starts_with("/v1beta/models/")) {
        const auto delimiter = target.find(':');
        const auto model = std::string_view(target).substr(15, delimiter - 15);
        const auto operation = delimiter == target.npos ? std::string{} : target.substr(delimiter);
        gemini_stream = operation == ":streamGenerateContent?alt=sse";
        if ((!gemini_stream && operation != ":generateContent" && operation != ":countTokens") ||
            model.empty() || model.find_first_not_of(characters::gemini_model) != model.npos ||
            model == "." || model == ".." || Masking(config.detection).contains_secret(model))
            return client.error(http::status::bad_request, "Invalid Gemini model or operation");
        gemini_suffix = target.substr(7);
        target = "/v1beta/models";
    } else if (target == "/v1beta/models") {
        return client.error(http::status::not_found, "Missing Gemini model");
    }
    std::string ticket;
    if (config.jobs && target.starts_with("/v1/responses/job_")) {
        ticket = target.substr(std::string_view("/v1/responses/").size());
        target = "/v1/responses";
    }
    const auto route = config.routes.find(target);
    if (route == config.routes.end()) {
        client.error(http::status::not_found, "Unknown route", "unknown_route");
        return;
    }
    const auto attach_route = [&] {
        client.event.ingress = false;
        client.event.provider = &route->second;
        client.event.application = application;
        client.event.project = client.project;
        client.event.app_rules = (app_rules ? app_rules->size() : 0) + (project_rules ? project_rules->size() : 0);
    };
    attach_route();
    auto policy = config.detection;
    auto scope = route->second.pseudonym_scope;
    if (project_rules) scope += "\nproject=" + client.project;
    if (!route->second.rules.empty() || app_rules || project_rules) {
        // A global cache hit cannot replace a scan under a stricter policy.
        policy.cache.reset();
        auto append = [&](const Patterns& extra) {
            policy.patterns.insert(policy.patterns.end(), extra.begin(), extra.end());
        };
        append(route->second.rules);
        if (app_rules) append(*app_rules);
        if (project_rules) append(*project_rules);
    }
    if (!gemini_suffix.empty() && Masking(policy).contains_secret(gemini_suffix))
        return client.error(http::status::bad_request, "Invalid Gemini model", "invalid_request");
    if (!query.empty() && !valid_model_query(std::string_view(query).substr(1), Masking(policy)))
        return client.error(http::status::bad_request, "Invalid model query", "invalid_request");
    const auto owner = Json::array({scope,application,client.project}).dump();
    const bool models = route->second.operation == Operation::models || !ticket.empty();
    const bool websocket = ticket.empty() && target == "/v1/responses" && beast::websocket::is_upgrade(request) &&
                           parser.is_done() && buffer.size() == 0;
    if (!websocket && request.method() != (models ? http::verb::get : http::verb::post)) {
        client.error(http::status::method_not_allowed, "Unsupported method for route", "method_not_allowed");
        return;
    }
    if (request.version() != 11 || request.count(http::field::expect) != 0) {
        client.error(http::status::bad_request, "Use HTTP/1.1 without Expect", "unsupported_http");
        return;
    }
    std::string encoding(request[http::field::content_encoding]);
    std::ranges::transform(encoding, encoding.begin(), [](unsigned char ch) { return std::tolower(ch); });
    if (!models && !websocket) {
        if (request.count(http::field::content_type) != 1 ||
            !media_is(request[http::field::content_type], "application/json") ||
            request.count(http::field::content_encoding) > 1 ||
            (request.count(http::field::content_encoding) && encoding != "identity" && !supports_encoding(encoding))) {
            client.error(http::status::unsupported_media_type, "Expected JSON with a supported content encoding", "unsupported_media_type");
            return;
        }

        const auto read_body = client.run([&](auto done) {
            http::async_read(client.stream, buffer, parser, done);
        });
        if (read_body) {
            if (!client.stream.socket().is_open()) {
                client.event.error_code = "client_read_failed";
                return;
            }
            if (read_body == http::error::body_limit) {
                client.error(http::status::payload_too_large, "Request body exceeds configured limit", "body_too_large");
            } else {
                client.error(http::status::bad_request, "Invalid request body", "invalid_body");
            }
            return;
        }
    }
    struct RequestSlot {
        Client& owner;
        ~RequestSlot() { owner.finish_processing(); }
    };
    auto previous = active.load();
    while (previous < config.server.max_concurrent_requests && !active.compare_exchange_weak(previous, previous + 1)) {}
    if (previous >= config.server.max_concurrent_requests) {
        client.error(http::status::service_unavailable, "Concurrent request limit reached", "overloaded");
        return;
    }
    client.processing = &active;
    RequestSlot slot{client};
    if (websocket) {
        client.upgrade(request);
        client.event.provider = nullptr;
        return client.socket->serve([&](std::string payload,bool warmup,std::stop_token stop,ResponsesSocket::Emit emit){
            Client channel(config.server);
            channel.emit = std::move(emit);
            channel.stop = stop;
            channel.project = client.project;
            channel.observer = config.observation;
            channel.event = client.event;
            channel.event.start = Clock::now();
            channel.event.provider = &route->second;
            channel.event.websocket = true;
            Masking turn(policy,config.pseudonym_key,scope);
            auto prepared = prepare_request(payload,route->second,turn);
            channel.event.processing_ms = std::chrono::duration<double,std::milli>(Clock::now()-channel.event.start).count();
            channel.event.counts = std::move(turn.counts);
            if (!prepared) {
                const auto& error = prepared.error();
                channel.event.blocked = error.blocked;
                channel.error(error.status,error.message,error.code);
            } else if (warmup) {
                channel.event.status = 200;
                channel.emit({{"type","camo.warmup"}});
            } else if (!stop.stop_requested()) {
                std::unique_ptr<CURL,decltype(&curl_easy_cleanup)> upstream(curl_easy_init(),curl_easy_cleanup);
                if (!upstream) throw std::runtime_error("Cannot create upstream");
                forward(upstream.get(),channel,route->second,prepared->payload,turn,true,request.base());
            }
            if (stop.stop_requested()) channel.event.error_code = "cancelled";
            management.record(channel.event);
        },active);
    }
    if (!ticket.empty()) {
        client.jobs = config.jobs;
        client.job = config.jobs->lookup(ticket,owner);
        if (!client.job) return client.error(http::status::not_found,"Unknown job");
        std::unique_lock lock(client.job->lock,std::try_to_lock);
        if (!lock) return client.error(http::status::conflict,"Job already being polled");
        if (client.job->upstream.empty() || !config.jobs->lookup(ticket,owner))
            return client.error(http::status::not_found,"Unknown job");
        auto provider = route->second;
        provider.operation = Operation::models;
        provider.upstream_url += "/" + client.job->upstream;
        auto context = client.job->masking;
        return forward(curl,client,provider,{},context,false,request.base());
    }
    camo::Masking masking(policy, config.pseudonym_key, scope);
    if (models) {
        auto provider = route->second;
        provider.upstream_url += query;
        forward(curl, client, provider, {}, masking, false, request.base());
        return;
    }
    const auto start = Clock::now();
    std::string decoded;
    std::string_view body = request.body();
    if (!encoding.empty() && encoding != "identity") {
        try {
            decoded = decompress(body, encoding, client.server.max_request_bytes);
            body = decoded;
        } catch (const std::length_error&) {
            return client.error(http::status::payload_too_large, "Decoded request exceeds limit", "body_too_large");
        } catch (const std::invalid_argument&) {
            return client.error(http::status::bad_request, "Invalid compressed request", "invalid_compression");
        }
    }
    auto prepared = prepare_request(body, route->second, masking);
    client.event.processing_ms = std::chrono::duration<double, std::milli>(Clock::now() - start).count();
    client.event.counts = masking.counts;
    if (!prepared) {
        const auto& error = prepared.error();
        client.event.blocked = error.blocked;
        client.error(error.status, error.message, error.code);
        return;
    }
    if (!gemini_suffix.empty()) {
        auto gemini = route->second;
        gemini.upstream_url += gemini_suffix;
        return forward(curl, client, gemini, prepared->payload, masking, gemini_stream, request.base());
    }
    if (config.jobs && target == "/v1/responses" && parse_json(prepared->payload).value("background",Json(false)) == true) {
        if (prepared->streaming) return client.error(http::status::bad_request,"Background streaming unsupported");
        client.jobs = config.jobs;
        client.job = config.jobs->reserve(owner,masking);
        if (!client.job) return client.error(http::status::service_unavailable,"Job capacity reached");
        std::lock_guard lock(client.job->lock);
        forward(curl,client,route->second,prepared->payload,masking,false,request.base());
        if (client.job->upstream.empty() || client.event.status != 200) config.jobs->remove(client.job);
        return;
    }
    forward(curl, client, route->second, prepared->payload, masking, prepared->streaming, request.base());
}

} // namespace

void serve(Config& config) {
    net::io_context listener;
    tcp::acceptor acceptor(listener, {net::ip::make_address_v4(defaults::loopback_address), config.server.port});
    const auto requested = config.server;
    config.server.port = acceptor.local_endpoint().port();
    const auto settings = config.server;
    const auto admin = config.management;
    const auto parallelism = config.parallelism;
    auto scheduler = config.detection.workers;
    Management management(admin);
    std::shared_ptr<const Config> snapshot = std::make_shared<Config>(std::move(config));
    net::signal_set reload(listener, SIGHUP);
    net::signal_set shutdown_signals(listener, SIGINT, SIGTERM);
    std::stop_source shutdown;
    shutdown_signals.async_wait([&](beast::error_code ec, int) {
        if (ec) return;
        scheduler->stop();
        management.stop_streams();
        shutdown.request_stop();
        listener.stop();
    });
    acceptor.non_blocking(true);
    std::function<void()> arm;
    arm = [&] {
        reload.async_wait([&](beast::error_code ec, int) {
            if (ec) return;
            arm();
            try {
                auto next = std::make_shared<Config>(config_from_env(scheduler));
                if (next->server != requested || next->management != admin || next->parallelism != parallelism)
                    throw std::invalid_argument("Restart required");
                next->server = settings;
                std::atomic_store(&snapshot, std::shared_ptr<const Config>(std::move(next)));
                ++management.reloads;
                std::cerr << "CamoAI configuration reloaded\n";
            } catch (const std::exception&) {
                ++management.reload_failures;
                std::cerr << "CamoAI reload rejected, previous configuration retained\n";
            }
        });
    };
    arm();
    std::atomic_uint active{0};
    std::mutex startup;
    bool ready = false;
    std::vector<std::jthread> workers;
    std::unique_lock starting(startup);
    for (unsigned i = 0; i < settings.workers; ++i) {
        workers.emplace_back([&](std::stop_token stop) {
            {
                const std::lock_guard lock(startup);
                if (!ready) return;
            }

            const std::unique_ptr<CURL, decltype(&curl_easy_cleanup)> curl(curl_easy_init(), curl_easy_cleanup);
            if (!curl) return;
            while (!stop.stop_requested()) {
                auto client = std::make_shared<Client>(settings);
                beast::error_code error;
                if (!scheduler->acquire_accept()) return;
                pollfd pending{acceptor.native_handle(), POLLIN, 0};
                while (!shutdown.stop_requested() && ::poll(&pending,1,100) <= 0) {}
                if (shutdown.stop_requested()) { scheduler->release_accept(); return; }
                acceptor.accept(client->stream.socket(), error);
                scheduler->release_accept();
                if (error == net::error::would_block || error == net::error::try_again ||
                    error == net::error::interrupted || error == net::error::connection_aborted) continue;
                if (error) return;
                // Pin the descriptor while interrupting reads. Completed HTTP requests can still write their replies.
                struct ReadHandle {
                    int fd;
                    ~ReadHandle() { if (fd >= 0) ::close(fd); }
                } handle_fd{::dup(client->stream.socket().native_handle())};
                std::stop_callback interrupt(shutdown.get_token(), [&] {
                    if (handle_fd.fd >= 0) ::shutdown(handle_fd.fd, SHUT_RD);
                });
                client->event.start = Clock::now();
                client->stream.socket().set_option(tcp::no_delay(true), error);
                auto current = std::atomic_load(&snapshot);
                try {
                    handle(client, curl.get(), *current, active, management);
                } catch (const std::exception&) {
                    // Never record exception text, which can carry request data.
                    if (!client->handed_off && client->event.provider && client->event.error_code.empty())
                        client->event.error_code = "internal_error";
                }
                if (!client->handed_off) management.record(client->event);
            }
        });
    }
    ready = true;
    starting.unlock();
    std::cout << "CamoAI listening on http://" << defaults::loopback_address << ":" << settings.port << std::endl;
    listener.run();
    for (auto& worker : workers) worker.join();
    management.join_streams();
    // Management destruction now drains AsyncLog after the final producer exits.
}

} // namespace camo
