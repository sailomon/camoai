#include "transport.hpp"
#include "adapters.hpp"
#include "errors.hpp"
#include "observation.hpp"
#include "protocol.hpp"
#include "routing.hpp"

#include <curl/curl.h>

#include <memory>
#include <stdexcept>
#include <string>
#include <utility>

namespace camo {
namespace {

using Clock = std::chrono::steady_clock;
namespace beast = boost::beast;
namespace http = beast::http;

class Transfer {
public:
    Json mcp_id;
    Transfer(CURL* curl, Client& client, Masking& masking, bool streaming, Api api)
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
            if (client_.event.error_code.empty()) client_.event.error_code = errors::stream_interrupted;
            try {
                Json error{{"message", errors::stream_interrupted_message}, {"type", "camoai_error"}};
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
            client_.error(errors::upstream_http(static_cast<http::status>(status)));
            return;
        }
        if (result == CURLE_OPERATION_TIMEDOUT) {
            client_.error(errors::upstream_timeout);
            return;
        }
        if (result != CURLE_OK && result != CURLE_WRITE_ERROR) {
            client_.error(errors::upstream_transport);
            return;
        }
        if (api_ == Api::mcp && mcp_id.is_null() && result == CURLE_OK && status == 202)
            return client_.reply_body(http::status::accepted,"","application/json");
        if (result != CURLE_OK || status != 200 || streaming_ || !has_media("application/json")) {
            client_.error(errors::invalid_upstream_response);
            return;
        }

        Json response;
        try {
            response = camo::parse_json(body_);
            if (client_.job) client_.jobs->protect(response,client_.job);
            if (api_ == Api::mcp) {
                adapters::McpAdapter::protect(response,masking_,mcp_id);
                client_.event.counts = masking_.counts;
            } else adapters::restore(api_, response, masking_);
        } catch (const PolicyBlocked&) {
            return client_.error(errors::mcp_policy);
        } catch (const std::exception&) {
            client_.error(errors::invalid_upstream_response);
            return;
        }
        client_.reply(http::status::ok, response);
    }

private:
    bool has_media(std::string_view expected) const {
        char* content_type = nullptr;
        return curl_easy_getinfo(curl_, CURLINFO_CONTENT_TYPE, &content_type) == CURLE_OK &&
               content_type && routing::media_is(content_type, expected);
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

} // namespace

ForwardHeaders forward_headers(const http::fields& fields, const Provider& provider) {
    ForwardHeaders result;
    if (provider.api == Api::messages) {
        result.anthropic_version = std::string(fields["anthropic-version"]);
        if (fields.count("anthropic-beta")) result.anthropic_beta = std::string(fields["anthropic-beta"]);
    } else if (provider.api == Api::mcp && fields.count("MCP-Protocol-Version")) {
        result.mcp_protocol_version = std::string(fields["MCP-Protocol-Version"]);
    }
    return result;
}

void forward(CURL* curl, Client& client, const Provider& config, std::string_view payload,
             camo::Masking& masking, bool streaming, const ForwardHeaders& headers) {
    curl_easy_reset(curl);
    std::unique_ptr<curl_slist, decltype(&curl_slist_free_all)> list(nullptr, curl_slist_free_all);
    const auto header = [&](const char* value) {
        auto* next = curl_slist_append(list.get(), value);
        if (!next) throw std::bad_alloc();
        list.release();
        list.reset(next);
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
        const auto& version = headers.anthropic_version;
        header(version.empty() ? "anthropic-version: 2023-06-01" :
               ("anthropic-version: " + version).c_str());
        if (headers.anthropic_beta) {
            header(("anthropic-beta: " + *headers.anthropic_beta).c_str());
        }
    }

    Transfer transfer(curl, client, masking, streaming, config.api);
    if (config.api == Api::mcp) {
        transfer.mcp_id = parse_json(payload).value("id",Json());
        if (headers.mcp_protocol_version) {
            const auto& version = *headers.mcp_protocol_version;
            if (version.size() != 10 || version.find_first_not_of("0123456789-") != version.npos)
                return client.error(errors::invalid);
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
    option(CURLOPT_HTTPHEADER, list.get());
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

} // namespace camo
