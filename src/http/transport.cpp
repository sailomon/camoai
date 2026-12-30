// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "http/transport.hpp"
#include "http/upload_observation.hpp"
#include "api/adapters.hpp"
#include "core/errors.hpp"
#include "detection/observation.hpp"
#include "api/fast_response.hpp"
#include "api/protocol.hpp"
#include "http/routing.hpp"

#include <curl/curl.h>

#include <algorithm>
#include <condition_variable>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>

namespace camo {
namespace {

using Clock = std::chrono::steady_clock;
namespace beast = boost::beast;
namespace http = beast::http;

class Transfer {
public:
    Json mcp_id;
    Transfer(CURL* curl, Client& client, Masking* masking, bool streaming, Api api, bool passthrough)
        : curl_(curl), client_(client), masking_(masking), streaming_(streaming),
          api_(api), raw_(passthrough || (masking && masking->shadow())), passthrough_(passthrough) {
        if (!raw_) {
            sse_ = std::make_unique<camo::SseResponse>(*masking_,
                [&client](std::string_view frame) { client.chunk(frame); }, api,
                client.server.max_sse_event_bytes);
        }
        if (raw_ && client_.emit) {
            raw_framer_ = std::make_unique<SseFramer>(client_.server.max_sse_event_bytes,
                [this](std::string_view, std::string_view data) {
                    if (data.empty() || data == "[DONE]") return;
                    std::string frame = "data: ";
                    frame.append(data);
                    client_.chunk(frame);
                },
                [] {}, [] { return false; });
        }
    }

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
            client_.event.input_tokens = raw_ ? raw_usage_.input_tokens : sse_->input_tokens;
            client_.event.output_tokens = raw_ ? raw_usage_.output_tokens : sse_->output_tokens;
            if (raw_) {
                if (result != CURLE_OK && result != CURLE_ABORTED_BY_CALLBACK &&
                    client_.event.error_code.empty())
                    client_.event.error_code = errors::stream_interrupted;
                client_.end_sse();
                return;
            }
            if (sse_->done()) {
                if (!raw_ && masking_->restore_enabled()) client_.event.restore_applied = true;
                return;
            }
            if (api_ == Api::gemini && result == CURLE_OK) return client_.end_sse();
            if (client_.event.error_code.empty()) client_.event.error_code = errors::stream_interrupted;
            try {
                client_.chunk(interrupted_stream_frame(api_));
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
        if (client_.stop.stop_possible() && client_.stop.stop_requested()) {
            client_.error(errors::cancelled_request);
            return;
        }
        if (result == CURLE_ABORTED_BY_CALLBACK && client_.peer_disconnected()) {
            if (client_.event.error_code.empty()) client_.event.error_code = errors::client_write_failed;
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
        if (raw_) {
            if (passthrough_) {
                client_.reply_body(http::status::ok, std::move(body_), "application/json");
                return;
            }
            try {
                auto inspected = camo::parse_json(body_);
                camo::capture_usage(inspected, client_.event.input_tokens, client_.event.output_tokens);
                if (client_.shadow_job) client_.jobs->track_shadow(inspected, client_.shadow_job);
                if (api_ == Api::mcp) adapters::McpAdapter::protect(inspected, *masking_, mcp_id);
            } catch (...) {
                ++masking_->counts.shadow_errors;
            }
            client_.event.counts = masking_->counts;
            client_.reply_body(http::status::ok, std::move(body_), "application/json");
            return;
        }

        if (api_ == Api::chat && !client_.job && !client_.shadow_job) {
            std::string restored;
            try {
                const auto restore_start = Clock::now();
                const auto fast = restore_chat_response_fast(body_, *masking_, client_.event.input_tokens,
                                                             client_.event.output_tokens, restored);
                client_.event.restore_ms += std::chrono::duration<double, std::milli>(
                    Clock::now() - restore_start).count();
                if (fast == FastResponseResult::handled) {
                    client_.event.restore_applied = masking_->restore_enabled();
                    client_.reply_body(http::status::ok, std::move(restored), "application/json");
                    return;
                }
            } catch (const ProtectedField& field) {
                return client_.error(errors::field(field.kind));
            } catch (const PolicyBlocked&) {
                return client_.error(errors::mcp_policy);
            } catch (const std::exception&) {
                client_.error(errors::invalid_upstream_response);
                return;
            }
        }

        Json response;
        try {
            response = camo::parse_json(body_);
            camo::capture_usage(response, client_.event.input_tokens, client_.event.output_tokens);
            if (client_.job) client_.jobs->protect(response,client_.job);
            if (api_ == Api::mcp) {
                adapters::McpAdapter::protect(response,*masking_,mcp_id);
                client_.event.counts = masking_->counts;
            } else {
                const auto restore_start = Clock::now();
                adapters::restore(api_, response, *masking_);
                client_.event.restore_ms += std::chrono::duration<double, std::milli>(
                    Clock::now() - restore_start).count();
                client_.event.restore_applied = masking_->restore_enabled();
            }
        } catch (const ProtectedField& field) {
            return client_.error(errors::field(field.kind));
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
            if (raw_) {
                if (!passthrough_) raw_usage_.feed(bytes);
                if (raw_framer_) raw_framer_->feed(bytes);
                else client_.chunk(bytes);
                return;
            }
            if (sse_->done()) return;
            sse_->feed(bytes);
            if (sse_->done()) client_.end_sse();
        } else {
            if (bytes.size() > client_.server.max_response_bytes - body_.size()) {
                throw std::length_error("Upstream response exceeds limit");
            }
            body_.append(bytes);
        }
    }

    CURL* curl_;
    Client& client_;
    camo::Masking* masking_;
    bool streaming_;
    Api api_;
    bool raw_;
    bool passthrough_ = false;
    bool started_ = false;
    std::unique_ptr<camo::SseResponse> sse_;
    camo::ShadowUsageParser raw_usage_;
    std::unique_ptr<SseFramer> raw_framer_;
    std::string body_;
};

} // namespace

std::string interrupted_stream_frame(Api api, std::string_view message) {
    Json error{{"message", message}, {"type", "camoai_error"}};
    Json frame{{"error", error}};
    if (api == Api::messages) frame["type"] = "error";
    if (api == Api::responses)
        frame = {{"type", "error"}, {"code", "server_error"}, {"message", error.at("message")}};
    const std::string prefix = api == Api::chat ? "" : "event: error\n";
    return prefix + "data: " + frame.dump() + "\n\n";
}

namespace {

bool safe_header_value(std::string_view value) {
    return std::ranges::none_of(value, [](unsigned char c) {
        return (c < 0x20 && c != '\t') || c == 0x7f;
    });
}

bool valid_mcp_version(std::string_view version) {
    if (version.size() != 10 || version[4] != '-' || version[7] != '-') return false;
    for (std::size_t i = 0; i < version.size(); ++i) {
        if (i == 4 || i == 7) continue;
        if (version[i] < '0' || version[i] > '9') return false;
    }
    const int year = (version[0] - '0') * 1000 + (version[1] - '0') * 100 +
                     (version[2] - '0') * 10 + (version[3] - '0');
    const int month = (version[5] - '0') * 10 + (version[6] - '0');
    const int day = (version[8] - '0') * 10 + (version[9] - '0');
    if (month < 1 || month > 12) return false;
    static constexpr int days[] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    const bool leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    const int max_day = month == 2 && leap ? 29 : days[month - 1];
    return day >= 1 && day <= max_day;
}

void submit_upstream_upload(Client& client, const Provider& config, std::string_view payload,
                            const UploadObservation& upload) {
    if (!client.observer || payload.empty()) return;
    client.observer->submit(payload, config.name, client.event.application, client.event.project,
                            upload.outcome(payload.size()), client.event.model, client.event.effort);
}

} // namespace

std::expected<ForwardHeaders, RequestError> forward_headers(const http::fields& fields, const Provider& provider) {
    ForwardHeaders result;
    if (provider.api == Api::messages) {
        if (fields.count("anthropic-version") > 1 || fields.count("anthropic-beta") > 1)
            return std::unexpected(errors::invalid);
        if (fields.count("anthropic-version")) {
            const auto value = std::string_view(fields["anthropic-version"]);
            if (!safe_header_value(value)) return std::unexpected(errors::invalid);
            result.anthropic_version = std::string(value);
        }
        if (fields.count("anthropic-beta")) {
            const auto value = std::string_view(fields["anthropic-beta"]);
            if (!safe_header_value(value)) return std::unexpected(errors::invalid);
            result.anthropic_beta = std::string(value);
        }
    } else if (provider.api == Api::mcp && fields.count("MCP-Protocol-Version")) {
        if (fields.count("MCP-Protocol-Version") != 1) return std::unexpected(errors::invalid);
        const auto version = std::string_view(fields["MCP-Protocol-Version"]);
        if (!valid_mcp_version(version)) return std::unexpected(errors::invalid);
        result.mcp_protocol_version = std::string(version);
    }
    return result;
}

curl_slist* build_forward_headers(const Provider& config, const ForwardHeaders& headers, bool streaming) {
    curl_slist* list = nullptr;
    const auto header = [&](const std::string& value) {
        auto* next = curl_slist_append(list, value.c_str());
        if (!next) {
            curl_slist_free_all(list);
            throw std::bad_alloc();
        }
        list = next;
    };
    header("Content-Type: application/json");
    header(streaming ? "Accept: text/event-stream" : "Accept: application/json");
    header("Expect:");
    if (!config.api_key.empty()) {
        const bool use_key = config.auth == "x-api-key" ||
            (config.auth == "auto" && config.api == Api::messages);
        if (config.api == Api::gemini && config.auth == "auto")
            header("x-goog-api-key: " + config.api_key);
        else header((use_key ? "x-api-key: " : "Authorization: Bearer ") + config.api_key);
    }
    if (config.api == Api::messages) {
        const auto& version = headers.anthropic_version;
        header(version.empty() ? "anthropic-version: 2023-06-01" : "anthropic-version: " + version);
        if (headers.anthropic_beta) header("anthropic-beta: " + *headers.anthropic_beta);
    }
    if (headers.mcp_protocol_version)
        header("MCP-Protocol-Version: " + *headers.mcp_protocol_version);
    return list;
}

void configure_upstream(CURL* curl, const Provider& config, const ServerSettings& settings, curl_slist* headers) {
    const auto option = [curl](CURLoption name, auto value) { set_upstream_option(curl, name, value); };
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
    option(CURLOPT_HTTPHEADER, headers);
    option(CURLOPT_CONNECTTIMEOUT, settings.connect_timeout_seconds);
    option(CURLOPT_TIMEOUT, settings.upstream_timeout_seconds);
    option(CURLOPT_NOSIGNAL, 1L);
    option(CURLOPT_ACCEPT_ENCODING, "");
}

void observe_upstream_upload(Client& client, CURL* curl, const Provider& config, std::string_view payload) {
    curl_off_t sent = 0;
    const auto measured = curl_easy_getinfo(curl, CURLINFO_SIZE_UPLOAD_T, &sent) == CURLE_OK;
    UploadObservation upload;
    upload.observe(sent, measured);
    submit_upstream_upload(client, config, payload, upload);
}

namespace {

void forward_impl(CURL* curl, Client& client, const Provider& config, std::string_view payload,
                  camo::Masking* masking, bool streaming, const ForwardHeaders& headers,
                  bool passthrough) {
    if (passthrough) client.event.passthrough = true;
    else if (masking) {
        client.event.masking = true;
        client.event.restore_enabled = masking->restore_enabled();
    }
    const int max_attempts = client.server.upstream_max_attempts
        ? static_cast<int>(client.server.upstream_max_attempts) : 1;
    UploadObservation upload;
    for (int attempt = 0; ; ++attempt) {
        curl_easy_reset(curl);
        std::unique_ptr<curl_slist, decltype(&curl_slist_free_all)> list(
            build_forward_headers(config, headers, streaming), curl_slist_free_all);
        Transfer transfer(curl, client, masking, streaming, config.api, passthrough);
        if (config.api == Api::mcp) {
            transfer.mcp_id = parse_json(payload).value("id",Json());
            if (headers.mcp_protocol_version) {
                const auto& version = *headers.mcp_protocol_version;
                if (version.size() != 10 || version.find_first_not_of("0123456789-") != version.npos)
                    return client.error(errors::invalid);
            }
        }
        configure_upstream(curl, config, client.server, list.get());
        const auto option = [curl](CURLoption name, auto value) { set_upstream_option(curl, name, value); };
        if (config.operation == Operation::models) {
            option(CURLOPT_HTTPGET, 1L);
        } else {
            option(CURLOPT_POSTFIELDSIZE_LARGE, static_cast<curl_off_t>(payload.size()));
            option(CURLOPT_POSTFIELDS, payload.data());
        }
        option(CURLOPT_WRITEFUNCTION, &Transfer::receive);
        option(CURLOPT_WRITEDATA, &transfer);
        option(CURLOPT_NOPROGRESS, 0L);
        option(CURLOPT_XFERINFODATA, &client);
        option(CURLOPT_XFERINFOFUNCTION, +[](void* data, curl_off_t, curl_off_t, curl_off_t, curl_off_t) -> int {
            auto& client = *static_cast<Client*>(data);
            if (client.stop.stop_possible() && client.stop.stop_requested()) return 1;
            return client.peer_disconnected() ? 1 : 0;
        });
        const auto start = Clock::now();
        ++client.event.upstream_attempts;
        auto result = curl_easy_perform(curl);
        client.event.upstream_ms += std::chrono::duration<double, std::milli>(Clock::now() - start).count();
        curl_off_t attempt_sent = 0;
        const auto attempt_measured =
            curl_easy_getinfo(curl, CURLINFO_SIZE_UPLOAD_T, &attempt_sent) == CURLE_OK;
        upload.observe(attempt_sent, attempt_measured);
        long status = 0;
        curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
        const bool retryable = config.operation == Operation::models && status >= 500 && status <= 599;
        const auto cancelled = [&] {
            return (client.stop.stop_possible() && client.stop.stop_requested()) ||
                   client.peer_disconnected();
        };
        if (retryable && !streaming && attempt + 1 < max_attempts && !cancelled()) {
            const auto wait_start = Clock::now();
            const auto delay = std::chrono::milliseconds(
                static_cast<unsigned long long>(client.server.upstream_retry_backoff_ms) << attempt);
            if (delay.count() > 0 && !cancelled()) {
                std::mutex mutex;
                std::condition_variable ready;
                std::stop_callback wake(client.stop, [&] {
                    std::lock_guard lock(mutex);
                    ready.notify_all();
                });
                std::unique_lock lock(mutex);
                ready.wait_for(lock, delay, [&] { return client.stop.stop_requested(); });
            }
            client.event.upstream_backoff_ms +=
                std::chrono::duration<double, std::milli>(Clock::now() - wait_start).count();
            if (!cancelled()) continue;
        }
        submit_upstream_upload(client, config, payload, upload);
        transfer.finish(result);
        return;
    }
}

} // namespace

void forward(CURL* curl, Client& client, const Provider& config, std::string_view payload,
             camo::Masking& masking, bool streaming, const ForwardHeaders& headers) {
    forward_impl(curl, client, config, payload, &masking, streaming, headers, false);
}

void forward_passthrough(CURL* curl, Client& client, const Provider& config, std::string_view payload,
                         bool streaming, const ForwardHeaders& headers) {
    forward_impl(curl, client, config, payload, nullptr, streaming, headers, true);
}

} // namespace camo
