#include "async_transport.hpp"
#include "errors.hpp"
#include "observation.hpp"
#include "protocol.hpp"
#include "routing.hpp"

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <curl/curl.h>

#include <algorithm>
#include <chrono>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>

namespace camo {
namespace {

namespace asio = boost::asio;
namespace beast = boost::beast;
namespace http = beast::http;

class AsyncStreamState {
public:
    AsyncStreamState(Client& client, Masking& masking, Api api, bool streaming, std::stop_token stop)
        : client_(client), masking_(masking), streaming_(streaming), api_(api), stop_(stop),
          sse_(masking, [&client](std::string_view frame) { client.chunk(frame); }, api, client.server.max_sse_event_bytes) {}
    ~AsyncStreamState() { if (headers_) curl_slist_free_all(headers_); }

    static std::size_t receive(char* data, std::size_t size, std::size_t count, void* context) noexcept {
        try {
            auto& state = *static_cast<AsyncStreamState*>(context);
            if (size * count != 0) state.consume({data, size * count});
            return size * count;
        } catch (...) {
            return 0;
        }
    }

    static int progress(void* data, curl_off_t, curl_off_t, curl_off_t, curl_off_t) {
        return static_cast<AsyncStreamState*>(data)->stop_.stop_requested() ? 1 : 0;
    }

    bool consume(std::string_view bytes) {
        long status = 0;
        curl_easy_getinfo(curl_, CURLINFO_RESPONSE_CODE, &status);
        if (status != 200) return true;
        if (!started_) {
            if (!has_media("text/event-stream")) throw std::invalid_argument("Upstream did not return SSE");
            started_ = true;
            client_.begin_sse();
        }
        if (!sse_.done()) {
            sse_.feed(bytes);
            if (sse_.done()) client_.end_sse();
        }
        return true;
    }

    void set_curl(CURL* curl) { curl_ = curl; }
    void set_headers(curl_slist* headers) { headers_ = headers; }

    void finish(CURLcode result) {
        if (started_) {
            if (sse_.done()) return;
            if (api_ == Api::gemini && result == CURLE_OK) return client_.end_sse();
            if (client_.event.error_code.empty()) client_.event.error_code = errors::stream_interrupted;
            try {
                Json error{{"message", errors::stream_interrupted_message}, {"type", "camoai_error"}};
                Json frame{{"error", error}};
                if (api_ == Api::messages) frame["type"] = "error";
                if (api_ == Api::responses)
                    frame = {{"type", "error"}, {"code", "server_error"}, {"message", error.at("message")}};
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
        } else if (result == CURLE_OPERATION_TIMEDOUT) {
            client_.error(errors::upstream_timeout);
        } else if (stop_.stop_requested()) {
            client_.error(errors::cancelled_request);
        } else if (result != CURLE_OK && result != CURLE_WRITE_ERROR) {
            client_.error(errors::upstream_transport);
        } else {
            client_.error(errors::invalid_upstream_response);
        }
    }

private:
    bool has_media(std::string_view expected) const {
        char* content_type = nullptr;
        return curl_easy_getinfo(curl_, CURLINFO_CONTENT_TYPE, &content_type) == CURLE_OK &&
               content_type && routing::media_is(content_type, expected);
    }

    CURL* curl_ = nullptr;
    curl_slist* headers_ = nullptr;
    Client& client_;
    Masking& masking_;
    bool streaming_;
    Api api_;
    std::stop_token stop_;
    bool started_ = false;
    SseResponse sse_;
};

CURL* make_easy(CURL* curl, AsyncStreamState& state, const ServerSettings& settings, const Provider& config,
                std::string& payload, bool streaming, const ForwardHeaders& headers) {
    if (!curl) throw std::runtime_error("Cannot create upstream");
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
        const bool use_key = config.auth == "x-api-key" || (config.auth == "auto" && config.api == Api::messages);
        if (config.api == Api::gemini && config.auth == "auto")
            header(("x-goog-api-key: " + config.api_key).c_str());
        else header(((use_key ? "x-api-key: " : "Authorization: Bearer ") + config.api_key).c_str());
    }
    if (config.api == Api::messages) {
        const auto& version = headers.anthropic_version;
        header(version.empty() ? "anthropic-version: 2023-06-01" :
               ("anthropic-version: " + version).c_str());
        if (headers.anthropic_beta)
            header(("anthropic-beta: " + *headers.anthropic_beta).c_str());
    }
    const auto option = [curl](CURLoption name, auto value) {
        if (curl_easy_setopt(curl, name, value) != CURLE_OK)
            throw std::runtime_error("Cannot configure upstream connection");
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
    state.set_headers(list.release());
    option(CURLOPT_POSTFIELDSIZE_LARGE, static_cast<curl_off_t>(payload.size()));
    option(CURLOPT_POSTFIELDS, payload.data());
    option(CURLOPT_CONNECTTIMEOUT, settings.connect_timeout_seconds);
    option(CURLOPT_TIMEOUT, settings.upstream_timeout_seconds);
    option(CURLOPT_NOSIGNAL, 1L);
    option(CURLOPT_ACCEPT_ENCODING, "");
    option(CURLOPT_WRITEFUNCTION, &AsyncStreamState::receive);
    option(CURLOPT_WRITEDATA, &state);
    option(CURLOPT_NOPROGRESS, 0L);
    option(CURLOPT_XFERINFODATA, &state);
    option(CURLOPT_XFERINFOFUNCTION, &AsyncStreamState::progress);
    return curl;
}

asio::awaitable<CURLcode> perform_multi(CURL* easy, CURLM* multi, std::stop_token stop) {
    int running = 0;
    CURLcode result = CURLE_OK;
    if (curl_multi_add_handle(multi, easy) != CURLM_OK) co_return CURLE_FAILED_INIT;
    struct Detach {
        CURLM* multi;
        CURL* easy;
        ~Detach() { curl_multi_remove_handle(multi, easy); }
    } detach{multi, easy};
    for (;;) {
        if (stop.stop_requested()) {
            result = CURLE_ABORTED_BY_CALLBACK;
            break;
        }
        const auto status = curl_multi_perform(multi, &running);
        if (status != CURLM_OK) {
            result = CURLE_FAILED_INIT;
            break;
        }
        int queued = 0;
        bool done = false;
        while (auto* message = curl_multi_info_read(multi, &queued)) {
            if (message->msg == CURLMSG_DONE && message->easy_handle == easy) {
                result = message->data.result;
                done = true;
            }
        }
        if (!running || done) break;
        int ready = 0;
        curl_multi_poll(multi, nullptr, 0, 1, &ready);
        co_await asio::post(co_await asio::this_coro::executor, asio::use_awaitable);
    }
    co_return result;
}

} // namespace

StreamPool::StreamPool(unsigned threads, unsigned max_active)
    : work_(boost::asio::make_work_guard(io_)), limit_(max_active) {
    if (!threads || !max_active) throw std::invalid_argument("Invalid stream pool settings");
    workers_.reserve(threads);
    for (unsigned i = 0; i < threads; ++i) workers_.emplace_back([this] { io_.run(); });
}

StreamPool::~StreamPool() {
    stop_.request_stop();
    work_.reset();
    workers_.clear();
    std::lock_guard lock(handles_mutex_);
    for (auto* multi : idle_multis_) curl_multi_cleanup(multi);
    idle_multis_.clear();
}

CURLM* StreamPool::acquire_multi() {
    {
        std::lock_guard lock(handles_mutex_);
        if (!idle_multis_.empty()) {
            auto* multi = idle_multis_.back();
            idle_multis_.pop_back();
            return multi;
        }
    }
    auto* multi = curl_multi_init();
    if (!multi) throw std::runtime_error("Cannot create upstream handles");
    return multi;
}

void StreamPool::release_multi(CURLM* multi) {
    if (!multi) return;
    std::lock_guard lock(handles_mutex_);
    if (idle_multis_.size() < 64) idle_multis_.push_back(multi);
    else curl_multi_cleanup(multi);
}

bool StreamPool::submit(Job job) {
    const auto previous = active_.fetch_add(1);
    if (previous >= limit_ || stop_.stop_requested()) {
        active_.fetch_sub(1);
        return false;
    }
    struct Done {
        StreamPool* pool;
        ~Done() { pool->active_.fetch_sub(1); }
    };
    auto done = std::make_shared<Done>(this);
    asio::co_spawn(io_, [job = std::move(job), token = stop_.get_token(), done = std::move(done)]() mutable
                              -> asio::awaitable<void> {
        try {
            co_await job(token);
        } catch (...) {
        }
        co_return;
    }, asio::detached);
    return true;
}

asio::awaitable<void> forward_stream(Client& client, StreamPool& pool,
                                     std::shared_ptr<const Provider> provider,
                                     std::string payload, Masking masking,
                                     bool streaming, ForwardHeaders headers, std::stop_token stop) {
    AsyncStreamState state(client, masking, provider->api, streaming, stop);
    auto* multi = pool.acquire_multi();
    struct Lease {
        StreamPool& pool;
        CURLM* multi;
        ~Lease() { pool.release_multi(multi); }
    } lease{pool, multi};
    std::unique_ptr<CURL, decltype(&curl_easy_cleanup)> easy(curl_easy_init(), curl_easy_cleanup);
    try {
        if (!easy) throw std::runtime_error("Cannot create upstream");
        CURL* curl = make_easy(easy.get(), state, client.server, *provider, payload, streaming, headers);
        state.set_curl(curl);
        const auto start = std::chrono::steady_clock::now();
        const auto result = co_await perform_multi(curl, multi, stop);
        client.event.upstream_ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - start).count();
        if (client.observer && !payload.empty()) {
            curl_off_t sent = 0;
            auto measured = curl_easy_getinfo(curl, CURLINFO_SIZE_UPLOAD_T, &sent) == CURLE_OK;
            auto outcome = !measured ? "unknown" : sent == 0 ? "failed" :
                sent < static_cast<curl_off_t>(payload.size()) ? "partial" : "forwarded";
            client.observer->submit(payload, provider->name, client.event.application, client.event.project, outcome);
        }
        state.finish(result);
    } catch (...) {
        if (client.event.status != 200) {
            if (client.event.error_code.empty()) client.event.error_code = errors::upstream_transport.code;
            client.error(errors::upstream_transport);
        } else if (client.event.error_code.empty()) {
            client.event.error_code = errors::stream_interrupted;
        }
    }
    co_return;
}

} // namespace camo
