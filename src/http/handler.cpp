// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "http/handler.hpp"
#include "api/adapters.hpp"
#include "http/async_transport.hpp"
#include "api/compression.hpp"
#include "ops/dashboard.hpp"
#include "detection/detection_cache.hpp"
#include "core/errors.hpp"
#include "detection/observation.hpp"
#include "http/routes.hpp"
#include "http/routing.hpp"
#include "http/transport.hpp"
#include "detection/work_sharing.hpp"

#include <boost/beast/core.hpp>
#include <boost/beast/http.hpp>
#include <boost/beast/websocket/rfc6455.hpp>

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdint>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>

namespace camo {
namespace {

namespace beast = boost::beast;
namespace http = beast::http;

std::string gateway_credential_fingerprint(std::string_view value) {
    if (value.empty()) return {};
    static constexpr std::uint32_t k[64] = {
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
        0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
        0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
        0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
        0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
        0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
        0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
        0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
    };
    std::uint32_t state[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au, 0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
    };
    auto rotr = [](std::uint32_t v, unsigned n) { return (v >> n) | (v << (32u - n)); };
    std::string padded(value);
    padded.push_back(static_cast<char>(0x80));
    while (padded.size() % 64 != 56) padded.push_back('\0');
    const std::uint64_t bits = static_cast<std::uint64_t>(value.size()) * 8u;
    for (int shift = 56; shift >= 0; shift -= 8)
        padded.push_back(static_cast<char>((bits >> shift) & 0xffu));
    std::uint32_t words[64];
    for (std::size_t offset = 0; offset < padded.size(); offset += 64) {
        for (std::size_t i = 0; i < 16; ++i) {
            const auto* p = reinterpret_cast<const unsigned char*>(padded.data() + offset + i * 4);
            words[i] = (static_cast<std::uint32_t>(p[0]) << 24) | (static_cast<std::uint32_t>(p[1]) << 16) |
                       (static_cast<std::uint32_t>(p[2]) << 8) | static_cast<std::uint32_t>(p[3]);
        }
        for (std::size_t i = 16; i < 64; ++i) {
            const auto s0 = rotr(words[i - 15], 7) ^ rotr(words[i - 15], 18) ^ (words[i - 15] >> 3);
            const auto s1 = rotr(words[i - 2], 17) ^ rotr(words[i - 2], 19) ^ (words[i - 2] >> 10);
            words[i] = words[i - 16] + s0 + words[i - 7] + s1;
        }
        auto a = state[0], b = state[1], c = state[2], d = state[3];
        auto e = state[4], f = state[5], g = state[6], h = state[7];
        for (std::size_t i = 0; i < 64; ++i) {
            const auto s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            const auto ch = (e & f) ^ (~e & g);
            const auto t1 = h + s1 + ch + k[i] + words[i];
            const auto s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            const auto maj = (a & b) ^ (a & c) ^ (b & c);
            const auto t2 = s0 + maj;
            h = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
        }
        state[0] += a; state[1] += b; state[2] += c; state[3] += d;
        state[4] += e; state[5] += f; state[6] += g; state[7] += h;
    }
    static constexpr char hex[] = "0123456789abcdef";
    std::string out;
    out.reserve(64);
    for (auto word : state)
        for (int shift = 28; shift >= 0; shift -= 4) out.push_back(hex[(word >> shift) & 15u]);
    return out;
}

} // namespace

void handle_request(const std::shared_ptr<Client>& connection,
                    const std::shared_ptr<const Config>& config_owner, CURL* curl,
                    std::atomic_uint& active, Management& management, StreamPool& streams) {
    const Config& config = *config_owner;
    auto& client = *connection;
    auto& buffer = client.buffer;
    http::request_parser<http::string_body> parser;
    parser.header_limit(client.server.max_header_bytes);
    parser.body_limit(client.server.max_request_bytes);
    const auto read_header = client.run([&](auto done) {
        http::async_read_header(client.stream, buffer, parser, done);
    });
    if (read_header) {
        if (read_header == http::error::header_limit) {
            client.event.ingress = true;
            client.error(errors::headers_too_large);
        } else if (read_header == http::error::body_limit) {
            client.event.ingress = true;
            client.error(errors::body_too_large);
        }
        return;
    }

    const auto& request = parser.get();
    client.version = request.version();
    const bool allow_keep_alive = request.keep_alive() && request.version() == 11;
    if (request.count(http::field::host) != 1 || !routing::local_host(request[http::field::host], config.server.port) ||
        (request.count(http::field::origin) != 0 && !(config.management.dashboard &&
         request.count(http::field::origin) == 1 && request.method() == http::verb::post &&
         request.target().starts_with("/discovery/findings/") && request.target().ends_with("/dismiss") &&
         request[http::field::origin] == "http://" + std::string(request[http::field::host])))) {
        client.event.ingress = true;
        client.error(errors::access_denied);
        return;
    }
    if (request.method() == http::verb::get && request.target() == "/healthz") {
        client.keep_alive = allow_keep_alive && parser.is_done();
        client.reply(http::status::ok, {{"status", "ok"}});
        return;
    }
    if (config.management.dashboard && request.method() == http::verb::get && request.target() == "/dashboard") {
        client.keep_alive = allow_keep_alive && parser.is_done();
        return client.reply_body(http::status::ok, dashboard_html, "text/html; charset=utf-8");
    }
    if (request.method() == http::verb::get && request.target() == "/metrics") {
        client.keep_alive = allow_keep_alive && parser.is_done();
        if (config.management.dashboard && (request.count(http::field::authorization) != 1 ||
            !management.authorized(request[http::field::authorization])))
            return client.error(errors::unauthorized);
        const auto& policy = config.detection;
        auto metrics = policy.cache->metrics();
        metrics += "camoai_log_dropped_total " + std::to_string(management.output.dropped.load()) + "\n";
        metrics += "camoai_log_errors_total " + std::to_string(management.output.errors.load()) + "\n";
        if (config.observation) metrics += config.observation->metrics();
        metrics += management.error_metrics();
        if (policy.detector) metrics += policy.detector->quality_metrics();
        metrics += "camoai_ner_inferences_total " + std::to_string(policy.detector ? policy.detector->inferences() : 0) + "\n";
        metrics += "camoai_assisted_tasks_total " + std::to_string(policy.workers->assisted()) + "\n";
        client.reply_body(http::status::ok, std::move(metrics), "text/plain; version=0.0.4");
        return;
    }
    client.keep_alive = allow_keep_alive && parser.is_done();
    if (routes::handle_discovery(connection, config, management, request)) return;
    if (routes::handle_management(connection, management, config.management, request, active.load())) return;
    client.keep_alive = false;
    client.event.ingress = true;
    auto scope = routing::parse_scope(std::string(request.target()), config);
    if (!scope) return client.error(scope.error());
    auto target = std::move(scope->target);
    client.project = std::move(scope->project);
    std::string application = std::move(scope->application);
    const Patterns* project_rules = scope->project_rules;
    const Patterns* app_rules = scope->app_rules;
    client.observer = config.observation;
    if (config.gateway_auth) {
        auto extract = [&]() -> std::expected<std::string_view, RequestError> {
            bool found = false;
            std::string_view token;
            auto take = [&](std::string_view value, bool bearer) {
                if (bearer) {
                    constexpr std::string_view scheme = "Bearer ";
                    if (value.size() <= scheme.size()) return false;
                    for (std::size_t i = 0; i < scheme.size() - 1; ++i)
                        if (std::tolower(static_cast<unsigned char>(value[i])) !=
                            std::tolower(static_cast<unsigned char>(scheme[i]))) return false;
                    if (value[scheme.size() - 1] != ' ') return false;
                    value.remove_prefix(scheme.size());
                }
                if (value.empty() || value.find_first_not_of(characters::bearer_token) != value.npos ||
                    found) return false;
                found = true;
                token = value;
                return true;
            };
            if (request.count(http::field::authorization) > 1 ||
                request.count("x-api-key") > 1 || request.count("x-goog-api-key") > 1)
                return std::unexpected(errors::unauthorized);
            if (request.count(http::field::authorization) == 1 &&
                !take(request[http::field::authorization], true))
                return std::unexpected(errors::unauthorized);
            if (request.count("x-api-key") == 1 && !take(request["x-api-key"], false))
                return std::unexpected(errors::unauthorized);
            if (request.count("x-goog-api-key") == 1 && !take(request["x-goog-api-key"], false))
                return std::unexpected(errors::unauthorized);
            if (!found) return std::unexpected(errors::unauthorized);
            return token;
        };
        auto token = extract();
        if (!token) return client.error(errors::unauthorized);
        auto admitted = config.gateway_auth->admit(*token, client.project, application);
        if (!admitted) return client.error(admitted.error());
        client.gateway_lease = std::move(*admitted);
        client.event.gateway_credential = gateway_credential_fingerprint(client.gateway_lease.credential());
    }
    if (target == "/v1/messages?beta=true" || target == "/v1/messages/count_tokens?beta=true") {
        target.resize(target.find('?'));
    }
    std::string query;
    if (target.starts_with("/v1/models?")) {
        query = target.substr(target.find('?'));
        target.resize(target.find('?'));
    }
    if (request.method() == http::verb::get && target == "/v1/models" &&
        query.starts_with("?client_version=") && config.routes.contains("/v1/responses")) {
        // Codex uses a different model catalog schema from Anthropic and OpenAI.
        const auto models_route = config.routes.find("/v1/models");
        const auto selected = models_route != config.routes.end()
            ? models_route : config.routes.find("/v1/responses");
        client.event.ingress = false;
        client.event.provider = &selected->second;
        client.event.application = application;
        client.event.project = client.project;
        client.event.app_rules = (app_rules ? app_rules->size() : 0) + (project_rules ? project_rules->size() : 0);
        client.keep_alive = allow_keep_alive && parser.is_done();
        client.reply(http::status::ok, {{"models", config.codex_models}});
        return;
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
            model == "." || model == "..")
            return client.error(errors::invalid);
        gemini_suffix = target.substr(7);
        target = "/v1beta/models";
    } else if (target == "/v1beta/models") {
        return client.error(errors::not_found);
    }
    std::string ticket;
    if (config.jobs && target.starts_with("/v1/responses/job_")) {
        ticket = target.substr(std::string_view("/v1/responses/").size());
        target = "/v1/responses";
    }
    const auto route = config.routes.find(target);
    if (route == config.routes.end()) {
        client.error(errors::unknown_route);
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
    const auto route_for = [&](bool sensitive) -> const Provider* {
        if (!sensitive) return nullptr;
        auto match = config.sensitive_routes.find(target);
        return match == config.sensitive_routes.end() ? nullptr : &match->second;
    };
    const auto* sensitive_route = route_for(true);
    const auto selected_route = [&](const Masking& context) -> const Provider& {
        const auto* local = route_for(context.counts.masked > 0 || context.counts.redacted > 0);
        return local ? *local : route->second;
    };
    const auto scope_for = [&](const Provider& provider) {
        auto scope = provider.pseudonym_scope;
        if (project_rules) scope += "\nproject=" + client.project;
        return scope;
    };
    const DetectionPolicy* active_policy = &config.detection;
    std::optional<DetectionPolicy> scoped_policy;
    auto pseudonym_scope = scope_for(route->second);
    const Patterns* sensitive_rules = nullptr;
    if (sensitive_route && sensitive_route->name != route->second.name)
        sensitive_rules = &sensitive_route->rules;
    if (!route->second.rules.empty() || (sensitive_rules && !sensitive_rules->empty()) ||
        app_rules || project_rules) {
        scoped_policy = config.detection;
        // A global cache hit cannot replace a scan under a stricter policy.
        scoped_policy->cache.reset();
        auto append = [&](const Patterns& extra) {
            scoped_policy->patterns.insert(scoped_policy->patterns.end(), extra.begin(), extra.end());
        };
        append(route->second.rules);
        if (sensitive_rules) append(*sensitive_rules);
        if (app_rules) append(*app_rules);
        if (project_rules) append(*project_rules);
        active_policy = &*scoped_policy;
    }
    const auto& policy = *active_policy;
    const bool models = route->second.operation == Operation::models || !ticket.empty();
    const bool websocket = ticket.empty() && target == "/v1/responses" && beast::websocket::is_upgrade(request) &&
                           parser.is_done() && buffer.size() == 0;
    if (!websocket && request.method() != (models ? http::verb::get : http::verb::post)) {
        client.error(errors::method_not_allowed);
        return;
    }
    if (request.version() != 11 || request.count(http::field::expect) != 0) {
        client.error(errors::unsupported_http);
        return;
    }
    std::string encoding(request[http::field::content_encoding]);
    std::ranges::transform(encoding, encoding.begin(), [](unsigned char ch) { return std::tolower(ch); });
    if (!models && !websocket) {
        if (request.count(http::field::content_type) != 1 ||
            !routing::media_is(request[http::field::content_type], "application/json") ||
            request.count(http::field::content_encoding) > 1 ||
            (request.count(http::field::content_encoding) && encoding != "identity" && !supports_encoding(encoding))) {
            client.error(errors::unsupported_media_type);
            return;
        }

        const auto read_body = client.run([&](auto done) {
            http::async_read(client.stream, buffer, parser, done);
        });
        if (read_body) {
            if (!client.stream.socket().is_open()) {
                client.event.error_code = errors::client_read_failed;
                return;
            }
            if (read_body == http::error::body_limit) {
                client.error(errors::body_too_large);
            } else {
                client.error(errors::invalid_body);
            }
            return;
        }
    }
    if (!websocket) client.keep_alive = allow_keep_alive && parser.is_done();
    struct RequestSlot {
        Client& owner;
        bool armed = true;
        ~RequestSlot() { if (armed) owner.finish_processing(); }
        void handoff() { armed = false; }
        void rearm() { armed = true; }
    };
    auto previous = active.load();
    while (previous < config.server.max_concurrent_requests && !active.compare_exchange_weak(previous, previous + 1)) {}
    if (previous >= config.server.max_concurrent_requests) {
        client.error(errors::overloaded);
        return;
    }
    client.processing = &active;
    RequestSlot slot{client};
    auto forwarded = forward_headers(request.base(), route->second);
    if (!forwarded) return client.error(forwarded.error());
    auto headers = std::move(*forwarded);
    auto launch_stream = [&](std::shared_ptr<const Provider> provider, std::string payload, Masking context) {
        client.keep_alive = false;
        auto owner = connection;
        auto config_keepalive = config_owner;
        auto* stream_pool = &streams;
        auto job = [owner, config_keepalive, &management, stream_pool, provider = std::move(provider),
                    payload = std::move(payload), context = std::move(context),
                    headers](std::stop_token token, std::function<void()> release) mutable
                    -> boost::asio::awaitable<void> {
            struct Finish {
                std::shared_ptr<Client> owner;
                std::function<void()> release;
                ~Finish() {
                    release();
                    owner->finish_processing();
                }
            } finish{owner, std::move(release)};
            try {
                co_await forward_stream(*owner, *stream_pool, std::move(provider), std::move(payload),
                                        std::move(context), std::move(headers), token);
            } catch (const std::exception&) {
                if (owner->event.error_code.empty()) owner->event.error_code = errors::stream_interrupted;
            }
            management.record(owner->event);
            co_return;
        };
        slot.handoff();
        client.handed_off = true;
        if (!streams.submit(std::move(job))) {
            client.handed_off = false;
            slot.rearm();
            return false;
        }
        return true;
    };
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
            channel.event.websocket = true;
            struct Record {
                Management& management;
                Client& channel;
                ~Record() {
                    try { management.record(channel.event); } catch (...) {}
                }
            } record{management, channel};
            std::optional<Masking> turn_opt;
            try {
                turn_opt.emplace(policy, config.pseudonym_key, pseudonym_scope);
            } catch (const ProtectedField& field) {
                channel.error(errors::field(field.kind));
                return;
            } catch (const InferenceFailed&) {
                channel.error(errors::detector);
                return;
            } catch (const std::exception&) {
                channel.error(errors::source_failed);
                return;
            }
            auto& turn = *turn_opt;
            auto prepared = adapters::prepare(payload,route->second.api,route->second.operation,turn);
            channel.event.processing_ms = std::chrono::duration<double,std::milli>(Clock::now()-channel.event.start).count();
            const auto& selected = selected_route(turn);
            const bool route_sensitive = &selected != &route->second;
            const bool raw_sensitive = route_sensitive && config.sensitive_mode == SensitiveMode::route;
            if (raw_sensitive) turn.disable_restore();
            else if (prepared && route_sensitive) turn.rescope(prepared->payload, scope_for(selected));
            channel.event.provider = &selected;
            channel.event.counts = std::move(turn.counts);
            if (!prepared) {
                channel.error(prepared.error());
            } else if (warmup) {
                channel.event.status = 200;
                channel.emit({{"type","camo.warmup"}});
            } else if (!stop.stop_requested()) {
                std::unique_ptr<CURL,decltype(&curl_easy_cleanup)> upstream(curl_easy_init(),curl_easy_cleanup);
                if (!upstream) throw std::runtime_error("Cannot create upstream");
                const std::string_view routed = raw_sensitive ? std::string_view(payload) : std::string_view(prepared->payload);
                forward(upstream.get(),channel,selected,routed,turn,true,headers);
            }
            if (stop.stop_requested()) channel.event.error_code = errors::cancelled;
        },active);
    }
    auto job_owner = [&] {
        Json owner = Json::array({pseudonym_scope, application, client.project});
        if (!client.gateway_lease.credential().empty())
            owner.push_back(gateway_credential_fingerprint(client.gateway_lease.credential()));
        return owner.dump();
    };
    if (!ticket.empty()) {
        const auto owner = job_owner();
        client.jobs = config.jobs;
        client.job = config.jobs->lookup(ticket,owner);
        if (!client.job) return client.error(errors::not_found);
        std::unique_lock lock(client.job->lock,std::try_to_lock);
        if (!lock) return client.error(errors::conflict);
        if (client.job->upstream.empty() || !config.jobs->lookup(ticket,owner))
            return client.error(errors::not_found);
        const auto* local = route_for(client.job->sensitive);
        const auto& base = local ? *local : route->second;
        client.event.provider = &base;
        auto provider = base;
        provider.operation = Operation::models;
        provider.upstream_url += "/" + client.job->upstream;
        auto context = client.job->masking;
        return forward(curl,client,provider,{},context,false,headers);
    }
    std::optional<Masking> masking_opt;
    try {
        masking_opt.emplace(policy, config.pseudonym_key, pseudonym_scope);
    } catch (const ProtectedField& field) {
        return client.error(errors::field(field.kind));
    } catch (const InferenceFailed&) {
        return client.error(errors::detector);
    } catch (const std::exception&) {
        return client.error(errors::source_failed);
    }
    auto& masking = *masking_opt;
    if (!gemini_suffix.empty() || !query.empty()) {
        try {
            if (!gemini_suffix.empty()) masking.protect_field(gemini_suffix, ProtectedField::Kind::identifier);
            if (!query.empty() && !routing::valid_model_query(std::string_view(query).substr(1), masking))
                return client.error(errors::invalid);
        } catch (const ProtectedField& field) {
            return client.error(errors::field(field.kind));
        } catch (const InferenceFailed&) {
            return client.error(errors::detector);
        }
    }
    if (models) {
        auto provider = route->second;
        provider.upstream_url += query;
        forward(curl, client, provider, {}, masking, false, headers);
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
            return client.error(errors::body_too_large);
        } catch (const std::invalid_argument&) {
            return client.error(errors::invalid_compression);
        }
    }
    auto prepared = adapters::prepare(body, route->second.api, route->second.operation, masking);
    client.event.processing_ms = std::chrono::duration<double, std::milli>(Clock::now() - start).count();
    client.event.counts = masking.counts;
    if (!prepared) {
        client.error(prepared.error());
        return;
    }
    const auto& selected = selected_route(masking);
    const bool route_sensitive = &selected != &route->second;
    const bool raw_sensitive = route_sensitive && config.sensitive_mode == SensitiveMode::route;
    if (raw_sensitive) masking.disable_restore();
    else if (route_sensitive) masking.rescope(prepared->payload, scope_for(selected));
    std::string routed_payload = raw_sensitive ? std::string(body) : std::move(prepared->payload);
    client.event.provider = &selected;
    if (!gemini_suffix.empty()) {
        auto gemini = selected;
        gemini.upstream_url += gemini_suffix;
        if (gemini_stream) {
            if (!launch_stream(std::make_shared<Provider>(std::move(gemini)), std::move(routed_payload),
                               std::move(masking)))
                return client.error(errors::overloaded);
            return;
        }
        return forward(curl, client, gemini, routed_payload, masking, false, headers);
    }
    if (config.jobs && target == "/v1/responses" && parse_json(routed_payload).value("background",Json(false)) == true) {
        if (prepared->streaming) return client.error(errors::invalid);
        const auto owner = job_owner();
        client.jobs = config.jobs;
        client.job = config.jobs->reserve(owner,masking,route_sensitive);
        if (!client.job) return client.error(errors::job_capacity);
        std::lock_guard lock(client.job->lock);
        forward(curl,client,selected,routed_payload,masking,false,headers);
        if (client.job->upstream.empty() || client.event.status != 200) config.jobs->remove(client.job);
        return;
    }
    if (prepared->streaming) {
        if (!launch_stream(std::shared_ptr<const Provider>(config_owner, &selected),
                           std::move(routed_payload), std::move(masking)))
            return client.error(errors::overloaded);
        return;
    }
    forward(curl, client, selected, routed_payload, masking, false, headers);
}

} // namespace camo
