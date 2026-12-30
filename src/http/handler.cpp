// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "http/handler.hpp"
#include "api/adapters.hpp"
#include "http/async_transport.hpp"
#include "api/compression.hpp"
#include "ops/dashboard_assets.hpp"
#include "detection/detection_cache.hpp"
#include "core/credential_fingerprint.hpp"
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
#include <cctype>
#include <charconv>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <string_view>

namespace camo {
namespace {

namespace beast = boost::beast;
namespace http = beast::http;

// Read a Content-Length body directly into the connection's flat buffer so
// pass-through and shadow requests can forward a string_view into it without
// materializing a second string in the HTTP parser.
boost::beast::error_code read_body_into_buffer(Client& client, std::size_t size) {
    auto& buffer = client.buffer;
    client.stream.expires_after(client.server.client_timeout);
    while (buffer.size() < size) {
        auto space = buffer.prepare(size - buffer.size());
        const auto error = client.run_io([&](auto done) {
            client.stream.async_read_some(space, [&client, done](boost::beast::error_code code, std::size_t bytes) {
                client.buffer.commit(bytes);
                done(code, bytes);
            });
        });
        if (error) return error;
    }
    return {};
}

struct ConsumeOnExit {
    boost::beast::flat_buffer& buffer;
    std::size_t bytes = 0;
    ~ConsumeOnExit() { if (bytes) buffer.consume(bytes); }
};

bool request_wants_stream(std::string_view body) {
    if (body.find("\"stream\"") == std::string_view::npos &&
        body.find("\\u") == std::string_view::npos)
        return false;
    const auto json = Json::parse(body, nullptr, false);
    if (json.is_discarded() || !json.is_object()) return false;
    const auto it = json.find("stream");
    return it != json.end() && it->is_boolean() && it->get<bool>();
}

} // namespace

void handle_request(const std::shared_ptr<Client>& connection,
                    const std::shared_ptr<const Config>& config_owner, CURL* curl,
                    std::atomic_uint& active, Management& management, StreamPool& streams,
                    const ConnectionStatsProvider& connection_stats,
                    const ConfigReloadCallback& reload) {
    const Config& config = *config_owner;
    const bool shadow = config.enforcement == Enforcement::shadow;
    const bool passthrough = config.enforcement == Enforcement::passthrough;
    auto& client = *connection;
    client.event.shadow = shadow;
    auto& buffer = client.buffer;
    http::request_parser<http::string_body> parser;
    parser.header_limit(client.server.max_header_bytes);
    parser.body_limit(client.server.max_request_bytes);
    const auto read_header = client.run([&](auto done) {
        http::async_read_header(client.stream, buffer, parser, done);
    });
    const auto& request = parser.get();
    const bool dashboard_endpoint = config.management.dashboard &&
        (request.target() == "/inspect" || request.target() == "/doctor");
    if (read_header) {
        if (read_header == http::error::header_limit) {
            if (!dashboard_endpoint) client.event.ingress = true;
            client.error(errors::headers_too_large);
        } else if (read_header == http::error::body_limit) {
            if (!dashboard_endpoint) client.event.ingress = true;
            client.error(errors::body_too_large);
        }
        return;
    }

    client.version = request.version();
    const bool allow_keep_alive = request.keep_alive() && request.version() == 11 &&
                                  client.keep_alive_allowed();
    const bool dashboard_action = config.management.dashboard && request.method() == http::verb::post &&
        (request.target() == "/inspect" || request.target() == "/doctor" || request.target() == "/settings" ||
         (request.target().starts_with("/discovery/findings/") && request.target().ends_with("/dismiss")));
    if (request.count(http::field::host) != 1 || !routing::local_host(request[http::field::host], config.server.port) ||
        (request.count(http::field::origin) != 0 && !(dashboard_action &&
         request.count(http::field::origin) == 1 &&
         request[http::field::origin] == "http://" + std::string(request[http::field::host])))) {
        if (!dashboard_endpoint) client.event.ingress = true;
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
    if (config.management.dashboard && (request.target() == "/inspect" || request.target() == "/doctor")) {
        client.keep_alive = false;
        if (request.method() != http::verb::post || request.version() != 11 || request.count(http::field::expect) != 0)
            return client.error(request.method() == http::verb::post ? errors::unsupported_http : errors::method_not_allowed);
        if (request.count(http::field::authorization) != 1 ||
            !management.authorized(request[http::field::authorization]))
            return client.error(errors::unauthorized);
        if (request.count(http::field::content_type) != 1 ||
            !routing::media_is(request[http::field::content_type], "application/json") ||
            request.count(http::field::content_encoding) != 0)
            return client.error(errors::unsupported_media_type);
        const auto read_inspect = client.run([&](auto done) {
            http::async_read(client.stream, buffer, parser, done);
        });
        if (read_inspect) {
            if (read_inspect == http::error::body_limit) client.error(errors::body_too_large);
            else client.error(errors::invalid_body);
            return;
        }
        client.keep_alive = allow_keep_alive && parser.is_done();
        if (request.target() == "/doctor")
            routes::handle_doctor(connection, config, parser.get().body());
        else
            routes::handle_inspect(connection, config, parser.get().body());
        return;
    }
    if (config.management.dashboard && request.target() == "/settings") {
        client.keep_alive = false;
        const bool post = request.method() == http::verb::post;
        if ((post && request.version() != 11) || request.count(http::field::expect) != 0)
            return client.error(post ? errors::unsupported_http : errors::method_not_allowed);
        if (request.count(http::field::authorization) != 1 ||
            !management.authorized(request[http::field::authorization]))
            return client.error(errors::unauthorized);
        if (!post) {
            if (request.method() != http::verb::get) return client.error(errors::method_not_allowed);
            client.keep_alive = allow_keep_alive && parser.is_done();
            try {
                client.reply(http::status::ok, editable_settings(config));
            } catch (const std::exception& error) {
                client.reply(http::status::bad_request, {{"error", error.what()}});
            }
            return;
        }
        if (request.count(http::field::content_type) != 1 ||
            !routing::media_is(request[http::field::content_type], "application/json") ||
            request.count(http::field::content_encoding) != 0)
            return client.error(errors::unsupported_media_type);
        const auto read_settings = client.run([&](auto done) {
            http::async_read(client.stream, buffer, parser, done);
        });
        if (read_settings) {
            if (read_settings == http::error::body_limit) client.error(errors::body_too_large);
            else client.error(errors::invalid_body);
            return;
        }
        client.keep_alive = allow_keep_alive && parser.is_done();
        const auto body = Json::parse(parser.get().body(), nullptr, false);
        if (body.is_discarded() || !body.is_object())
            return client.reply(http::status::bad_request, {{"error", "Expected a settings JSON object"}});
        try {
            client.reply(http::status::ok, save_settings_updates(body, config_owner.get(), reload));
        } catch (const std::exception& error) {
            client.reply(http::status::bad_request, {{"error", error.what()}});
        }
        return;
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
        metrics += management.usage_metrics();
        if (policy.detector) metrics += policy.detector->quality_metrics();
        metrics += "camoai_ner_inferences_total " + std::to_string(policy.detector ? policy.detector->inferences() : 0) + "\n";
        metrics += "camoai_assisted_tasks_total " + std::to_string(policy.workers->assisted()) + "\n";
        if (connection_stats) {
            const auto connections = connection_stats();
            metrics += "camoai_connections_active " + std::to_string(connections.active) + "\n";
            metrics += "camoai_keepalive_clients " + std::to_string(connections.keep_alive_clients) + "\n";
            metrics += "camoai_keepalive_buffer_bytes " + std::to_string(connections.keep_alive_buffer_bytes) + "\n";
        }
        client.reply_body(http::status::ok, std::move(metrics), "text/plain; version=0.0.4");
        return;
    }
    if (config.management.dashboard && request.method() == http::verb::get && request.target() == "/config") {
        client.keep_alive = allow_keep_alive && parser.is_done();
        if (request.count(http::field::authorization) != 1 ||
            !management.authorized(request[http::field::authorization]))
            return client.error(errors::unauthorized);
        client.reply(http::status::ok, config_preview(config));
        return;
    }
    client.keep_alive = allow_keep_alive && parser.is_done();
    if (routes::handle_discovery(connection, config, management, request)) return;
    if (routes::handle_management(connection, management, config.management, request, active.load(), streams.active())) return;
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
        client.event.gateway_credential = gateway_credential_fingerprint(client.gateway_lease.credential(),
                                                                         config.pseudonym_key);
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
    std::string gemini_model;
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
        gemini_model = normalize_telemetry_value(model, limits::max_model_name_bytes);
        gemini_suffix = target.substr(7);
        target = "/v1beta/models";
    } else if (target == "/v1beta/models") {
        return client.error(errors::not_found);
    }
    std::string ticket;
    std::string shadow_ticket;
    if (config.jobs && target.starts_with("/v1/responses/job_")) {
        ticket = target.substr(std::string_view("/v1/responses/").size());
        target = "/v1/responses";
    } else if (shadow && config.jobs && target.starts_with("/v1/responses/")) {
        const auto id = std::string_view(target).substr(std::string_view("/v1/responses/").size());
        if (!id.empty() && id.size() <= 256 &&
            id.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-") == std::string_view::npos) {
            shadow_ticket = target.substr(std::string_view("/v1/responses/").size());
            target = "/v1/responses";
        }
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
    const bool models = route->second.operation == Operation::models || !ticket.empty() || !shadow_ticket.empty();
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
    std::string_view request_body;
    ConsumeOnExit body_consume{buffer};
    bool body_read = parser.is_done();
    if (!models && !websocket) {
        if (request.count(http::field::content_type) != 1 ||
            !routing::media_is(request[http::field::content_type], "application/json") ||
            request.count(http::field::content_encoding) > 1 ||
            (request.count(http::field::content_encoding) && encoding != "identity" && !supports_encoding(encoding))) {
            client.error(errors::unsupported_media_type);
            return;
        }

        const bool chunked = request.count(http::field::transfer_encoding) != 0;
        boost::beast::error_code read_body;
        if (chunked) {
            read_body = client.run([&](auto done) {
                http::async_read(client.stream, buffer, parser, done);
            });
            if (!read_body) request_body = parser.get().body();
        } else if (request.has_content_length()) {
            if (request.count(http::field::content_length) != 1) {
                client.error(errors::invalid_body);
                return;
            }
            auto header = std::string_view(request[http::field::content_length]);
            const auto first = header.find_first_not_of(" \t");
            const auto last = header.find_last_not_of(" \t");
            if (first == std::string_view::npos) {
                client.error(errors::invalid_body);
                return;
            }
            header = header.substr(first, last - first + 1);
            std::uint64_t parsed = 0;
            const auto [end, parse_error] = std::from_chars(header.data(), header.data() + header.size(), parsed);
            if (parse_error == std::errc::result_out_of_range) {
                client.error(errors::body_too_large);
                return;
            }
            if (parse_error != std::errc{} || end != header.data() + header.size()) {
                client.error(errors::invalid_body);
                return;
            }
            if (parsed > client.server.max_request_bytes) {
                client.error(errors::body_too_large);
                return;
            }
            const auto length = static_cast<std::size_t>(parsed);
            read_body = read_body_into_buffer(client, length);
            if (!read_body && length) {
                request_body = {static_cast<const char*>(buffer.data().data()), length};
                body_consume.bytes = length;
            }
        }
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
        body_read = true;
    }
    if (!websocket) client.keep_alive = allow_keep_alive && body_read;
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
            channel.event.masking = !passthrough;
            channel.event.passthrough = passthrough;
            turn.set_shadow(shadow || passthrough);
            if (shadow || passthrough) turn.disable_restore();
            if (!warmup) channel.event.prompt_bytes = payload.size();
            RequestTelemetry telemetry;
            const auto prepare_start = Clock::now();
            auto prepared = passthrough
                ? std::expected<adapters::PreparedRequest, RequestError>(
                      adapters::PreparedRequest{payload, false, {}, {}})
                : adapters::prepare(payload,route->second.api,route->second.operation,turn,&telemetry);
            channel.event.prepare_ms = std::chrono::duration<double,std::milli>(Clock::now()-prepare_start).count();
            if (prepared && route->second.api == Api::gemini && !gemini_model.empty())
                telemetry.model = gemini_model;
            sanitize_telemetry(telemetry, turn);
            channel.event.model = std::move(telemetry.model);
            channel.event.effort = std::move(telemetry.effort);
            channel.event.processing_ms = std::chrono::duration<double,std::milli>(Clock::now()-channel.event.start).count();
            const auto& selected = selected_route(turn);
            const bool route_sensitive = &selected != &route->second;
            const bool raw_sensitive = route_sensitive && config.sensitive_mode == SensitiveMode::route;
            if (shadow && sensitive_route && (turn.counts.would_masked > 0 || turn.counts.would_redacted > 0)) {
                ++turn.counts.would_routed;
                channel.event.would_route_provider = sensitive_route;
            }
            if (raw_sensitive) turn.disable_restore();
            else if (prepared && route_sensitive) turn.rescope(prepared->payload, scope_for(selected));
            channel.event.restore_enabled = turn.restore_enabled();
            channel.event.provider = &selected;
            channel.event.counts = std::move(turn.counts);
            if (!prepared && !warmup) channel.event.prompt_bytes = payload.size();
            if (!prepared) {
                channel.error(prepared.error());
            } else if (warmup) {
                channel.event.status = 200;
                channel.emit({{"type","camo.warmup"}});
            } else if (!stop.stop_requested()) {
                std::unique_ptr<CURL,decltype(&curl_easy_cleanup)> upstream(curl_easy_init(),curl_easy_cleanup);
                if (!upstream) throw std::runtime_error("Cannot create upstream");
                const std::string_view routed = (shadow || passthrough) ? std::string_view(payload) :
                    raw_sensitive ? std::string_view(payload) : std::string_view(prepared->payload);
                channel.event.sent_bytes = routed.size();
                forward(upstream.get(),channel,selected,routed,turn,true,headers);
            }
            if (stop.stop_requested()) channel.event.error_code = errors::cancelled;
        },active);
    }
    auto job_owner = [&] {
        Json owner = Json::array({pseudonym_scope, application, client.project});
        if (!client.event.gateway_credential.empty())
            owner.push_back(client.event.gateway_credential);
        return owner.dump();
    };
    if (!ticket.empty() || !shadow_ticket.empty()) {
        const auto owner = job_owner();
        Jobs::Handle job;
        if (!ticket.empty()) {
            job = config.jobs->lookup(ticket,owner);
            if (!job) return client.error(errors::not_found);
            if (!shadow) {
                client.jobs = config.jobs;
                client.job = job;
                if (!config.jobs->claim(client.job)) return client.error(errors::conflict);
                client.job_claimed = true;
            }
        } else {
            job = config.jobs->lookup_shadow(shadow_ticket,owner);
            if (!job) return client.error(errors::not_found);
            client.jobs = config.jobs;
            client.shadow_job = job;
        }
        std::string upstream;
        { std::lock_guard guard(job->lock); upstream = job->upstream; }
        if (upstream.empty() || (!ticket.empty() && !config.jobs->lookup(ticket,owner)))
            return client.error(errors::not_found);
        const auto* local = route_for(job->sensitive);
        const auto& base = local ? *local : route->second;
        client.event.provider = &base;
        auto provider = base;
        provider.operation = Operation::models;
        provider.upstream_url += "/" + upstream;
        auto context = job->masking;
        if (shadow) {
            context.set_shadow(true);
            context.disable_restore();
            // Follow-up polls are separate requests; do not re-count the
            // would-* actions already recorded for the start request.
            context.counts = {};
        }
        return forward(curl,client,provider,{},context,false,headers);
    }
    if (passthrough && !models) {
        std::string decoded;
        std::string_view body = request_body;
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
        client.event.prompt_bytes = body.size();
        auto selected = route->second;
        if (!gemini_suffix.empty()) selected.upstream_url += gemini_suffix;
        client.event.provider = &route->second;
        client.event.sent_bytes = body.size();
        client.event.passthrough = true;
        forward_passthrough(curl, client, selected, body,
                            request_wants_stream(body) || gemini_stream, headers);
        return;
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
    masking.set_shadow(shadow);
    if (shadow) masking.disable_restore();
    if (!passthrough) {
        client.event.masking = true;
        client.event.restore_enabled = masking.restore_enabled();
    }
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
        if (passthrough) {
            client.event.passthrough = true;
            forward_passthrough(curl, client, provider, {}, false, headers);
        } else {
            forward(curl, client, provider, {}, masking, false, headers);
        }
        return;
    }
    const auto start = Clock::now();
    std::string decoded;
    std::string_view body = request_body;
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
    client.event.prompt_bytes = body.size();
    RequestTelemetry telemetry;
    const auto prepare_start = Clock::now();
    auto prepared = adapters::prepare(body, route->second.api, route->second.operation, masking, &telemetry);
    client.event.prepare_ms = std::chrono::duration<double, std::milli>(Clock::now() - prepare_start).count();
    if (prepared && route->second.api == Api::gemini && !gemini_model.empty())
        telemetry.model = gemini_model;
    sanitize_telemetry(telemetry, masking);
    client.event.model = std::move(telemetry.model);
    client.event.effort = std::move(telemetry.effort);
    client.event.processing_ms = std::chrono::duration<double, std::milli>(Clock::now() - start).count();
    if (!prepared) {
        client.event.counts = masking.counts;
        client.error(prepared.error());
        return;
    }
    const auto& selected = selected_route(masking);
    const bool route_sensitive = &selected != &route->second;
    const bool raw_sensitive = route_sensitive && config.sensitive_mode == SensitiveMode::route;
    if (shadow && sensitive_route && (masking.counts.would_masked > 0 || masking.counts.would_redacted > 0)) {
        ++masking.counts.would_routed;
        client.event.would_route_provider = sensitive_route;
    }
    if (raw_sensitive) masking.disable_restore();
    else if (route_sensitive) masking.rescope(prepared->payload, scope_for(selected));
    client.event.restore_enabled = masking.restore_enabled();
    std::string prepared_payload;
    std::string_view routed_payload;
    if (shadow || raw_sensitive) {
        routed_payload = body;
    } else {
        prepared_payload = std::move(prepared->payload);
        routed_payload = prepared_payload;
    }
    client.event.provider = &selected;
    client.event.counts = masking.counts;
    client.event.sent_bytes = routed_payload.size();
    if (!gemini_suffix.empty()) {
        auto gemini = selected;
        gemini.upstream_url += gemini_suffix;
        if (gemini_stream) {
            if (!launch_stream(std::make_shared<Provider>(std::move(gemini)), std::string(routed_payload),
                               std::move(masking)))
                return client.error(errors::overloaded);
            return;
        }
        return forward(curl, client, gemini, routed_payload, masking, false, headers);
    }
    if (config.jobs && target == "/v1/responses" && parse_json(routed_payload).value("background",Json(false)) == true) {
        const auto owner = job_owner();
        if (!shadow) {
            if (prepared->streaming) return client.error(errors::invalid);
            client.jobs = config.jobs;
            client.job = config.jobs->reserve(owner,masking,route_sensitive);
            if (!client.job) return client.error(errors::job_capacity);
            if (!config.jobs->claim(client.job)) {
                config.jobs->remove(client.job);
                return client.error(errors::job_capacity);
            }
            client.job_claimed = true;
            try {
                forward(curl,client,selected,routed_payload,masking,false,headers);
            } catch (...) {
                config.jobs->remove(client.job);
                throw;
            }
            bool empty = false;
            { std::lock_guard guard(client.job->lock); empty = client.job->upstream.empty(); }
            if (empty || client.event.status != 200) config.jobs->remove(client.job);
            return;
        }
        if (!prepared->streaming) {
            client.jobs = config.jobs;
            client.shadow_job = config.jobs->make_shadow(owner, masking, route_sensitive);
        }
    }
    if (prepared->streaming) {
        if (!launch_stream(std::shared_ptr<const Provider>(config_owner, &selected),
                           std::string(routed_payload), std::move(masking)))
            return client.error(errors::overloaded);
        return;
    }
    forward(curl, client, selected, routed_payload, masking, false, headers);
}

} // namespace camo
