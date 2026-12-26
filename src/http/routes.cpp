// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "http/routes.hpp"
#include "api/adapters.hpp"
#include "core/errors.hpp"
#include "detection/observation.hpp"
#include "http/routing.hpp"

#include <chrono>
#include <optional>
#include <string>
#include <thread>

namespace camo::routes {
namespace {

namespace http = boost::beast::http;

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

} // namespace

bool handle_management(const std::shared_ptr<Client>& client, Management& management,
                       const ManagementSettings& settings,
                       const http::request<http::string_body>& request, unsigned active) {
    if (settings.bearer.empty()) return false;
    const auto target = request.target();
    const auto path = target.substr(0, target.find('?'));
    const auto kind = routing::management_kind(path);
    const bool logs = kind == routing::ManagementKind::logs;
    const bool audit = kind == routing::ManagementKind::audit;
    if (!(logs && settings.logs) && !(audit && settings.audit) && kind != routing::ManagementKind::stats &&
        kind != routing::ManagementKind::version)
        return false;
    if (request.count(http::field::authorization) != 1 ||
        !management.authorized(request[http::field::authorization])) {
        client->error(errors::unauthorized);
    } else if (request.method() != http::verb::get || request.version() != 11) {
        client->error(errors::method_not_allowed);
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
                    client->error(errors::stream_limit);
                else client->handed_off = true;
            } else {
                auto page = management.read(query);
                Json events = Json::array();
                for (auto& event : page.events) events.push_back(*event);
                const auto pages = (page.total + query.limit - 1) / query.limit;
                client->reply(http::status::ok, {{"events", std::move(events)}, {"has_more", page.has_more},
                                                 {"cursor", page.oldest}, {"total", page.total}, {"pages", pages},
                                                 {"facets", std::move(page.facets)}});
            }
        } catch (const std::invalid_argument&) {
            client->error(errors::invalid_query);
        }
    }
    return true;
}

bool handle_inspect(const std::shared_ptr<Client>& client, const Config& config, std::string_view body) {
    try {
        auto request = parse_json(body);
        if (!request.is_object()) throw std::invalid_argument("Expected JSON object");
        DetectionPolicy policy = config.detection;
        policy.cache.reset();
        Masking masking(policy, config.pseudonym_key, "");
        Json masked;
        if (request.contains("text") && request.at("text").is_string()) {
            masked = masking.mask(request.at("text").get_ref<const std::string&>());
        } else {
            auto protocol = request.value("protocol", std::string("chat"));
            request.erase("protocol");
            Api api = Api::chat;
            if (protocol == "messages") api = Api::messages;
            else if (protocol == "responses") api = Api::responses;
            else if (protocol == "gemini") api = Api::gemini;
            else if (protocol != "chat") throw std::invalid_argument("Unknown protocol");
            auto prepared = adapters::prepare(request.dump(), api, Operation::generate, masking);
            if (!prepared) {
                if (prepared.error().code == "policy_blocked") {
                    client->reply(http::status::ok, {{"masked", nullptr}, {"blocked", true}});
                    return true;
                }
                client->error(prepared.error());
                return true;
            }
            masked = parse_json(prepared->payload);
        }
        const auto& counts = masking.counts;
        std::size_t classified = 0;
        Json detections = Json::object();
        for (const auto& [name, count] : counts.types) {
            if (name != "project_secret" && name != "entropy") classified += count;
            detections[name] = count;
        }
        const auto remaining = counts.regex > classified ? counts.regex - classified : std::size_t{};
        detections["custom"] = detections.value("custom", std::size_t{}) + remaining;
        detections["ner"] = detections.value("ner", std::size_t{}) + counts.ner;
        client->reply(http::status::ok, {{"masked", std::move(masked)},
                                         {"detections", std::move(detections)},
                                         {"actions", {{"masked", counts.masked}, {"redacted", counts.redacted}}},
                                         {"blocked", false}});
    } catch (const PolicyBlocked&) {
        client->reply(http::status::ok, {{"masked", nullptr}, {"blocked", true}});
    } catch (const std::exception&) {
        client->error(errors::invalid);
    }
    return true;
}

bool handle_discovery(const std::shared_ptr<Client>& client, const Config& config,
                      Management& management, const http::request<http::string_body>& request) {
    if (!config.observation || !routing::is_discovery_target(request.target())) return false;
    auto observer = config.observation;
    if (request.count(http::field::authorization) != 1 ||
        !management.authorized(request[http::field::authorization])) {
        client->error(errors::unauthorized);
        return true;
    }
    const std::string url(request.target());
    const auto delimiter = url.find('?');
    const auto path = url.substr(0, delimiter);
    const auto query = delimiter == url.npos ? std::string{} : url.substr(delimiter + 1);
    const auto method = request.method();
    constexpr std::string_view prefix = "/discovery/findings/";
    try {
        if (method == http::verb::get) {
            if (url == "/discovery") { client->reply(http::status::ok, observer->summary()); return true; }
            if (url == "/discovery/recommendations") { client->reply(http::status::ok, observer->recommendations()); return true; }
            if (path == "/discovery/findings") { client->reply(http::status::ok, observer->page(query)); return true; }
            if (url == "/discovery/stream") {
                if (request.version() != 11 || request.count(http::field::expect) != 0) {
                    client->error(errors::unsupported_http);
                    return true;
                }
                if (!management.subscribe([client, observer, &management] {
                    client->begin_sse();
                    uint64_t cursor = 0;
                    while (!management.stopping) {
                        auto page = observer->page("after=" + std::to_string(cursor));
                        for (auto& item : page.at("findings"))
                            client->chunk("event: finding\ndata: " + item.dump() + "\n\n");
                        cursor = page.at("cursor").get<uint64_t>();
                        if (page.at("findings").empty()) {
                            client->chunk(": keep-alive\n\n");
                            management.wait_for_change(std::chrono::seconds(1));
                        }
                    }
                })) client->error(errors::stream_limit);
                else client->handed_off = true;
                return true;
            }
        }
        if (method == http::verb::delete_ && url == "/discovery/findings") {
            observer->clear();
            client->reply(http::status::ok, {{"cleared", true}});
            return true;
        }
        if (url.starts_with(prefix)) {
            auto id = url.substr(prefix.size());
            const bool dismiss = method == http::verb::post && id.ends_with("/dismiss");
            if (dismiss) id.resize(id.size() - 8);
            if (dismiss || method == http::verb::get) {
                auto item = observer->detail(id, dismiss);
                if (!item.is_null()) {
                    client->reply(http::status::ok, item);
                    return true;
                }
            }
        }
        client->error(errors::not_found);
    } catch (const std::invalid_argument&) {
        client->error(errors::invalid_query);
    }
    return true;
}

} // namespace camo::routes
