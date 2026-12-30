// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "http/routes.hpp"
#include "api/adapters.hpp"
#include "core/errors.hpp"
#include "detection/observation.hpp"
#include "http/routing.hpp"

#include <algorithm>
#include <chrono>
#include <functional>
#include <optional>
#include <string>
#include <thread>
#include <vector>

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
        const char* name = query.trace ? "trace" : query.audit ? "audit" : "log";
        for (auto& event : page.events) {
            client.chunk(std::string("event: ") + name +
                         "\ndata: " + event->dump() + "\n\n");
        }
        cursor = page.cursor;
    }
}

} // namespace

bool handle_management(const std::shared_ptr<Client>& client, Management& management,
                       const ManagementSettings& settings,
                       const http::request<http::string_body>& request, unsigned active, unsigned active_streams) {
    if (settings.bearer.empty()) return false;
    const auto target = request.target();
    const auto path = target.substr(0, target.find('?'));
    const auto kind = routing::management_kind(path);
    const bool logs = kind == routing::ManagementKind::logs;
    const bool audit = kind == routing::ManagementKind::audit;
    const bool traces = kind == routing::ManagementKind::traces;
    if (!(logs && settings.logs) && !(audit && settings.audit) && !traces &&
        kind != routing::ManagementKind::stats && kind != routing::ManagementKind::version)
        return false;
    if (request.count(http::field::authorization) != 1 ||
        !management.authorized(request[http::field::authorization])) {
        client->error(errors::unauthorized);
    } else if (request.method() != http::verb::get || request.version() != 11) {
        client->error(errors::method_not_allowed);
    } else if (target == "/stats") {
        client->reply(http::status::ok, management.stats(active, active_streams));
    } else if (target == "/version") {
        client->reply(http::status::ok, {{"name", "CamoAI"}, {"version", CAMOAI_VERSION}});
    } else {
        try {
            if (!logs && !audit && !traces) throw std::invalid_argument("Unexpected query");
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

namespace {

double elapsed_ms(Clock::time_point start) {
    return std::chrono::duration<double, std::milli>(Clock::now() - start).count();
}

Json detector_info(const Config& config) {
    Json detector = Json::object();
    const auto& detector_ptr = config.detection.detector;
    detector["enabled"] = static_cast<bool>(detector_ptr);
    if (detector_ptr) {
        detector["active_rules"] = detector_ptr->active_rules();
        detector["neural_engine"] = detector_ptr->uses_neural_engine();
    }
    return detector;
}

bool allowlisted(const DetectionPolicy& policy, std::string_view value) {
    for (const auto& pattern : policy.patterns)
        if (pattern.allows(value)) return true;
    return false;
}

bool json_contains(const Json& value, std::string_view needle) {
    if (value.is_string()) return value.get_ref<const std::string&>().find(needle) != std::string::npos;
    if (value.is_array()) {
        for (const auto& item : value)
            if (json_contains(item, needle)) return true;
        return false;
    }
    if (value.is_object()) {
        for (const auto& [key, item] : value.items())
            if (key.find(needle) != std::string::npos || json_contains(item, needle)) return true;
    }
    return false;
}

std::string restore_counted(Masking& masking, std::string_view text, std::size_t& tokens,
                            const std::function<bool(std::string_view)>& contains) {
    std::string output;
    output.reserve(text.size());
    std::size_t offset = 0;
    masking.restore_tokens(text, [&](std::size_t start, std::size_t end, std::string_view secret) {
        output.append(text, offset, start - offset);
        output.append(secret);
        ++tokens;
        if (contains && !contains(secret)) throw std::invalid_argument("Restored value mismatch");
        offset = end;
    });
    output.append(text, offset, text.size() - offset);
    return output;
}

void restore_json_counted(Json& value, Masking& masking, std::size_t& tokens,
                          const std::function<bool(std::string_view)>& contains) {
    if (value.is_string()) {
        value = restore_counted(masking, value.get_ref<const std::string&>(), tokens, contains);
    } else if (value.is_object()) {
        for (auto it = value.begin(); it != value.end(); ++it)
            restore_json_counted(it.value(), masking, tokens, contains);
    } else if (value.is_array()) {
        for (auto& item : value) restore_json_counted(item, masking, tokens, contains);
    }
}

bool redaction_match(std::string_view restored, std::string_view original) {
    constexpr std::string_view marker = "[REDACTED]";
    if (restored.find(marker) == std::string_view::npos) return restored == original;
    std::vector<std::string_view> literals;
    for (std::size_t offset = 0;;) {
        const auto next = restored.find(marker, offset);
        literals.push_back(restored.substr(offset, next == std::string_view::npos
                                                       ? std::string_view::npos : next - offset));
        if (next == std::string_view::npos) break;
        offset = next + marker.size();
    }
    const auto& first = literals.front();
    if (original.size() < first.size() || original.substr(0, first.size()) != first) return false;
    std::size_t source = first.size();
    for (std::size_t i = 1; i + 1 < literals.size(); ++i) {
        const auto found = original.find(literals[i], source);
        if (found == std::string_view::npos) return false;
        source = found + literals[i].size();
    }
    const auto& last = literals.back();
    if (last.size() > original.size() - source) return false;
    if (original.substr(original.size() - last.size()) != last) return false;
    return true;
}

bool redaction_json_semantic_match(const Json& restored, const Json& original,
                                   bool decode_tools, bool tool_result) {
    if (restored.is_string() && original.is_string())
        return redaction_match(restored.get_ref<const std::string&>(),
                               original.get_ref<const std::string&>());
    if (restored.is_array() && original.is_array()) {
        if (restored.size() != original.size()) return false;
        for (std::size_t i = 0; i < restored.size(); ++i)
            if (!redaction_json_semantic_match(restored[i], original[i], decode_tools, tool_result)) return false;
        return true;
    }
    if (restored.is_object() && original.is_object()) {
        if (restored.size() != original.size()) return false;
        const auto type = restored.find("type");
        tool_result = tool_result || restored.contains("functionResponse") ||
            restored.contains("function_response") ||
            (type != restored.end() && type->is_string() &&
             (*type == "tool_result" || *type == "function_call_output" ||
              *type == "custom_tool_call_output" || *type == "mcp_call_output")) ||
            (restored.contains("role") && restored.at("role") == "tool");
        for (auto it = restored.begin(); it != restored.end(); ++it) {
            const auto found = original.find(it.key());
            if (found == original.end()) return false;
            const bool embedded_key = decode_tools &&
                (it.key() == "arguments" || it.key() == "output" ||
                 (it.key() == "content" && tool_result));
            if (embedded_key && it.value().is_string() && found->is_string()) {
                const auto& restored_text = it.value().get_ref<const std::string&>();
                const auto& original_text = found->get_ref<const std::string&>();
                bool parsed = false;
                try {
                    const auto r = parse_json(restored_text);
                    const auto o = parse_json(original_text);
                    if (r.is_structured() && o.is_structured()) {
                        if (!redaction_json_semantic_match(r, o, false, tool_result)) return false;
                        parsed = true;
                    }
                } catch (const std::exception&) {
                }
                if (!parsed && !redaction_match(restored_text, original_text)) return false;
            } else if (!redaction_json_semantic_match(it.value(), *found, decode_tools, tool_result)) {
                return false;
            }
        }
        return true;
    }
    return restored == original;
}

bool redaction_json_match(const Json& restored, const Json& original) {
    return redaction_json_semantic_match(restored, original, true, false);
}

struct InspectOutcome {
    bool blocked = false;
    bool restore_enabled = true;
    bool restore_verified = false;
    double mask_ms = 0;
    double restore_ms = 0;
    Json payload = Json::object();
    Json trace = Json::object();
    Json restore = Json::object();
    DetectionCounts counts;
};

std::expected<InspectOutcome, RequestError> inspect_request(const Config& config, Json request) {
    const auto start = Clock::now();
    InspectOutcome out;
    try {
        DetectionPolicy policy = config.detection;
        policy.cache.reset();
        Masking masking(policy, config.pseudonym_key, "");
        out.restore_enabled = masking.restore_enabled();
        Json original = request;
        Json masked;
        bool text_input = request.contains("text") && request.at("text").is_string();
        const auto mask_start = Clock::now();
        try {
            if (text_input) {
                masked = masking.mask(request.at("text").get_ref<const std::string&>());
            } else {
                auto protocol = request.value("protocol", std::string("chat"));
                request.erase("protocol");
                Api api = Api::chat;
                if (protocol == "messages") api = Api::messages;
                else if (protocol == "responses") api = Api::responses;
                else if (protocol == "gemini") api = Api::gemini;
                else if (protocol != "chat") throw std::invalid_argument("Unknown protocol");
                original = request;
                auto prepared = adapters::prepare(request.dump(), api, Operation::generate, masking);
                if (!prepared) {
                    if (prepared.error().code == "policy_blocked") out.blocked = true;
                    else return std::unexpected(prepared.error());
                } else {
                    masked = parse_json(prepared->payload);
                }
            }
        } catch (const PolicyBlocked&) {
            out.blocked = true;
        }
        out.mask_ms = elapsed_ms(mask_start);
        const auto& counts = masking.counts;
        out.counts = counts;
        Json restore{{"supported", out.restore_enabled}, {"masked_tokens", counts.masked},
                     {"redacted_values", counts.redacted}, {"irreversible_redactions", counts.redacted > 0}};
        if (out.blocked) {
            restore["reversible_verified"] = false;
            restore["verified"] = false;
            restore["reason"] = "blocked";
        } else {
            const auto restore_start = Clock::now();
            bool reversible_verified = false;
            try {
                if (counts.masked > 0) {
                    std::size_t restored_tokens = 0;
                    if (text_input) {
                        const auto& original_text = original.at("text").get_ref<const std::string&>();
                        const auto restored = restore_counted(
                            masking, masked.get_ref<const std::string&>(), restored_tokens,
                            [&](std::string_view secret) { return original_text.find(secret) != std::string::npos; });
                        reversible_verified = restored_tokens > 0 &&
                            redaction_match(restored, original_text);
                    } else {
                        Json restored = masked;
                        restore_json_counted(
                            restored, masking, restored_tokens,
                            [&](std::string_view secret) { return json_contains(original, secret); });
                        reversible_verified = restored_tokens > 0 &&
                            redaction_json_match(restored, original);
                    }
                } else {
                    reversible_verified = true;
                }
            } catch (const std::exception&) {
                reversible_verified = false;
            }
            const bool verified = reversible_verified && counts.redacted == 0;
            out.restore_verified = verified;
            restore["reversible_verified"] = reversible_verified;
            restore["verified"] = verified;
            if (!verified)
                restore["reason"] = counts.redacted > 0 && reversible_verified
                    ? "irreversible_redactions" : "restore_mismatch";
            out.restore_ms = elapsed_ms(restore_start);
        }
        out.restore = restore;
        const auto detector = detector_info(config);
        const auto total_ms = elapsed_ms(start);
        out.trace = {{"dry_run", true},
                     {"mode", config.enforcement == Enforcement::shadow ? "shadow" :
                              config.enforcement == Enforcement::passthrough ? "passthrough" : "enforce"},
                     {"stages", {{"mask_ms", out.mask_ms}, {"restore_ms", out.restore_ms}}},
                     {"duration_ms", total_ms},
                     {"cache", {{"hits", counts.hits}, {"misses", counts.misses}, {"waits", counts.waits}}},
                     {"detector", detector}};
        if (counts.masked || counts.redacted)
            out.trace["actions"] = {{"masked", counts.masked}, {"redacted", counts.redacted}};
        out.payload = {{"masked", out.blocked ? Json(nullptr) : std::move(masked)},
                       {"detections", detection_breakdown(counts)},
                       {"actions", {{"masked", counts.masked}, {"redacted", counts.redacted}}},
                       {"blocked", out.blocked},
                       {"restore", out.restore},
                       {"detector", detector},
                       {"trace", out.trace}};
    } catch (const PolicyBlocked&) {
        out.blocked = true;
        const auto& counts = out.counts;
        out.payload = {{"masked", nullptr}, {"detections", detection_breakdown(counts)},
                       {"actions", {{"masked", counts.masked}, {"redacted", counts.redacted}}},
                       {"blocked", true}};
    } catch (const std::exception&) {
        return std::unexpected(errors::invalid);
    }
    return out;
}

} // namespace

bool handle_inspect(const std::shared_ptr<Client>& client, const Config& config, std::string_view body) {
    client->event.ingress = true;
    client->event.inspection = true;
    try {
        auto request = parse_json(body);
        if (!request.is_object()) throw std::invalid_argument("Expected JSON object");
        auto outcome = inspect_request(config, std::move(request));
        if (!outcome) {
            client->error(outcome.error());
            return true;
        }
        client->event.ingress = true;
        client->event.blocked = outcome->blocked;
        client->event.counts = outcome->counts;
        client->event.masking = true;
        client->event.restore_enabled = outcome->restore_enabled;
        client->event.restore_applied = outcome->restore_enabled && !outcome->blocked;
        client->event.restore_verified = outcome->restore_verified;
        client->event.prepare_ms = outcome->mask_ms;
        client->event.restore_ms = outcome->restore_ms;
        client->event.processing_ms = outcome->trace.value("duration_ms", 0.0);
        client->reply(http::status::ok, outcome->payload);
    } catch (const std::exception&) {
        client->error(errors::invalid);
    }
    return true;
}

bool handle_doctor(const std::shared_ptr<Client>& client, const Config& config, std::string_view body) {
    client->event.ingress = true;
    client->event.inspection = true;
    client->event.doctor = true;
    try {
        const auto request = parse_json(body);
        if (!request.is_object()) throw std::invalid_argument("Expected JSON object");
        struct Case {
            const char* id;
            const char* name;
            Json body;
            std::vector<std::string> sensitive;
            std::vector<std::string> expected;
            bool policy_probe = false;
        };
        const std::string json_key = "sk-proj-ZzYyXxWwVvUuTtSsRrQqPpOoNnMm1234";
        const std::string api_key = "sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz123456";
        const std::vector<Case> cases = {
            {"email", "Email address", {{"text", "Customer email: alice.Example@example.com"}},
             {"alice.Example@example.com"}, {"email"}},
            {"phone", "Phone number", {{"text", "Call +48 512 345 678 for support."}},
             {"+48 512 345 678"}, {"phone"}},
            {"ip", "IPv4 address", {{"text", "Client IP 192.0.2.10 connected."}},
             {"192.0.2.10"}, {"ipv4", "ip"}},
            {"card", "Payment card (Luhn)", {{"text", "Card 4111 1111 1111 1111 expires 12/30."}},
             {"4111 1111 1111 1111", "4111111111111111"}, {"payment_card", "credit_card", "card"}},
            {"iban", "IBAN", {{"text", "IBAN PL61 1090 1014 0000 0712 1981 2874"}},
             {"PL61 1090 1014 0000 0712 1981 2874", "PL61109010140000071219812874"}, {"iban"}},
            {"pesel", "PESEL (Polish PII)", {{"text", "PESEL: 44051401359"}},
             {"44051401359"}, {"pesel"}},
            {"api_key", "API key / secret", {{"text", "OPENAI_API_KEY=" + api_key}},
             {api_key}, {"openai", "api_key", "credential", "github"}},
            {"json", "JSON / protocol shape",
             {{"protocol", "chat"}, {"model", "gpt-4o"},
              {"messages", {{{"role", "user"}, {"content", "Email bob@example.com and use " + json_key}}}}},
             {"bob@example.com", json_key}, {"email", "openai", "api_key", "credential"}},
            {"custom_policy", "Custom rule / policy probe",
             {{"text", "Doctor custom rule probe CUST-123456 CAMOAI_DOCTOR"}},
             {"CUST-123456"}, {"custom"}, true}};
        Json results = Json::array();
        std::size_t passed = 0, failed = 0, skipped = 0;
        bool all_restore_verified = true;
        bool any_restore_applied = false;
        double total_prepare_ms = 0, total_restore_ms = 0;
        DetectionCounts aggregate;
        for (const auto& test : cases) {
            Json result{{"id", test.id}, {"name", test.name},
                        {"display", test.body.contains("text") ? test.body.at("text") : test.body.dump(2)}};
            auto outcome = inspect_request(config, test.body);
            if (!outcome) {
                ++failed;
                all_restore_verified = false;
                result["status"] = "fail";
                result["pass"] = false;
                result["error"] = outcome.error().message;
                result["reason"] = std::string("Inspection failed: ") + std::string(outcome.error().message);
                results.push_back(std::move(result));
                continue;
            }
            const auto& data = outcome->payload;
            bool allowlisted_value = false;
            for (const auto& value : test.sensitive)
                if (allowlisted(config.detection, value)) allowlisted_value = true;
            const bool blocked = data.value("blocked", false);
            const auto masked_text = [&] {
                const auto& masked = data.at("masked");
                return masked.is_string() ? masked.get<std::string>() : masked.dump();
            }();
            std::string lowered = masked_text;
            std::ranges::transform(lowered, lowered.begin(),
                                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
            bool leak = false;
            if (!blocked) {
                for (const auto& value : test.sensitive) {
                    std::string needle = value;
                    std::ranges::transform(needle, needle.begin(),
                                           [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
                    if (lowered.find(needle) != std::string::npos) { leak = true; break; }
                }
            }
            const auto& detections = data.at("detections");
            bool expected_hit = false;
            bool positive_detection = false;
            for (const auto& [name, value] : detections.items()) {
                if (!value.is_number() || value.get<double>() <= 0) continue;
                positive_detection = true;
                std::string lowered_name = name;
                std::ranges::transform(lowered_name, lowered_name.begin(),
                                       [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
                for (const auto& expected : test.expected) {
                    std::string item = expected;
                    std::ranges::transform(item, item.begin(),
                                           [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
                    if (lowered_name.find(item) != std::string::npos || item.find(lowered_name) != std::string::npos)
                        expected_hit = true;
                }
            }
            const auto actions = data.at("actions");
            const auto masking_actions = actions.value("masked", 0u) + actions.value("redacted", 0u);
            std::string status;
            bool pass = false;
            std::string reason;
            if (test.policy_probe && !blocked && !positive_detection && masking_actions == 0) {
                status = "skip";
                pass = true;
                reason = "No configured custom rule or block policy matched the synthetic probe.";
                ++skipped;
            } else if (allowlisted_value && !blocked && !positive_detection) {
                status = "skip";
                pass = true;
                reason = "Synthetic value is allowlisted by current configuration; masking was skipped.";
                ++skipped;
            } else if (blocked && !leak) {
                status = "pass";
                pass = true;
                reason = "Blocked by policy; no synthetic sensitive value appears in the masked payload.";
            } else if (leak) {
                status = "fail";
                reason = "Synthetic sensitive value still appears in masked output.";
            } else if (!data.at("masked").is_string() && !data.at("masked").is_object()) {
                status = "fail";
                reason = "The response was not blocked and reported no masked payload.";
            } else if (test.policy_probe) {
                if (expected_hit && masking_actions > 0) {
                    status = "pass";
                    pass = true;
                    reason = "Configured custom rule detected and handled the synthetic probe.";
                } else {
                    status = "fail";
                    reason = "Custom rule detection observed without a masking, redaction, or block action.";
                }
            } else if (!expected_hit) {
                status = "fail";
                reason = std::string("Expected detection not reported: ") + test.expected.front() + ".";
            } else if (masking_actions == 0) {
                status = "fail";
                reason = "Expected detection observed, but no masking or redaction action was reported.";
            } else {
                status = "pass";
                pass = true;
                reason = "Expected detection observed, masking/redaction action reported, and synthetic sensitive value is absent from masked output.";
            }
            if (pass && status == "pass") ++passed;
            else if (status == "fail") ++failed;
            if (!outcome->blocked) {
                any_restore_applied = any_restore_applied || outcome->restore_enabled;
                if (!outcome->restore.value("verified", false)) all_restore_verified = false;
            }
            result["status"] = status;
            result["pass"] = pass;
            result["reason"] = reason;
            result["data"] = data;
            result["restore"] = outcome->restore;
            result["trace"] = outcome->trace;
            results.push_back(std::move(result));
            aggregate.masked += outcome->counts.masked;
            aggregate.redacted += outcome->counts.redacted;
            aggregate.hits += outcome->counts.hits;
            aggregate.misses += outcome->counts.misses;
            aggregate.waits += outcome->counts.waits;
            for (const auto& [name, count] : outcome->counts.types) aggregate.types[name] += count;
            total_prepare_ms += outcome->mask_ms;
            total_restore_ms += outcome->restore_ms;
        }
        const auto total = cases.size();
        const bool ok = failed == 0;
        Json trace{{"dry_run", true},
                   {"mode", config.enforcement == Enforcement::shadow ? "shadow" :
                            config.enforcement == Enforcement::passthrough ? "passthrough" : "enforce"},
                   {"stages", {{"prepare_ms", total_prepare_ms}, {"restore_ms", total_restore_ms}}},
                   {"detector", detector_info(config)},
                   {"doctor", {{"total", total}, {"passed", passed}, {"failed", failed}, {"skipped", skipped}}}};
        client->event.ingress = true;
        client->event.counts = aggregate;
        client->event.masking = true;
        client->event.restore_enabled = true;
        client->event.restore_applied = any_restore_applied;
        client->event.restore_verified = all_restore_verified && any_restore_applied;
        client->event.prepare_ms = total_prepare_ms;
        client->event.restore_ms = total_restore_ms;
        client->event.processing_ms = total_prepare_ms + total_restore_ms;
        client->reply(http::status::ok,
                      {{"results", std::move(results)},
                       {"summary", {{"total", total}, {"passed", passed}, {"failed", failed},
                                    {"skipped", skipped}, {"ok", ok}}},
                       {"scope", "Dry-run synthetic self-test using current detection, masking, and policy paths. Excludes network upstream forwarding, transport/TLS, SSE/WebSocket, retries, live response restore, and persistence. Only synthetic values are used; no prompt text is stored."},
                       {"trace", std::move(trace)}});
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
