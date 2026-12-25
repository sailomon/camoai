// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "ops/management.hpp"
#include "core/errors.hpp"

#include <boost/asio/post.hpp>
#include <algorithm>
#include <array>
#include <charconv>
#include <cstdint>
#include <limits>

namespace camo {

namespace {

int hex_digit(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

std::string decode_query(std::string_view value) {
    std::string decoded;
    decoded.reserve(value.size());
    for (std::size_t i = 0; i < value.size(); ++i) {
        if (value[i] != '%') {
            decoded.push_back(value[i]);
            continue;
        }
        if (i + 2 >= value.size()) throw std::invalid_argument("Invalid filter");
        const int high = hex_digit(value[i + 1]);
        const int low = hex_digit(value[i + 2]);
        if (high < 0 || low < 0) throw std::invalid_argument("Invalid filter");
        decoded.push_back(static_cast<char>((high << 4) | low));
        i += 2;
    }
    return decoded;
}

std::size_t rule_count(const Json& rules, const char* key) {
    if (!rules.is_object()) return 0;
    const auto it = rules.find(key);
    if (it == rules.end()) return 0;
    if (it->is_number_unsigned()) return it->get<std::size_t>();
    if (it->is_number_integer()) {
        const auto value = it->get<std::int64_t>();
        return value > 0 ? static_cast<std::size_t>(value) : 0;
    }
    return 0;
}

std::size_t saturating_add(std::size_t value, std::size_t increment) {
    return increment > std::numeric_limits<std::size_t>::max() - value
        ? std::numeric_limits<std::size_t>::max() : value + increment;
}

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

// Bounded evicted-entry summaries let initial gap checks honor since and filters.
// Older evictions fall back to the conservative history-wide gap.
constexpr std::size_t dropped_gap_limit = 4096;

} // namespace

Management::Dropped Management::summarize(const Json& data) {
    Dropped dropped;
    dropped.timestamp = data.at("timestamp").get<std::uint64_t>();
    auto read = [&](const char* key, std::string& value) {
        const auto it = data.find(key);
        if (it != data.end() && it->is_string()) value = it->get<std::string>();
    };
    read("application", dropped.application);
    read("provider", dropped.provider);
    read("request_id", dropped.request_id);
    read("error_code", dropped.error_code);
    read("decision", dropped.decision);
    read("level", dropped.level);
    read("component", dropped.component);
    return dropped;
}

bool Management::matches_query(const Dropped& dropped, const EventQuery& query) {
    if (dropped.timestamp < query.since) return false;
    for (const auto& [key, expected] : query.filters) {
        const std::string* actual = nullptr;
        if (key == "application") actual = &dropped.application;
        else if (key == "provider") actual = &dropped.provider;
        else if (key == "request_id") actual = &dropped.request_id;
        else if (key == "error_code") actual = &dropped.error_code;
        else if (key == "decision") actual = &dropped.decision;
        else if (key == "level") actual = &dropped.level;
        else if (key == "component") actual = &dropped.component;
        if (!actual || *actual != expected) return false;
    }
    return true;
}

EventQuery::EventQuery(std::string_view target) {
    audit = target.starts_with("/audit");
    const auto pos = target.find('?');
    stream = target.substr(0, pos).ends_with("/stream");
    if (pos == target.npos) return;
    target.remove_prefix(pos + 1);
    for (;;) {
        auto sep = target.find('&');
        auto pair = target.substr(0, sep);
        if (!pair.empty()) {
            auto eq = pair.find('=');
            auto encoded_key = pair.substr(0, eq);
            auto encoded_value = pair.substr(eq + 1);
            if (eq == pair.npos) throw std::invalid_argument("Invalid filter");
            auto key = decode_query(encoded_key);
            auto value = decode_query(encoded_value);
            if (value.empty() || !filters.emplace(key, value).second)
                throw std::invalid_argument("Invalid filter");
            if (key == "limit" || key == "since") {
                std::uint64_t n{};
                auto end = value.data() + value.size();
                auto result = std::from_chars(value.data(), end, n);
                if (result.ec != std::errc{} || result.ptr != end) throw std::invalid_argument("Invalid number");
                if (key == "since") since = n;
                else if (!n || n > limits::event_page) throw std::invalid_argument("Invalid limit");
                else limit = static_cast<unsigned>(n);
            } else if (key != "application" && key != "provider" && key != "request_id" && key != "error_code" &&
                       !(audit ? key == "decision" : key == "level" || key == "component")) {
                throw std::invalid_argument("Unknown filter");
            }
        }
        if (sep == target.npos) break;
        target.remove_prefix(sep + 1);
    }
    filters.erase("since");
    filters.erase("limit");
}

Management::Management(const ManagementSettings& settings) : output(settings), settings_(settings) {
    // Discovery can be enabled on reload even when both histories are off.
    if (!settings.bearer.empty())
        pool_ = std::make_unique<boost::asio::thread_pool>(settings.max_streams);
}

bool Management::authorized(std::string_view header) const {
    if (header.empty() || header.size() != settings_.bearer.size()) return false;
    unsigned difference = 0;
    for (std::size_t i = 0; i < header.size(); ++i) difference |= header[i] ^ settings_.bearer[i];
    return difference == 0;
}

void Management::expire(Clock::time_point now) {
    for (auto history : {&logs_, &audit_}) {
        auto& entries = history->entries;
        while (!entries.empty() && (entries.size() > settings_.capacity ||
               now - entries.front().created >= std::chrono::minutes(settings_.retention_minutes))) {
            const auto& data = *entries.front().data;
            history->dropped = entries.front().sequence;
            history->dropped_timestamp = std::max(history->dropped_timestamp, data.at("timestamp").get<std::uint64_t>());
            if (history->dropped_entries.size() == dropped_gap_limit) {
                history->dropped_entries.pop_front();
                history->dropped_overflow = true;
            }
            history->dropped_entries.push_back(summarize(data));
            entries.pop_front();
        }
    }
}

void Management::record(const RequestEvent& e) {
    if (e.blocked) settings_.notifications.emit(Notifications::Kind::blocked);
    if (e.error_code == errors::detector.code) settings_.notifications.emit(Notifications::Kind::detection);
    if (!e.provider && !e.ingress) return;
    const bool has_error = !e.error_code.empty();
    if (settings_.bearer.empty() && !output.enabled()) {
        if (has_error) {
            std::lock_guard lock(mutex_);
            ++errors_[std::string(e.error_code)];
        }
        return;
    }
    const auto now = Clock::now();
    const auto timestamp = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    const bool failed = !e.status || e.status >= 400 || !e.error_code.empty();
    const auto api = e.provider ? e.provider->api : Api::chat;
    Json base{{"timestamp", timestamp}, {"provider", e.provider ? e.provider->name : "ingress"}, {"status", e.status},
              {"protocol", e.ingress ? "http" : api == Api::chat ? "chat" : api == Api::messages ? "messages" : api == Api::gemini ? "gemini" : "responses"}};
    if (!e.project.empty()) base["project"] = e.project;
    if (!e.application.empty()) base["application"] = e.application;
    if (!e.gateway_credential.empty()) base["gateway_credential"] = gateway_credential_fingerprint(e.gateway_credential);
    base["transport"] = e.websocket ? "websocket" : "http";
    if (!e.error_code.empty()) base["error_code"] = e.error_code;
    if (settings_.timings) base["duration_ms"] = std::chrono::duration<double, std::milli>(now - e.start).count();
    std::unique_lock lock(mutex_);
    base["request_id"] = std::to_string(++completed_);
    if (has_error) ++errors_[std::string(e.error_code)];
    if (output.enabled() && (failed || !settings_.warnings_only)) {
        auto metadata = base;
        metadata["level"] = failed ? "warn" : "info";
        metadata["decision"] = e.blocked ? "blocked" : failed ? "failed" : e.counts.redacted ? "redacted" : e.counts.masked ? "masked" : "allowed";
        output.submit(metadata);
    }
    if (settings_.bearer.empty()) return;
    if (e.blocked) ++blocked_;
    else if (failed) ++failed_;
    auto append = [&](History& history, Json data) {
        data.update(base);
        history.entries.push_back({Clock::now(), completed_, std::make_shared<const Json>(std::move(data))});
    };
    if (settings_.logs && (failed || !settings_.warnings_only)) {
        append(logs_, {{"level", failed ? "warn" : "info"}, {"component", "proxy"},
                       {"message", e.blocked ? "Request blocked" : e.error_code == errors::stream_interrupted ? "Stream interrupted" :
                                   failed ? "Request failed" : "Request completed"}});
    }
    if (settings_.audit) {
        auto& c = e.counts;
        Json rules = Json::object();
        if (e.provider && e.provider->rule_counts.is_object()) rules = e.provider->rule_counts;
        for (auto key : {"builtin","custom","ner","total"})
            rules[key] = rule_count(rules, key);
        rules["custom"] = saturating_add(rules["custom"].get<std::size_t>(), e.app_rules);
        rules["total"] = saturating_add(rules["total"].get<std::size_t>(), e.app_rules);
        Json data{{"rules", rules}, {"decision", e.blocked ? "blocked" : failed ? "failed" :
                               c.redacted ? "redacted" : c.masked ? "masked" : "allowed"},
                  {"cache_hits", c.hits}, {"cache_misses", c.misses}, {"cache_waits", c.waits}};
        if (settings_.counts) {
            std::size_t classified = 0;
            for (const auto& [name, count] : c.types) {
                if (name != "project_secret" && name != "entropy") classified += count;
            }
            const auto remaining = c.regex > classified ? c.regex - classified : std::size_t{};
            Json detections = c.types;
            detections["custom"] = detections.value("custom", std::size_t{}) + remaining;
            detections["ner"] = detections.value("ner", std::size_t{}) + c.ner;
            data["detections"] = std::move(detections);
            data["actions"] = {{"masked", c.masked}, {"redacted", c.redacted}};
        }
        if (settings_.timings) {
            data["upstream_ms"] = e.upstream_ms;
            data["processing_ms"] = e.processing_ms;
        }
        append(audit_, std::move(data));
    }
    expire(Clock::now());
    const bool notify = streams_ != 0;
    lock.unlock();
    if (notify) changed_.notify_all();
}

std::string Management::error_metrics() {
    std::lock_guard lock(mutex_);
    std::string metrics;
    for (const auto& [code,count] : errors_)
        metrics += "camoai_request_errors_total{code=\"" + code + "\"} " + std::to_string(count) + "\n";
    return metrics;
}

Json Management::stats(unsigned active) {
    std::lock_guard lock(mutex_);
    expire(Clock::now());
    return {{"log_dropped",output.dropped.load()}, {"log_errors",output.errors.load()}, {"reloads",reloads.load()}, {"reload_failures",reload_failures.load()}, {"active", active}, {"completed", completed_}, {"failed", failed_}, {"blocked", blocked_},
            {"streams", streams_}, {"logs", logs_.entries.size()}, {"audit", audit_.entries.size()}};
}

EventPage Management::read(const EventQuery& query, std::optional<std::uint64_t> cursor) {
    std::unique_lock lock(mutex_);
    if (cursor) changed_.wait_for(lock, std::chrono::seconds(defaults::heartbeat_seconds),
                                  [&] { return stopping || completed_ > *cursor; });
    expire(Clock::now());
    auto& history = query.audit ? audit_ : logs_;
    EventPage page;
    page.cursor = completed_;
    if (cursor) page.gap = *cursor < history.dropped;
    else if (history.dropped && query.since <= history.dropped_timestamp) {
        if (query.filters.empty()) page.gap = true;
        else {
            page.gap = std::any_of(history.dropped_entries.begin(), history.dropped_entries.end(),
                                   [&](const auto& dropped) { return matches_query(dropped, query); });
            if (!page.gap && history.dropped_overflow) page.gap = true;
        }
    }
    for (auto it = history.entries.rbegin(); it != history.entries.rend(); ++it) {
        if (cursor && it->sequence <= *cursor) break;
        const auto& data = *it->data;
        if (data.at("timestamp") < query.since) continue;
        if (!std::all_of(query.filters.begin(), query.filters.end(), [&](const auto& filter) {
            return data.contains(filter.first) && data.at(filter.first) == filter.second;
        })) continue;
        if (page.events.size() == query.limit) {
            page.gap = true;
            break;
        }
        page.events.push_back(it->data);
    }
    std::reverse(page.events.begin(), page.events.end());
    return page;
}

void Management::wait_for_change(std::chrono::milliseconds timeout) {
    std::unique_lock lock(mutex_);
    changed_.wait_for(lock, timeout);
}

bool Management::subscribe(std::function<void()> run) {
    std::lock_guard lock(mutex_);
    if (stopping || !pool_ || streams_ >= settings_.max_streams) return false;
    boost::asio::post(*pool_, [this, run = std::move(run)] {
        try { run(); } catch (const std::exception&) { /* Client disconnected. */ }
        std::lock_guard guard(mutex_);
        --streams_;
    });
    ++streams_;
    return true;
}

} // namespace camo
