// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#pragma once
#include "core/async_log.hpp"

#include "app/config.hpp"

#include <boost/asio/thread_pool.hpp>
#include <condition_variable>
#include <atomic>
#include <deque>
#include <functional>
#include <mutex>

namespace camo {

using Clock = std::chrono::steady_clock;

Json detection_breakdown(const DetectionCounts& counts);

struct RequestEvent {
    Clock::time_point start = Clock::now();
    const Provider* provider = nullptr;
    DetectionCounts counts;
    std::uint64_t input_tokens = 0, output_tokens = 0;
    unsigned status = 0;
    bool blocked = false;
    bool websocket = false;
    bool ingress = false;
    // Dry-run management endpoints (never enter logs, audit, or proxy stats).
    bool inspection = false;
    bool doctor = false;
    bool shadow = false;
    const Provider* would_route_provider = nullptr;
    std::string application;
    std::string project;
    std::string model;
    std::string effort;
    std::string gateway_credential; // Keyed fingerprint from ingress, never the raw name or token.
    std::size_t app_rules = 0;
    std::string_view error_code;
    double processing_ms = 0;
    // Transfer time only (sum of individual upstream attempts), excluding retry backoff.
    double upstream_ms = 0;
    // Number of upstream attempts started and total wait between attempts.
    std::uint32_t upstream_attempts = 0;
    double upstream_backoff_ms = 0;
    // Decoded prompt bytes before local transforms and bytes actually forwarded upstream (0 when blocked).
    std::uint64_t prompt_bytes = 0;
    std::uint64_t sent_bytes = 0;
    // Safe trace metadata: timing phases and restore outcome, never content.
    double prepare_ms = 0;
    double restore_ms = 0;
    bool masking = false;
    bool restore_enabled = false;
    bool restore_applied = false;
    bool restore_verified = false;
    bool passthrough = false;
};

struct EventQuery {
    bool audit = false;
    bool trace = false;
    bool stream = false;
    unsigned limit = defaults::event_page;
    std::uint64_t since = 0;
    std::uint64_t before = 0;
    unsigned page = 0;
    std::map<std::string, std::vector<std::string>> filters;
    explicit EventQuery(std::string_view target);
};

struct EventPage {
    std::vector<std::shared_ptr<const Json>> events;
    std::uint64_t cursor = 0;
    std::uint64_t oldest = 0;
    std::uint64_t total = 0;
    Json facets = Json::object();
    bool gap = false;
    bool has_more = false;
};

class Management {
public:
    explicit Management(const ManagementSettings& settings);
    ~Management() { join_streams(); }
    bool authorized(std::string_view header) const;
    void record(const RequestEvent& event);
    Json stats(unsigned active, unsigned active_streams = 0);
    std::string error_metrics();
    std::string usage_metrics();
    std::atomic_uint reloads{}, reload_failures{};
    AsyncLog output;
    std::atomic_bool stopping{false};
    void stop_streams() {
        std::lock_guard lock(mutex_);
        stopping = true;
        changed_.notify_all();
    }
    void join_streams() {
        stop_streams();
        if (pool_ && !joined_) {
            pool_->join();
            joined_ = true;
        }
    }
    EventPage read(const EventQuery& query, std::optional<std::uint64_t> cursor = {});
    void wait_for_change(std::chrono::milliseconds timeout);
    bool subscribe(std::function<void()> run);

private:
    struct Entry {
        Clock::time_point created;
        std::uint64_t sequence;
        std::shared_ptr<const Json> data;
    };
    struct Dropped {
        std::uint64_t timestamp{};
        std::string application, provider, model, effort, request_id, error_code, decision, mode, would_decision, level, component;
    };
    struct History {
        std::deque<Entry> entries;
        std::deque<Dropped> dropped_entries;
        std::uint64_t dropped = 0;
        std::uint64_t dropped_timestamp = 0;
        bool dropped_overflow = false;
        bool facet_valid = false;
        std::uint64_t facet_since = 0;
        Json facet_cache = Json::object();
    };
    static Dropped summarize(const Json& data);
    static bool matches_query(const Dropped& dropped, const EventQuery& query);
    void expire(Clock::time_point now);
    ManagementSettings settings_;
    Clock::time_point started_{Clock::now()};
    std::mutex mutex_;
    std::condition_variable changed_;
    History logs_, audit_, traces_;
    std::map<std::string,std::uint64_t> errors_;
    std::map<unsigned,std::uint64_t> status_codes_;
    std::map<std::string,std::uint64_t> masked_types_;
    std::uint64_t completed_{}, trace_sequence_{}, inspection_completed_{}, failed_{}, blocked_{};
    std::uint64_t masked_{}, redacted_{}, input_tokens_{}, output_tokens_{}, token_reports_{};
    std::uint64_t token_baseline_{}, token_sent_{}, token_impact_reports_{};
    std::uint64_t would_act_{}, would_masked_{}, would_redacted_{}, would_blocked_{}, would_flagged_{}, would_routed_{}, shadow_errors_{};
    struct LatencySample { Clock::time_point at; double ms; };
    std::deque<LatencySample> latency_;
    unsigned streams_{};
    bool joined_{};
    std::unique_ptr<boost::asio::thread_pool> pool_;
};

} // namespace camo
