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

struct RequestEvent {
    Clock::time_point start = Clock::now();
    const Provider* provider = nullptr;
    DetectionCounts counts;
    unsigned status = 0;
    bool blocked = false;
    bool websocket = false;
    bool ingress = false;
    std::string application;
    std::string project;
    std::string gateway_credential; // Keyed fingerprint from ingress, never the raw name or token.
    std::size_t app_rules = 0;
    std::string_view error_code;
    double processing_ms = 0;
    double upstream_ms = 0;
};

struct EventQuery {
    bool audit = false;
    bool stream = false;
    unsigned limit = defaults::event_page;
    std::uint64_t since = 0;
    std::map<std::string, std::string> filters;
    explicit EventQuery(std::string_view target);
};

struct EventPage {
    std::vector<std::shared_ptr<const Json>> events;
    std::uint64_t cursor = 0;
    bool gap = false;
};

class Management {
public:
    explicit Management(const ManagementSettings& settings);
    ~Management() { join_streams(); }
    bool authorized(std::string_view header) const;
    void record(const RequestEvent& event);
    Json stats(unsigned active);
    std::string error_metrics();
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
        std::string application, provider, request_id, error_code, decision, level, component;
    };
    struct History {
        std::deque<Entry> entries;
        std::deque<Dropped> dropped_entries;
        std::uint64_t dropped = 0;
        std::uint64_t dropped_timestamp = 0;
        bool dropped_overflow = false;
    };
    static Dropped summarize(const Json& data);
    static bool matches_query(const Dropped& dropped, const EventQuery& query);
    void expire(Clock::time_point now);
    ManagementSettings settings_;
    std::mutex mutex_;
    std::condition_variable changed_;
    History logs_, audit_;
    std::map<std::string,std::uint64_t> errors_;
    std::uint64_t completed_{}, failed_{}, blocked_{};
    unsigned streams_{};
    bool joined_{};
    std::unique_ptr<boost::asio::thread_pool> pool_;
};

} // namespace camo
