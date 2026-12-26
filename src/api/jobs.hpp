// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#pragma once
#include "api/protocol.hpp"
#include <array>
#include <atomic>
#include <condition_variable>
#include <mutex>
#include <random>
#include <thread>

namespace camo {
class Jobs {
    using Clock = std::chrono::steady_clock;
    std::function<Clock::time_point()> now = Clock::now;
public:
    Jobs(Json options, std::function<Clock::time_point()> clock) : Jobs(std::move(options)) { now = std::move(clock); }
    struct Entry {
        std::string ticket, scope, upstream;
        bool sensitive = false;
        Clock::time_point expiry;
        Masking masking;
        std::mutex lock;
        std::atomic_bool busy{false};
        bool shadow = false;
        Entry(std::string id, std::string owner, Clock::time_point expires, const Masking& context)
            : ticket(std::move(id)),scope(std::move(owner)),expiry(expires),masking(context) {}
    };
    using Handle = std::shared_ptr<Entry>;
    explicit Jobs(Json options) {
        auto ttl = options.value("ttl_seconds",Json(900));
        auto cap = options.value("capacity",Json(32));
        for (auto k : {"enabled","ttl_seconds","capacity"}) options.erase(k);
        if (!options.empty() || !ttl.is_number_integer() || ttl < 1 || ttl > 86400 ||
            !cap.is_number_integer() || cap < 1 || cap > 1024) throw std::invalid_argument("Invalid jobs settings");
        retention = std::chrono::seconds(ttl.get<unsigned>());
        capacity = cap.get<unsigned>();
    }
    ~Jobs() {
        if (reaper.joinable()) {
            { std::lock_guard guard(mutex); reaper.request_stop(); }
            cv.notify_all(); reaper.join();
        }
    }
    Handle reserve(const std::string& scope, const Masking& masking, bool sensitive = false) {
        std::lock_guard guard(mutex);
        expire();
        if (entries.size() >= capacity) return {};
        ensure_reaper();
        std::array<unsigned,48> pool{};
        std::random_device rng;
        std::string id;
        for (unsigned attempt = 0; attempt < 8; ++attempt) {
            for (auto& v : pool) v = rng();
            id = "job_";
            for (unsigned i=0;i<48;++i) id += characters::lowercase_hex[pool[i] & 15];
            if (!entries.contains(id)) break;
            id.clear();
        }
        if (id.empty()) return {};
        auto job = std::make_shared<Entry>(id,scope,now()+retention,masking);
        job->sensitive = sensitive;
        entries.emplace(id,job);
        return job;
    }
    Handle lookup(const std::string& id,const std::string& scope) {
        std::lock_guard guard(mutex);
        expire();
        auto it = entries.find(id);
        if (it == entries.end() || it->second->scope != scope) return {};
        return it->second;
    }
    void remove(const Handle& entry) {
        std::lock_guard guard(mutex);
        entries.erase(entry->ticket);
    }
    void remove_if_no_upstream(const Handle& entry) {
        std::lock_guard entryGuard(entry->lock);
        if (!entry->upstream.empty()) return;
        std::lock_guard guard(mutex);
        entries.erase(entry->ticket);
    }
    bool claim(const Handle& entry) { return !entry->busy.exchange(true); }
    void release(const Handle& entry) { entry->busy.store(false); }
    // Shadow mode tracks upstream background jobs for audit/metrics only: no
    // capacity slot, no claim and no response ID rewrite. Entries are indexed
    // by the upstream response ID returned to the client.
    Handle make_shadow(const std::string& scope, const Masking& masking, bool sensitive = false) {
        std::lock_guard guard(mutex);
        expire();
        if (shadow_entries.size() >= shadow_capacity) return {};
        ensure_reaper();
        std::array<unsigned,48> pool{};
        std::random_device rng;
        std::string id;
        for (unsigned attempt = 0; attempt < 8; ++attempt) {
            for (auto& v : pool) v = rng();
            id = "shadow_";
            for (unsigned i=0;i<48;++i) id += characters::lowercase_hex[pool[i] & 15];
            if (!shadow_entries.contains(id)) break;
            id.clear();
        }
        if (id.empty()) return {};
        auto job = std::make_shared<Entry>(id,scope,now()+retention,masking);
        job->sensitive = sensitive;
        job->shadow = true;
        return job;
    }
    void track_shadow(Json& response, const Handle& entry) {
        const auto id = response.at("id").get<std::string>();
        const auto status = response.at("status").get<std::string>();
        if (id.empty() || id.size() > 256 ||
            id.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-") != id.npos)
            throw std::invalid_argument("Invalid response identifier");
        const bool terminal = status != "queued" && status != "in_progress";
        std::lock_guard entryGuard(entry->lock);
        std::lock_guard guard(mutex);
        expire();
        if (now() >= entry->expiry) return;
        if (!entry->upstream.empty() && entry->upstream != id)
            throw std::invalid_argument("Invalid response identifier");
        const auto existing = shadow_entries.find(id);
        if (existing != shadow_entries.end() && existing->second != entry)
            throw std::invalid_argument("Invalid response identifier");
        entry->upstream = id;
        if (terminal) {
            shadow_entries.erase(id);
            return;
        }
        if (existing == shadow_entries.end() && shadow_entries.size() >= shadow_capacity) return;
        ensure_reaper();
        shadow_entries[id] = entry;
    }
    Handle lookup_shadow(const std::string& id, const std::string& scope) {
        std::lock_guard guard(mutex);
        expire();
        auto it = shadow_entries.find(id);
        if (it == shadow_entries.end() || it->second->scope != scope) return {};
        return it->second;
    }
    bool protect(Json& response,const Handle& entry) {
        const auto id = response.at("id").get<std::string>();
        bool done = false;
        {
            std::lock_guard guard(entry->lock);
            if (id.empty() || id.size() > 256 || id.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-") != id.npos ||
                (!entry->upstream.empty() && id != entry->upstream) || now() >= entry->expiry)
                throw std::invalid_argument("Invalid response identifier");
            auto status = response.at("status").get<std::string>();
            response["id"] = entry->ticket;
            entry->upstream = id;
            done = status != "queued" && status != "in_progress";
        }
        if (done) { remove(entry); return false; }
        return true;
    }
private:
    static constexpr std::size_t shadow_capacity = 1024;
    void ensure_reaper() {
        if (!reaper.joinable()) reaper = std::jthread([this](std::stop_token stop){
            std::unique_lock lock(mutex);
            while (!stop.stop_requested()) {
                cv.wait_for(lock,std::chrono::seconds(1));
                expire();
            }
        });
    }
    void expire() {
        const auto instant = now();
        std::erase_if(entries,[instant](auto& p){return p.second->expiry <= instant;});
        std::erase_if(shadow_entries,[instant](auto& p){return p.second->expiry <= instant;});
    }
    std::mutex mutex;
    std::condition_variable cv;
    std::chrono::seconds retention{};
    unsigned capacity{};
    std::map<std::string,Handle> entries;
    std::map<std::string,Handle> shadow_entries;
    std::jthread reaper;
};
}
