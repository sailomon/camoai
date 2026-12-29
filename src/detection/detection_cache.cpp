// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "detection/detection_cache.hpp"
#include "core/constants.hpp"

#include <cstring>
#include <future>
#include <list>
#include <map>
#include <mutex>
#include "core/json.hpp"
#include <random>
#include <sstream>

namespace camo {

struct DetectionCache::Shard {
    struct Entry {
        PseudonymKey key;
        Clock::time_point expires;
        Detections spans;
        std::size_t charge;
    };
    using List = std::list<Entry>;
    std::mutex mutex;
    List lru;
    struct Flight {
        std::shared_ptr<std::promise<Detections>> producer;
        std::shared_future<Detections> future;
    };
    std::map<PseudonymKey, List::iterator> index;
    std::map<PseudonymKey, Flight> flights;
    std::size_t bytes = 0;
    std::size_t byte_limit;
    std::size_t entry_limit;

    void erase(List::iterator entry) {
        bytes -= entry->charge;
        index.erase(entry->key);
        lru.erase(entry);
    }
};

DetectionCache::~DetectionCache() = default;

DetectionCache::DetectionCache(const camo::Json& options, std::function<Clock::time_point()> now,
                               std::function<void()> on_wait)
    : now_(std::move(now)), on_wait_(std::move(on_wait)) {
    if (!options.is_object()) throw std::invalid_argument("Expected a cache object");
    auto settings = options;
    auto number = [&](const char* name, unsigned fallback, unsigned maximum, unsigned minimum = 1) {
        if (!settings.contains(name)) return fallback;
        const auto& value = settings.at(name);
        if (!value.is_number_integer() || value < minimum || value > maximum) {
            throw std::invalid_argument(std::string("Invalid cache.") + name);
        }
        auto result = value.get<unsigned>();
        settings.erase(name);
        return result;
    };
    auto flag = [](camo::Json& object, const char* name) {
        const auto result = object.value(name, true);
        object.erase(name);
        return result;
    };
    const bool enabled = flag(settings, "enabled");
    negative_ = flag(settings, "negative_caching");
    single_flight_ = flag(settings, "single_flight");
    auto detectors = settings.value("detectors", camo::Json::object());
    settings.erase("detectors");
    regex_ = flag(detectors, "regex");
    ner_ = flag(detectors, "ner");
    const auto memory_mb = number("max_memory_mb", defaults::cache_memory_mb, limits::max_cache_memory_mb);
    const auto budget = std::size_t(memory_mb) * mebibyte;
    const auto entries = number("max_entries", defaults::cache_entries, limits::max_cache_entries);
    const auto count = std::min(number("shards", defaults::cache_shards, limits::max_cache_shards), entries);
    ttl_ = std::chrono::seconds(number("ttl_seconds", defaults::cache_ttl_seconds, limits::max_cache_ttl_seconds));
    min_bytes_ = number("min_fragment_bytes", defaults::min_fragment_bytes, limits::max_payload_bytes, 0);
    const auto strategy = settings.value("strategy", "lru");
    settings.erase("strategy");
    if (strategy != "lru" || !settings.empty() || !detectors.empty()) {
        throw std::invalid_argument("Unknown cache setting or strategy");
    }
    if (!enabled || (!regex_ && !ner_)) return;
    std::random_device random;
    for (auto& byte : regex_key_) byte = static_cast<unsigned char>(random());
    ner_key_ = keyed_digest(regex_key_, "CamoAI/NER");
    for (unsigned i = 0; i < count; ++i) {
        auto shard = std::make_unique<Shard>();
        shard->entry_limit = entries / count + (i < entries % count);
        shard->byte_limit = budget / count;
        shards_.push_back(std::move(shard));
    }
}

Detections DetectionCache::detect(std::string_view text, bool ner, const Compute& compute,
                                  DetectionCounts* counts, bool bypass_minimum) {
    if (stopping_.load() || shards_.empty() || (!bypass_minimum && text.size() < min_bytes_) ||
        !(ner ? ner_ : regex_)) return compute();
    const auto key = keyed_digest(ner ? ner_key_ : regex_key_, text);
    std::size_t hash;
    std::memcpy(&hash, key.data(), sizeof hash);
    auto& shard = *shards_[hash % shards_.size()];
    std::unique_lock lock(shard.mutex);
    if (stopping_.load()) {
        lock.unlock();
        return compute();
    }
    if (auto found = shard.index.find(key); found != shard.index.end()) {
        auto entry = found->second;
        if (entry->expires > now()) {
            ++hits_;
            if (counts) ++counts->hits;
            shard.lru.splice(shard.lru.begin(), shard.lru, entry);
            return entry->spans;
        }
        shard.erase(entry);
        ++evictions_;
    }

    std::shared_ptr<std::promise<Detections>> producer;
    if (single_flight_) {
        if (auto found = shard.flights.find(key); found != shard.flights.end()) {
            auto result = found->second.future;
            ++waits_;
            if (counts) ++counts->waits;
            lock.unlock();
            if (on_wait_) on_wait_();
            return result.get();
        }
        auto promise = std::make_shared<std::promise<Detections>>();
        auto future = promise->get_future().share();
        shard.flights.emplace(key, Shard::Flight{promise, future});
        producer = std::move(promise);
    }
    ++misses_;
    if (counts) ++counts->misses;
    lock.unlock();

    try {
        auto spans = compute();
        // Charge both list and tree nodes, including space for links and allocator metadata.
        constexpr auto overhead = sizeof(Shard::Entry) + sizeof(decltype(shard.index)::value_type) +
                                  12 * sizeof(void*);
        const auto charge = overhead + spans.size() * sizeof(Detection);
        lock.lock();
        if (!stopping_.load() && (negative_ || !spans.empty()) && charge <= shard.byte_limit && !shard.index.contains(key)) {
            while (shard.index.size() >= shard.entry_limit || shard.bytes + charge > shard.byte_limit) {
                shard.erase(std::prev(shard.lru.end()));
                ++evictions_;
            }
            shard.lru.push_front({key, now() + ttl_, spans, charge});
            try {
                shard.index.emplace(key, shard.lru.begin());
            } catch (...) {
                shard.lru.pop_front();
                throw;
            }
            shard.bytes += charge;
        }
        if (producer) {
            if (auto flight = shard.flights.find(key);
                flight != shard.flights.end() && flight->second.producer == producer) {
                producer->set_value(spans);
                shard.flights.erase(flight);
            }
        }
        return spans;
    } catch (...) {
        if (producer) {
            if (!lock.owns_lock()) lock.lock();
            if (auto flight = shard.flights.find(key);
                flight != shard.flights.end() && flight->second.producer == producer) {
                producer->set_exception(std::current_exception());
                shard.flights.erase(flight);
            }
        }
        throw;
    }
}

void DetectionCache::shutdown() {
    stopping_.store(true);
    const auto error = std::make_exception_ptr(std::runtime_error("Detection cache shut down"));
    for (const auto& shard : shards_) {
        std::lock_guard lock(shard->mutex);
        for (const auto& entry : shard->flights)
            entry.second.producer->set_exception(error);
        shard->flights.clear();
    }
}

std::string DetectionCache::metrics() const {
    std::size_t entries = 0;
    std::size_t bytes = 0;
    for (const auto& shard : shards_) {
        std::lock_guard lock(shard->mutex);
        entries += shard->index.size();
        bytes += shard->bytes;
    }
    const auto hits = hits_.load();
    const auto total = hits + misses_.load();
    std::ostringstream result;
    result << "camoai_cache_hits_total " << hits << '\n'
           << "camoai_cache_misses_total " << total - hits << '\n'
           << "camoai_cache_hit_ratio " << (total ? double(hits) / total : 0) << '\n'
           << "camoai_cache_entries " << entries << '\n'
           << "camoai_cache_memory_bytes " << bytes << '\n'
           << "camoai_cache_evictions_total " << evictions_ << '\n'
           << "camoai_cache_singleflight_waits_total " << waits_ << '\n';
    return result.str();
}

} // namespace camo
