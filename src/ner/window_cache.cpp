// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "detail.hpp"

namespace camo::detail {

bool WindowCache::find(const std::string& key, std::vector<WindowToken>& tokens) const {
    std::lock_guard lock(mutex_);
    auto found = index_.find(key);
    if (found == index_.end()) return false;
    entries_.splice(entries_.begin(), entries_, found->second);
    tokens = found->second->tokens;
    return true;
}

void WindowCache::store(std::string key, std::vector<WindowToken> tokens) const {
    // Account for the list node, the unordered_map node, both allocated key
    // strings (entry and index), and the token buffer.
    const auto key_bytes = key.capacity() + key.size() + 2;
    const auto fixed_overhead = sizeof(Entry) + 2 * sizeof(void*) +
        sizeof(std::string) + 4 * sizeof(void*);
    if (max_entries == 0) return;
    const auto charge = fixed_overhead + key_bytes + tokens.capacity() * sizeof(WindowToken);
    if (charge > max_bytes) return;
    std::lock_guard lock(mutex_);
    if (index_.contains(key)) return;
    while (!entries_.empty() && (entries_.size() >= max_entries || bytes_ + charge > max_bytes)) {
        bytes_ -= entries_.back().charge;
        index_.erase(entries_.back().key);
        entries_.pop_back();
    }
    entries_.push_front(Entry{std::move(key), std::move(tokens), charge});
    index_.emplace(entries_.front().key, entries_.begin());
    bytes_ += charge;
}

} // namespace camo::detail
