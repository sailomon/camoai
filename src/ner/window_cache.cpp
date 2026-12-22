// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "detail.hpp"

#ifdef CAMOAI_WITH_ONNX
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
    const auto charge = sizeof(Entry) + 2 * key.size() + tokens.capacity() * sizeof(WindowToken);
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
#endif
