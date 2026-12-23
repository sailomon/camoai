// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include "app/config.hpp"
#include "core/errors.hpp"

#include <algorithm>
#include <chrono>
#include <expected>
#include <memory>
#include <mutex>
#include <ranges>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace camo {

using Clock = std::chrono::steady_clock;

class GatewayAuth;

class GatewayLease {
public:
    GatewayLease() = default;
    GatewayLease(const GatewayLease&) = delete;
    GatewayLease& operator=(const GatewayLease&) = delete;
    GatewayLease(GatewayLease&& other) noexcept { swap(other); }
    GatewayLease& operator=(GatewayLease&& other) noexcept {
        if (this != &other) {
            reset();
            swap(other);
        }
        return *this;
    }
    ~GatewayLease() { reset(); }

    void reset();
    const std::string& credential() const { return name_; }

private:
    friend class GatewayAuth;
    GatewayLease(std::shared_ptr<GatewayAuth> auth, std::string name, bool slot)
        : auth_(std::move(auth)), name_(std::move(name)), slot_(slot) {}
    void swap(GatewayLease& other) noexcept {
        std::swap(auth_, other.auth_);
        std::swap(name_, other.name_);
        std::swap(slot_, other.slot_);
    }
    std::shared_ptr<GatewayAuth> auth_;
    std::string name_;
    bool slot_ = false;
};

class GatewayAuth : public std::enable_shared_from_this<GatewayAuth> {
public:
    explicit GatewayAuth(const GatewaySettings& settings) {
        for (const auto& [name, credential] : settings.credentials) {
            credentials_.emplace(name, credential);
            auto& state = states_[name];
            state.tokens = credential.requests_per_minute;
            state.updated = Clock::now();
        }
    }

    std::expected<GatewayLease, RequestError> admit(std::string_view token, std::string_view project,
                                                    std::string_view application) {
        std::lock_guard lock(mutex_);
        const std::string* matched = nullptr;
        for (const auto& [name, credential] : credentials_) {
            if (matches(token, credential.api_key) ||
                (!credential.previous_api_key.empty() && matches(token, credential.previous_api_key))) {
                matched = &name;
            }
        }
        if (!matched) return std::unexpected(errors::unauthorized);
        const auto& credential = credentials_.at(*matched);
        if (!credential.projects.empty() &&
            (project.empty() || std::ranges::find(credential.projects, project) == credential.projects.end()))
            return std::unexpected(errors::gateway_scope_denied);
        if (!credential.applications.empty() &&
            (application.empty() || std::ranges::find(credential.applications, application) == credential.applications.end()))
            return std::unexpected(errors::gateway_scope_denied);
        auto& state = states_.at(*matched);
        bool slot = false;
        if (credential.max_concurrent_requests) {
            if (state.active >= credential.max_concurrent_requests)
                return std::unexpected(errors::overloaded);
            ++state.active;
            slot = true;
        }
        if (credential.requests_per_minute) {
            const auto now = Clock::now();
            const auto elapsed = std::chrono::duration<double>(now - state.updated).count();
            state.tokens = std::min<double>(credential.requests_per_minute,
                                            state.tokens + elapsed * credential.requests_per_minute / 60.0);
            state.updated = now;
            if (state.tokens < 1.0) {
                if (slot) --state.active;
                return std::unexpected(errors::rate_limited);
            }
            state.tokens -= 1.0;
        }
        return GatewayLease(shared_from_this(), *matched, slot);
    }

    void release(const std::string& name, bool slot) {
        if (!slot) return;
        std::lock_guard lock(mutex_);
        if (auto found = states_.find(name); found != states_.end() && found->second.active)
            --found->second.active;
    }

private:
    struct State {
        double tokens = 0;
        Clock::time_point updated;
        unsigned active = 0;
    };

    static bool matches(std::string_view token, const std::string& key) {
        if (token.size() != key.size()) return false;
        unsigned char difference = 0;
        for (std::size_t i = 0; i < token.size(); ++i)
            difference |= static_cast<unsigned char>(token[i]) ^ static_cast<unsigned char>(key[i]);
        return difference == 0;
    }

    std::mutex mutex_;
    std::unordered_map<std::string, GatewayCredential> credentials_;
    std::unordered_map<std::string, State> states_;
};

inline void GatewayLease::reset() {
    if (auth_) {
        auth_->release(name_, slot_);
        auth_.reset();
        name_.clear();
        slot_ = false;
    }
}

} // namespace camo
