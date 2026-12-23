// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <cstddef>
#include <functional>
#include <string>
#include <string_view>

namespace camo {

// Shared bounded byte accounting for streamed tool names and arguments.
// Leases release their reservation on destruction; moving transfers ownership.
class ByteBudget {
public:
    class Lease {
        ByteBudget* budget_ = nullptr;
        std::size_t bytes_ = 0;
        friend class ByteBudget;
        Lease(ByteBudget& budget, std::size_t bytes) : budget_(&budget), bytes_(bytes) {}
    public:
        Lease() = default;
        Lease(const Lease&) = delete;
        Lease& operator=(const Lease&) = delete;
        Lease(Lease&& other) noexcept : budget_(other.budget_), bytes_(other.bytes_) {
            other.budget_ = nullptr;
            other.bytes_ = 0;
        }
        Lease& operator=(Lease&& other) noexcept;
        ~Lease() { release(); }
        void release() noexcept;
        void grow(ByteBudget& budget, std::size_t bytes, std::string_view error);
        std::size_t bytes() const { return bytes_; }
    };

    explicit ByteBudget(std::size_t limit = 0) : limit_(limit) {}
    void reserve(std::size_t bytes, std::string_view error);
    void release(std::size_t bytes) noexcept;
    Lease lease(std::size_t bytes, std::string_view error);
    std::size_t used() const { return used_; }
private:
    std::size_t limit_;
    std::size_t used_ = 0;
};

// Splits arbitrary byte chunks into SSE events. Event data is joined with
// newlines and passed without the trailing newline.
class SseFramer {
public:
    // event_line is the raw "event:" field line, for example "event: message".
    using Event = std::function<void(std::string_view event_line, std::string_view data)>;
    using Comment = std::function<void()>;
    using Done = std::function<bool()>;
    SseFramer(std::size_t limit, Event event, Comment comment, Done done);
    void feed(std::string_view bytes);
    void reset() noexcept;
private:
    void process_line();
    std::size_t limit_;
    Event event_;
    Comment comment_;
    Done done_;
    std::string line_;
    std::string data_;
    std::string event_line_;
    bool skip_lf_ = false;
    bool first_line_ = true;
};

} // namespace camo
