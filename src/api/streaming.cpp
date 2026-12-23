// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "api/streaming.hpp"

#include <algorithm>
#include <stdexcept>
#include <utility>

namespace camo {

void ByteBudget::reserve(std::size_t bytes, std::string_view error) {
    if (bytes > limit_ - used_) throw std::length_error(std::string(error));
    used_ += bytes;
}

void ByteBudget::release(std::size_t bytes) noexcept {
    used_ -= std::min(used_, bytes);
}

ByteBudget::Lease ByteBudget::lease(std::size_t bytes, std::string_view error) {
    reserve(bytes, error);
    return Lease(*this, bytes);
}

void ByteBudget::Lease::release() noexcept {
    if (budget_) budget_->release(bytes_);
    budget_ = nullptr;
    bytes_ = 0;
}

ByteBudget::Lease& ByteBudget::Lease::operator=(Lease&& other) noexcept {
    if (this != &other) {
        release();
        budget_ = other.budget_;
        bytes_ = other.bytes_;
        other.budget_ = nullptr;
        other.bytes_ = 0;
    }
    return *this;
}

void ByteBudget::Lease::grow(ByteBudget& budget, std::size_t bytes, std::string_view error) {
    if (budget_ && budget_ != &budget) throw std::logic_error("Byte budget lease belongs to another budget");
    budget.reserve(bytes, error);
    if (!budget_) {
        budget_ = &budget;
        bytes_ = bytes;
    } else {
        bytes_ += bytes;
    }
}

SseFramer::SseFramer(std::size_t limit, Event event, Comment comment, Done done)
    : limit_(limit), event_(std::move(event)), comment_(std::move(comment)), done_(std::move(done)) {}

void SseFramer::reset() noexcept {
    line_.clear();
    data_.clear();
    event_line_.clear();
    skip_lf_ = false;
    first_line_ = true;
}

void SseFramer::feed(std::string_view bytes) {
    if (done_ && done_()) return;
    std::size_t pos = 0;
    while (pos < bytes.size()) {
        if (skip_lf_) {
            skip_lf_ = false;
            if (bytes[pos] == '\n') {
                ++pos;
                continue;
            }
        }
        const auto newline = bytes.find_first_of("\r\n", pos);
        const auto stop = newline == std::string_view::npos ? bytes.size() : newline;
        if (stop > pos) {
            const auto length = stop - pos;
            if (line_.size() + length > limit_) throw std::length_error("SSE line exceeds limit");
            line_.append(bytes.data() + pos, length);
            pos = stop;
        }
        if (newline == std::string_view::npos) return;
        const char delimiter = bytes[pos++];
        process_line();
        line_.clear();
        skip_lf_ = delimiter == '\r';
        if (done_ && done_()) return;
    }
}

void SseFramer::process_line() {
    std::string_view line = line_;
    if (first_line_) {
        first_line_ = false;
        if (line.starts_with("\xEF\xBB\xBF")) line.remove_prefix(3);
    }
    if (line.empty()) {
        if (!data_.empty() && event_) event_(event_line_, data_.substr(0, data_.size() - 1));
        event_line_.clear();
        data_.clear();
        return;
    }
    if (line.starts_with(':')) {
        if (comment_) comment_();
        return;
    }
    const auto colon = line.find(':');
    if (line.starts_with("event:")) {
        event_line_ = line;
        return;
    }
    if (line.substr(0, colon) != "data") return;
    auto value = colon == std::string_view::npos ? std::string_view{} : line.substr(colon + 1);
    if (value.starts_with(' ')) value.remove_prefix(1);
    if (data_.size() + value.size() + 1 > limit_)
        throw std::length_error("SSE event exceeds limit");
    data_.append(value);
    data_ += '\n';
}

} // namespace camo
