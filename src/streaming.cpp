#include "streaming.hpp"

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
    event_name_.clear();
    skip_lf_ = false;
    first_line_ = true;
}

void SseFramer::feed(std::string_view bytes) {
    for (const char byte : bytes) {
        if (done_ && done_()) return;
        if (skip_lf_) {
            skip_lf_ = false;
            if (byte == '\n') continue;
        }
        if (byte == '\n' || byte == '\r') {
            process_line();
            line_.clear();
            skip_lf_ = byte == '\r';
        } else {
            if (line_.size() == limit_) throw std::length_error("SSE line exceeds limit");
            line_ += byte;
        }
    }
}

void SseFramer::process_line() {
    std::string_view line = line_;
    if (first_line_) {
        first_line_ = false;
        if (line.starts_with("\xEF\xBB\xBF")) line.remove_prefix(3);
    }
    if (line.empty()) {
        if (!data_.empty() && event_) event_(event_name_, data_.substr(0, data_.size() - 1));
        event_name_.clear();
        data_.clear();
        return;
    }
    if (line.starts_with(':')) {
        if (comment_) comment_();
        return;
    }
    const auto colon = line.find(':');
    if (line.starts_with("event:")) {
        event_name_ = line;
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
