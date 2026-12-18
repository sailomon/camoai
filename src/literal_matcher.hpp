#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace camo {

class LiteralMatcher {
    struct Node {
        std::vector<std::pair<unsigned char, std::uint32_t>> next;
        std::vector<std::uint32_t> lengths;
        std::uint32_t link = 0;
        std::uint32_t output = 0;
    };
    std::vector<Node> nodes_;

    std::uint32_t child(std::uint32_t node, unsigned char byte) const {
        for (const auto& [value, next] : nodes_[node].next)
            if (value == byte) return next;
        return 0;
    }

public:
    explicit LiteralMatcher(const std::vector<std::string>& patterns) {
        nodes_.emplace_back();
        for (const auto& pattern : patterns) {
            if (pattern.empty()) continue;
            std::uint32_t node = 0;
            for (unsigned char byte : pattern) {
                auto next = child(node, byte);
                if (!next) {
                    next = static_cast<std::uint32_t>(nodes_.size());
                    nodes_[node].next.emplace_back(byte, next);
                    nodes_.emplace_back();
                }
                node = next;
            }
            nodes_[node].lengths.push_back(static_cast<std::uint32_t>(pattern.size()));
        }
        std::vector<std::uint32_t> queue;
        queue.reserve(nodes_.size());
        for (const auto& [byte, next] : nodes_[0].next) {
            (void)byte;
            nodes_[next].link = 0;
            queue.push_back(next);
        }
        for (std::size_t head = 0; head < queue.size(); ++head) {
            const auto node = queue[head];
            for (const auto& [byte, next] : nodes_[node].next) {
                auto link = nodes_[node].link;
                while (link && !child(link, byte)) link = nodes_[link].link;
                const auto fallback = child(link, byte);
                nodes_[next].link = fallback == next ? 0 : fallback;
                const auto linked = nodes_[next].link;
                nodes_[next].output = !nodes_[linked].lengths.empty()
                    ? linked : nodes_[linked].output;
                queue.push_back(next);
            }
        }
    }

    template<class Report>
    void scan(std::string_view text, Report&& report) const {
        std::uint32_t node = 0;
        for (std::size_t i = 0; i < text.size(); ++i) {
            const auto byte = static_cast<unsigned char>(text[i]);
            while (node && !child(node, byte)) node = nodes_[node].link;
            node = child(node, byte);
            for (auto current = node; current; current = nodes_[current].output) {
                for (auto length : nodes_[current].lengths) {
                    const auto end = i + 1;
                    report(end - length, end);
                }
            }
        }
    }
};

struct SecretSet {
    std::vector<std::string> values;
    std::shared_ptr<const LiteralMatcher> matcher;
    std::size_t size() const { return values.size(); }
};

} // namespace camo
