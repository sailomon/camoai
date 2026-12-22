// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <array>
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
        std::vector<std::uint32_t> ids;
        std::uint32_t link = 0;
        std::uint32_t output = 0;
    };
    std::vector<Node> nodes_;
    std::vector<std::pair<unsigned char, std::uint32_t>> edges_;
    std::vector<std::uint32_t> edge_offsets_;
    std::array<std::uint32_t, 256> root_next_{};
    std::vector<std::uint32_t> dfa_;

    std::uint32_t child(std::uint32_t node, unsigned char byte) const {
        for (const auto& [value, next] : nodes_[node].next)
            if (value == byte) return next;
        return 0;
    }

    std::uint32_t flat_child(std::uint32_t node, unsigned char byte) const {
        const auto end = edge_offsets_[node + 1];
        for (auto index = edge_offsets_[node]; index < end; ++index) {
            const auto& edge = edges_[index];
            if (edge.first == byte) return edge.second;
        }
        return 0;
    }

public:
    explicit LiteralMatcher(const std::vector<std::string>& patterns, bool dense = false) {
        nodes_.emplace_back();
        for (std::size_t pattern_id = 0; pattern_id < patterns.size(); ++pattern_id) {
            const auto& pattern = patterns[pattern_id];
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
            nodes_[node].ids.push_back(static_cast<std::uint32_t>(pattern_id));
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
        edge_offsets_.resize(nodes_.size() + 1);
        for (std::size_t node = 0; node < nodes_.size(); ++node) {
            edge_offsets_[node] = static_cast<std::uint32_t>(edges_.size());
            for (const auto& edge : nodes_[node].next) edges_.push_back(edge);
            std::vector<std::pair<unsigned char, std::uint32_t>>().swap(nodes_[node].next);
        }
        edge_offsets_.back() = static_cast<std::uint32_t>(edges_.size());
        for (auto index = edge_offsets_[0]; index < edge_offsets_[1]; ++index)
            root_next_[edges_[index].first] = edges_[index].second;
        if (dense && !nodes_.empty() && nodes_.size() <= 2048) {
            dfa_.assign(nodes_.size() * 256, 0);
            for (std::size_t byte = 0; byte < 256; ++byte)
                dfa_[byte] = root_next_[byte];
            for (const auto node : queue) {
                const auto link = nodes_[node].link;
                for (std::size_t byte = 0; byte < 256; ++byte) {
                    const auto direct = flat_child(node, static_cast<unsigned char>(byte));
                    dfa_[node * 256 + byte] = direct ? direct : dfa_[link * 256 + byte];
                }
            }
        }
    }

    template<class Report>
    void scan_ids(std::string_view text, Report&& report) const {
        if (!dfa_.empty()) {
            std::uint32_t node = 0;
            for (std::size_t i = 0; i < text.size(); ++i) {
                node = dfa_[node * 256 + static_cast<unsigned char>(text[i])];
                for (auto current = node; current; current = nodes_[current].output) {
                    const auto& lengths = nodes_[current].lengths;
                    const auto& ids = nodes_[current].ids;
                    for (std::size_t k = 0; k < lengths.size(); ++k) {
                        const auto end = i + 1;
                        report(end - lengths[k], end, ids[k]);
                    }
                }
            }
            return;
        }
        std::uint32_t node = 0;
        for (std::size_t i = 0; i < text.size(); ++i) {
            const auto byte = static_cast<unsigned char>(text[i]);
            while (node && !flat_child(node, byte)) node = nodes_[node].link;
            node = node ? flat_child(node, byte) : root_next_[byte];
            for (auto current = node; current; current = nodes_[current].output) {
                const auto& lengths = nodes_[current].lengths;
                const auto& ids = nodes_[current].ids;
                for (std::size_t k = 0; k < lengths.size(); ++k) {
                    const auto end = i + 1;
                    report(end - lengths[k], end, ids[k]);
                }
            }
        }
    }

    template<class Report>
    void scan(std::string_view text, Report&& report) const {
        scan_ids(text, [&](std::size_t start, std::size_t end, std::uint32_t) {
            report(start, end);
        });
    }
};

struct SecretSet {
    std::vector<std::string> values;
    std::shared_ptr<const LiteralMatcher> matcher;
    std::size_t size() const { return values.size(); }
};

} // namespace camo
