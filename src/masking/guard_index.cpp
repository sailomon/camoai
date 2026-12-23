// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "internal.hpp"

#include "masking/masking.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace camo {

struct GuardIndex::Impl {
    struct Clause {
        std::vector<std::size_t> literals;
        std::function<bool(std::string_view, std::string_view)> predicate;
    };
    struct Slot {
        std::size_t clause_begin = 0;
        std::size_t clause_end = 0;
    };
    std::vector<std::string> literals;
    std::shared_ptr<const LiteralMatcher> matcher;
    std::vector<Clause> clauses;
    std::vector<Slot> slots;

    explicit Impl(const Patterns& patterns) {
        slots.resize(patterns.size());
        std::unordered_map<std::string, std::size_t> literal_ids;
        std::vector<std::string> unique_literals;
        for (std::size_t index = 0; index < patterns.size(); ++index) {
            slots[index].clause_begin = clauses.size();
            if (patterns[index].guard) {
                for (const auto& source : patterns[index].guard->clauses) {
                    Clause clause;
                    clause.predicate = source.predicate;
                    for (const auto& literal : source.literals) {
                        auto inserted = literal_ids.emplace(literal, unique_literals.size());
                        if (inserted.second) unique_literals.push_back(literal);
                        clause.literals.push_back(inserted.first->second);
                    }
                    clauses.push_back(std::move(clause));
                }
            }
            slots[index].clause_end = clauses.size();
        }
        literals = std::move(unique_literals);
        if (!literals.empty())
            matcher = std::make_shared<LiteralMatcher>(literals, true);
    }
};

GuardIndex::GuardIndex(const Patterns& patterns)
    : impl_(std::make_shared<Impl>(patterns)) {}

GuardIndex::~GuardIndex() = default;

std::vector<unsigned char> GuardIndex::evaluate(std::string_view text,
                                                std::string_view lowered) const {
    std::vector<unsigned char> pass(impl_->slots.size(), 1);
    std::vector<unsigned char> hits(impl_->literals.size(), 0);
    if (impl_->matcher) {
        impl_->matcher->scan_ids(lowered, [&](std::size_t, std::size_t, std::uint32_t id) {
            if (id < hits.size()) hits[id] = 1;
        });
    }
    for (std::size_t index = 0; index < impl_->slots.size(); ++index) {
        const auto& slot = impl_->slots[index];
        if (slot.clause_begin == slot.clause_end) continue;
        bool matched = false;
        for (auto clause_index = slot.clause_begin; clause_index < slot.clause_end; ++clause_index) {
            const auto& clause = impl_->clauses[clause_index];
            bool literals_ok = clause.literals.empty();
            if (!literals_ok) {
                for (const auto id : clause.literals)
                    if (hits[id]) { literals_ok = true; break; }
            }
            if (!literals_ok) continue;
            if (clause.predicate && !clause.predicate(text, lowered)) continue;
            matched = true;
            break;
        }
        pass[index] = matched ? 1 : 0;
    }
    return pass;
}

} // namespace camo
