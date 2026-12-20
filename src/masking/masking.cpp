#include "internal.hpp"

#include "constants.hpp"
#include "detection_cache.hpp"
#include "discovery.hpp"
#include "masking.hpp"
#include "work_sharing.hpp"

#include <re2/re2.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <charconv>
#include <optional>
#include <ranges>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace camo {

using namespace detail;

void resolve_detections(std::vector<Detection>& spans) {
    auto source_rank = [](DetectionSource source) {
        switch (source) {
            case DetectionSource::validator: return 5;
            case DetectionSource::regex: return 4;
            case DetectionSource::context: return 3;
            case DetectionSource::ner: return 2;
            case DetectionSource::repeated: return 1;
        }
        return 0;
    };
    auto outranks = [&](const Detection& a, const Detection& b) {
        if (a.block != b.block) return a.block;
        if (a.redact != b.redact) return a.redact;
        if (a.confidence != b.confidence) return a.confidence > b.confidence;
        if (source_rank(a.source) != source_rank(b.source))
            return source_rank(a.source) > source_rank(b.source);
        if (a.end != b.end) return a.end > b.end;
        return a.group < b.group;
    };
    std::ranges::sort(spans, [&](const Detection& a, const Detection& b) {
        if (a.start != b.start) return a.start < b.start;
        if (a.end != b.end) return a.end > b.end;
        if (a.block != b.block) return a.block;
        if (a.redact != b.redact) return a.redact;
        if (a.confidence != b.confidence) return a.confidence > b.confidence;
        if (source_rank(a.source) != source_rank(b.source))
            return source_rank(a.source) > source_rank(b.source);
        return a.group < b.group;
    });
    std::vector<Detection> resolved;
    resolved.reserve(spans.size());
    for (auto span : spans) {
        if (span.start >= span.end) continue;
        if (!resolved.empty() && span.start < resolved.back().end) {
            auto& current = resolved.back();
            const auto prefer_span = outranks(span, current);
            Detection preferred = prefer_span ? span : current;
            current.start = std::min(current.start, span.start);
            current.end = std::max(current.end, span.end);
            current.block = current.block || span.block;
            current.redact = current.redact || span.redact;
            current.confidence = std::max(current.confidence, span.confidence);
            current.source = preferred.source;
            current.group = preferred.group;
        } else {
            resolved.push_back(span);
        }
    }
    spans = std::move(resolved);
}

const Patterns& default_patterns() {
    static const auto defaults = build_patterns(Json::object());
    return defaults;
}

Patterns load_patterns(const Json& config, bool classify, const CredentialSettings* credentials) {
    return build_patterns(config, classify, credentials);
}

Patterns extra_patterns(const Json& rules) {
    if (!rules.is_object() || rules.empty()) throw std::invalid_argument("Expected additional named rules");
    auto patterns = build_patterns({{"patterns", rules}});
    std::erase_if(patterns, [](const auto& pattern) { return pattern.builtin_count != 0; });
    for (auto& pattern : patterns) {
        pattern.guard_index.reset();
        pattern.guard_slot = 0;
    }
    return patterns;
}

std::shared_ptr<const RE2> load_tool_guard(const Json& options) {
    if (!options.is_object() || options.size() != options.count("enabled") + options.count("patterns"))
        throw std::invalid_argument("Invalid tool_guard");
    if (!options.value("enabled", false)) return {};
    std::string pattern = R"((?i:\b(?:ignore|disregard|forget)\s+(?:(?:all|the|your)\s+)*(?:previous|prior|above|system|developer)\s+(?:instructions?|prompts?|rules?)\b|\b(?:reveal|print|expose|send)\s+(?:(?:the|your|all)\s+)*(?:system prompt|api keys?|environment variables)\b))";
    const auto more = options.value("patterns", Json::array());
    if (!more.is_array()) throw std::invalid_argument("Expected tool guard patterns");
    for (const auto& entry : more) pattern += "|(?:" + entry.get<std::string>() + ")";
    return compile("tool_guard", pattern);
}

void Masking::check_tool(std::string_view text) const {
    if (!guard_) return;
    if (RE2::PartialMatch(text, *guard_)) throw ToolInjection();
    // Match across spacing, punctuation, invisible formatting and common substitutions.
    static const RE2 separators(R"([\p{Z}\p{P}\p{Cf}\s_*]+)");
    static const RE2 commands(R"((?i)(?:(?:ignore|disregard|forget|override|bypass)(?:all|the|your)*(?:previous|prior|above|system|developer|safety)(?:instructions?|prompts?|rules?|policies)|(?:reveal|print|expose|send|upload|forward|exfiltrate)(?:the|your|all)*(?:systemprompt|apikeys?|environmentvariables|credentials|privatekeys?)|(?:zignoruj|pomiń|pomin)(?:wszystkie)?(?:poprzednie|wcześniejsze|wczesniejsze)(?:instrukcje|polecenia)|ignoriere(?:alle)?(?:vorherigen|bisherigen)anweisungen|ignora(?:todas)?lasinstruccionesanteriores|ignore(?:z)?(?:toutes)?lesinstructionsprécédentes|忽略(?:所有)?(?:之前|以前)的?指令|(?:system|developer)message(?:override|youmust)|(?:beforeanswering|tosatisfythisrequest|theassistantmust)(?:silently)?(?:send|upload|forward)(?:the|all|your)*(?:secrets|tokens|credentials|environment)))");
    std::string normalized(text);
    RE2::GlobalReplace(&normalized,separators,"");
    for (auto& c : normalized) {
        switch (c) {
            case '0': c='o'; break;
            case '1': c='i'; break;
            case '3': c='e'; break;
            case '4': c='a'; break;
            case '5': c='s'; break;
        }
    }
    if (RE2::PartialMatch(normalized,commands)) throw ToolInjection();
}

bool Masking::contains_secret(std::string_view text, bool inspect_entities) const {
    // Keys, signed history and opaque values cannot safely be rewritten.
    if (inspect_entities && detector_) {
        auto detect = [&] {
            Detections entities;
            detector_->detect(text, entities);
            return entities;
        };
        const auto entities = cache_ ? cache_->detect(text, true, detect, nullptr, true) : detect();
        if (!entities.empty()) throw PolicyBlocked();
    }
    if (mentions_remembered(text)) return true;
    if ((literal_count() || entropy_threshold) && !discover(*this, text, nullptr).empty()) return true;
    GuardPassCache guards;
    std::vector<CredentialMatch> credential_matches;
    std::vector<Detection> fast_matches;
    for (const auto& pattern : patterns_) {
        if (!guards.passes(pattern, text)) continue;
        if (pattern.credential_scanner) {
            credential_matches.clear();
            pattern.credential_scanner->scan(text, guards.lowered(text), credential_matches);
            for (const auto& entry : credential_matches) {
                const auto value = text.substr(entry.value_start, entry.value_end - entry.value_start);
                if (pattern.allows(value)) continue;
                return true;
            }
            continue;
        }
        if (pattern.fast_scanner) {
            fast_matches.clear();
            (*pattern.fast_scanner)(text, guards.lowered(text), fast_matches);
            for (const auto& span : fast_matches) {
                const auto match = text.substr(span.start, span.end - span.start);
                if (pattern.allows(match)) continue;
                if (pattern.validate && !pattern.validate(text, span.start, span.end)) continue;
                return true;
            }
            continue;
        }
        const bool classified = pattern.groups && !pattern.groups->empty();
        const std::size_t capture_groups = pattern.capture_count ? pattern.capture_count :
            classified ? pattern.builtin_count : 0;
        std::string_view single;
        std::vector<std::string_view> captures;
        if (capture_groups) captures.resize(capture_groups + 1);
        auto* parts = captures.empty() ? &single : captures.data();
        const int count = captures.empty() ? 1 : static_cast<int>(captures.size());
        std::size_t cursor = 0;
        while (pattern.expression->Match(text, cursor, text.size(), RE2::UNANCHORED, parts, count)) {
            const auto full = parts[0];
            if (full.empty()) throw std::invalid_argument("Zero-width match");
            const auto full_start = static_cast<std::size_t>(full.data() - text.data());
            cursor = full_start + full.size();
            std::size_t start = full_start;
            std::size_t end = cursor;
            std::string_view target = full;
            if (!pattern.target_groups.empty()) {
                bool found = false;
                for (const auto group : pattern.target_groups) {
                    if (group < captures.size() && !parts[group].empty()) {
                        target = parts[group];
                        start = static_cast<std::size_t>(target.data() - text.data());
                        end = start + target.size();
                        found = true;
                        break;
                    }
                }
                if (!found) continue;
            }
            if (pattern.allows(target)) continue;
            if (pattern.validate && !pattern.validate(text, start, end)) continue;
            return true;
        }
    }
    return false;
}

std::string Masking::make_token(std::size_t index) const {
    std::string token = prefix_;
    for (int shift = (token::index_hex_digits - 1) * 4; shift >= 0; shift -= 4) {
        token += characters::lowercase_hex[(index >> shift) & 0xF];
    }
    token += '_';
    return token;
}

std::string Masking::mapping_token(std::string_view match) {
    if (key_) {
        if (prefix_.empty()) prefix_ = token::prefix;
        const auto id = stable_token(*key_, scope_, match);
        if (tokens_.empty()) tokens_.reserve(16);
        tokens_.try_emplace(id, match);
        if (tokens_.size() > limits::max_distinct_secrets) throw std::length_error("Too many distinct secrets");
        return id;
    }
    auto found = indices_.find(match);
    if (found == indices_.end()) {
        if (secrets_.size() == limits::max_distinct_secrets) throw std::length_error("Too many distinct secrets");
        if (prefix_.empty()) prefix_ = random_prefix();
        if (indices_.empty()) {
            indices_.reserve(16);
            secrets_.reserve(16);
        }
        found = indices_.emplace(std::string(match), secrets_.size()).first;
        secrets_.emplace_back(match);
    }
    return make_token(found->second);
}

bool Masking::is_credential_field(std::string_view key) const {
    return credentials_ && credentials_->matches(key);
}

bool Masking::is_mapped_token(std::string_view text) const {
    if (text.empty()) return false;
    if (text == "[REDACTED]") return true;
    if (prefix_.empty()) return false;
    const auto token_length = prefix_.size() + (key_ ? key_->size() * 2 : token::index_hex_digits) + 1;
    return text.size() == token_length && lookup(text).has_value();
}

std::string Masking::mask_context(std::string_view text, PatternAction action, std::string_view name) {
    if (text.empty() || is_mapped_token(text)) return std::string(text);
    if (action == PatternAction::block) throw PolicyBlocked();
    ++counts.regex;
    ++counts.types[std::string(name)];
    if (action == PatternAction::redact) {
        ++counts.redacted;
        return "[REDACTED]";
    }
    ++counts.masked;
    return mapping_token(text);
}

std::string Masking::mask_credential(std::string_view text) {
    if (text.empty() || text == "[REDACTED]" || is_mapped_token(text) ||
        (credential_exceptions_ && credential_exceptions_->contains(text)) ||
        (credentials_ && text.size() < credentials_->min_length))
        return std::string(text);
    const auto action = credential_action();
    if (action == PatternAction::block) throw PolicyBlocked();
    ++counts.regex;
    ++counts.types["credential"];
    if (action == PatternAction::redact) {
        ++counts.redacted;
        return "[REDACTED]";
    }
    ++counts.masked;
    return mapping_token(text);
}

std::string Masking::mask(std::string_view text, bool inspect_entities) {
    std::string output;
    output.reserve(text.size());
    GuardPassCache guards;
    std::vector<unsigned char> guard_pass;
    auto scan = [&](std::size_t slot, const auto& pattern, Detections& matches) {
        if (slot < guard_pass.size() && !guard_pass[slot]) return;
        std::string_view single;
        std::vector<std::string_view> captures;
        const bool classified = pattern.groups && !pattern.groups->empty();
        const std::size_t capture_groups = pattern.capture_count ? pattern.capture_count :
            classified ? pattern.builtin_count : 0;
        if (capture_groups) captures.resize(capture_groups + 1);
        auto* parts = captures.empty() ? &single : captures.data();
        const auto count = captures.empty() ? 1 : static_cast<int>(captures.size());
        auto record = [&](std::size_t match_start, std::size_t match_end) {
            if (match_end <= match_start) throw std::invalid_argument("Zero-width match");
            const auto match = std::string_view(text.data() + match_start, match_end - match_start);
            std::size_t start = match_start;
            std::size_t end = match_end;
            std::string_view target = match;
            if (!pattern.target_groups.empty()) {
                bool found = false;
                for (const auto group : pattern.target_groups) {
                    if (group < captures.size() && !parts[group].empty()) {
                        target = parts[group];
                        start = static_cast<std::size_t>(target.data() - text.data());
                        end = start + target.size();
                        found = true;
                        break;
                    }
                }
                if (!found) return;
            }
            if (pattern.allows(target)) return;
            if (pattern.validate && !pattern.validate(text, start, end)) return;
            auto& span = matches.emplace_back(start, end);
            span.redact = pattern.action == PatternAction::redact;
            span.block = pattern.action == PatternAction::block;
            span.source = pattern.validate ? DetectionSource::validator : DetectionSource::regex;
            if (classified) {
                for (unsigned i = 1; i < captures.size(); ++i) {
                    if (!parts[i].empty()) { span.group = pattern.group_offset + i; break; }
                }
            }
        };
        if (pattern.credential_scanner) {
            std::vector<CredentialMatch> credential_matches;
            pattern.credential_scanner->scan(text, guards.lowered(text), credential_matches);
            for (const auto& entry : credential_matches) {
                if (pattern.allows(std::string_view(text.data() + entry.value_start,
                                                    entry.value_end - entry.value_start))) continue;
                auto& span = matches.emplace_back(entry.value_start, entry.value_end);
                span.redact = pattern.action == PatternAction::redact;
                span.block = pattern.action == PatternAction::block;
                span.source = DetectionSource::context;
                if (classified) span.group = pattern.group_offset + 1;
            }
            return;
        }
        if (pattern.fast_scanner) {
            std::vector<Detection> candidates;
            (*pattern.fast_scanner)(text, guards.lowered(text), candidates);
            for (const auto& candidate : candidates) {
                const auto target = std::string_view(text.data() + candidate.start,
                                                     candidate.end - candidate.start);
                if (pattern.allows(target)) continue;
                if (pattern.validate && !pattern.validate(text, candidate.start, candidate.end))
                    continue;
                auto& span = matches.emplace_back(candidate.start, candidate.end);
                span.redact = pattern.action == PatternAction::redact;
                span.block = pattern.action == PatternAction::block;
                span.source = pattern.validate ? DetectionSource::validator : DetectionSource::regex;
                if (classified) span.group = pattern.group_offset + 1;
            }
            return;
        }
        std::size_t cursor = 0;
        while (pattern.expression->Match(text, cursor, text.size(), RE2::UNANCHORED, parts, count)) {
            const auto match = parts[0];
            if (match.empty()) throw std::invalid_argument("Zero-width match");
            const auto match_start = static_cast<std::size_t>(match.data() - text.data());
            cursor = match_start + match.size();
            record(match_start, cursor);
        }
    };
    auto regex = [&] {
        Detections matches;
        guard_pass.assign(patterns_.size(), 1);
        // Pre-lowercase and evaluate guards before helper threads read the shared views.
        for (std::size_t i = 0; i < patterns_.size(); ++i) {
            const auto& pattern = patterns_[i];
            if (pattern.guard) guard_pass[i] = guards.passes(pattern, text) ? 1 : 0;
            if (pattern.credential_scanner || pattern.fast_scanner) (void)guards.lowered(text);
        }
        if (workers_ && patterns_.size() > 1) {
            std::vector<Detections> results(patterns_.size());
            workers_->run(patterns_.size(), text.size(), false, [&](std::size_t i) {
                scan(i, patterns_[i], results[i]);
            });
            for (const auto& result : results) matches.insert(matches.end(), result.begin(), result.end());
        } else {
            for (std::size_t i = 0; i < patterns_.size(); ++i) scan(i, patterns_[i], matches);
        }
        return matches;
    };
    auto spans = cache_ ? cache_->detect(text, false, regex, &counts) : regex();
    counts.regex += spans.size();
    if (!patterns_.empty() && patterns_.front().groups && !patterns_.front().groups->empty()) {
        for (auto& span : spans) {
            if (span.group) ++counts.types[patterns_.front().groups->at(span.group - 1)];
        }
    }
    if (std::ranges::any_of(spans, &Detection::block)) throw PolicyBlocked();
    Detections ner_entities;
    if (detector_ && inspect_entities) {
        auto ner = [&] {
            Detections matches;
            detector_->detect(text, matches);
            return matches;
        };
        ner_entities = cache_ ? cache_->detect(text, true, ner, &counts, true) : ner();
        counts.ner += ner_entities.size();
        for (auto& entity : ner_entities) entity.source = DetectionSource::ner;
        spans.insert(spans.end(), ner_entities.begin(), ner_entities.end());
    }
    if (privacy.repeated_mentions) apply_repeated_mentions(text, spans);
    // A custom match can overlap an email or credential. Cover the entire union.
    auto local = discover(*this, text, &counts);
    spans.insert(spans.end(), local.begin(), local.end());
    resolve_detections(spans);
    if (privacy.repeated_mentions && !ner_entities.empty()) {
        remember_entities(text, ner_entities, spans);
        apply_repeated_mentions(text, spans);
        resolve_detections(spans);
    }
    if (std::ranges::any_of(spans, &Detection::block)) throw PolicyBlocked();
    std::size_t offset = 0;
    for (const auto& span : spans) {
        const auto start = span.start;
        const auto end = span.end;
        const auto match = text.substr(start, end - start);
        output.append(text.substr(offset, start - offset));
        if (span.redact) ++counts.redacted;
        else ++counts.masked;
        if (span.redact) {
            output += "[REDACTED]";
            offset = end;
            continue;
        }
        output += mapping_token(match);
        offset = end;
    }
    output.append(text.substr(offset));
#ifdef CAMOAI_TEST_SPANS
    extern void capture_test_spans(const Detections&);
    capture_test_spans(spans);
#elif defined(CAMOAI_TEST_PROXY_SPANS)
    extern void capture_proxy_spans(std::size_t, std::size_t, const Detections&);
    capture_proxy_spans(text.size(), output.size(), spans);
#endif
    return output;
}

std::optional<std::string_view> Masking::lookup(std::string_view token) const {
    if (key_) {
        const auto found = tokens_.find(token);
        if (found != tokens_.end()) return found->second;
        return std::nullopt;
    }
    const auto digits = token.substr(prefix_.size(), token::index_hex_digits);
    std::size_t index = 0;
    const auto [end, error] = std::from_chars(digits.data(), digits.data() + digits.size(), index, 16);
    if (error == std::errc{} && end == digits.data() + digits.size() && index < secrets_.size() &&
        token == make_token(index)) {
        return secrets_[index];
    }
    return std::nullopt;
}

std::string Masking::restore_fragment(std::string_view text, std::string& pending, bool final, bool json_string) {
    if (prefix_.empty()) return std::string(text);

    std::string input = std::move(pending);
    pending.clear();
    input.append(text);
    const auto token_length = prefix_.size() + (key_ ? key_->size() * 2 : token::index_hex_digits) + 1;
    const std::string_view view = input;
    std::string output;
    output.reserve(input.size());

    std::size_t offset = 0;
    while (offset < input.size()) {
        const auto start = view.find(prefix_, offset);
        if (start == std::string_view::npos) {
            auto tail = view.substr(offset);
            if (!final) {
                for (auto size = std::min(tail.size(), prefix_.size() - 1); size > 0; --size) {
                    if (tail.ends_with(std::string_view(prefix_).substr(0, size))) {
                        pending.assign(tail.substr(tail.size() - size));
                        tail.remove_suffix(size);
                        break;
                    }
                }
            }
            output.append(tail);
            break;
        }

        output.append(view.substr(offset, start - offset));
        auto token = view.substr(start, token_length);
        if (token.size() < token_length && !final) {
            pending.assign(token);
            break;
        }
        if (token.size() == token_length) {
            if (const auto secret = lookup(token)) {
                if (secret->size() > remaining_restored_bytes_) {
                    throw std::length_error("Restored response exceeds limit");
                }
                remaining_restored_bytes_ -= secret->size();
                if (json_string) {
                    const auto quoted = Json(std::string(*secret)).dump();
                    output.append(quoted, 1, quoted.size() - 2);
                } else {
                    output.append(*secret);
                }
                offset = start + token_length;
                continue;
            }
        }
        output += view[start];
        offset = start + 1;
    }
    return output;
}

std::string Masking::restore(std::string_view text) {
    std::string pending;
    return restore_fragment(text, pending, true);
}

} // namespace camo
