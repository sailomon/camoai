// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "masking/masking.hpp"
#include <nlohmann/json.hpp>
#include <charconv>
#include <re2/re2.h>

namespace camo {
namespace {
using Json = nlohmann::json;
constexpr std::string_view alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
constexpr unsigned max_json_depth = 64;
constexpr unsigned max_candidates = 8192;

std::string base64(std::string_view s) {
    if (s.size()%4 == 1) return {};
    std::string out;
    unsigned accumulator = 0, bits = 0;
    for (char c : s) {
        auto n = alphabet.find(c == '-' ? '+' : c == '_' ? '/' : c);
        if (n == alphabet.npos) return {};
        accumulator = (accumulator << 6) | unsigned(n);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(static_cast<char>(accumulator >> bits));
        }
    }
    return out;
}
std::string percent(std::string_view s) {
    std::string out;
    bool decoded = false;
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '%' && i+2 < s.size()) {
            unsigned code = 0;
            auto end = s.data()+i+3;
            auto result = std::from_chars(end-2,end,code,16);
            if (result.ec == std::errc{} && result.ptr == end) {
                out += static_cast<char>(code); i += 2; decoded = true; continue;
            }
        }
        out += s[i];
    }
    return decoded ? out : std::string{};
}
struct Inspector {
    Masking& masking;
    unsigned candidates = 0;
    void charge(size_t bytes) {
        if (bytes > masking.decode_budget || ++candidates > max_candidates) throw PolicyBlocked();
        masking.decode_budget -= bytes;
    }
    void check(std::string_view text) {
        if (masking.shadow()) {
            if (masking.contains_secret(text, true)) ++masking.counts.would_blocked;
            return;
        }
        if (masking.mask(text) != text) throw PolicyBlocked();
    }
    void decoded(std::string_view value, unsigned depth) {
        if (value.empty()) return;
        charge(value.size());
        check(value);
        inspect(value,depth+1);
    }
    void inspect(std::string_view s, unsigned depth) {
        if (depth >= masking.decode_depth || s.empty()) return;
        if (s.contains('%')) decoded(percent(s),depth);
        static const RE2 candidate("[A-Za-z0-9+/_-]{8,}");
        std::string_view part;
        for (size_t i = 0; candidate.Match(s,i,s.size(),RE2::UNANCHORED,&part,1); i = part.data()-s.data()+part.size()) {
            if (part.starts_with("CAMO_")) continue;
            auto raw = base64(part);
            if (!raw.empty() && std::ranges::all_of(raw,[](unsigned char c){ return c >= 32 || c == '\n' || c == '\r' || c == '\t'; })) decoded(raw,depth);
        }
        auto is_base64_char = [](char c) {
            return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                   c == '+' || c == '/' || c == '_' || c == '-';
        };
        std::string joined;
        std::array<std::size_t, 4> phase_start{};
        std::array<bool, 4> has_phase{};
        unsigned folded_lines = 0;
        auto flush_folded = [&] {
            if (folded_lines >= 2 && joined.size() >= 8) {
                for (std::size_t phase = 0; phase < 4; ++phase) {
                    if (!has_phase[phase]) continue;
                    const std::string_view candidate_view(joined.data() + phase_start[phase],
                                                          joined.size() - phase_start[phase]);
                    if (candidate_view.starts_with("CAMO_")) continue;
                    auto raw = base64(candidate_view);
                    if (!raw.empty() && std::ranges::all_of(raw, [](unsigned char c) {
                            return c >= 32 || c == '\n' || c == '\r' || c == '\t';
                        }))
                        decoded(raw, depth);
                }
            }
            joined.clear();
            phase_start.fill(0);
            has_phase.fill(false);
            folded_lines = 0;
        };
        for (std::size_t pos = 0; pos <= s.size();) {
            const auto newline = s.find('\n', pos);
            const auto line_end = newline == std::string_view::npos ? s.size() : newline;
            auto start = pos;
            auto end = line_end;
            if (end > start && s[end - 1] == '\r') --end;
            while (start < end && (s[start] == ' ' || s[start] == '\t')) ++start;
            while (end > start && (s[end - 1] == ' ' || s[end - 1] == '\t')) --end;
            std::size_t padding = 0;
            while (padding < 2 && end - start > padding && s[end - 1 - padding] == '=') ++padding;
            const auto content_end = end - padding;
            bool valid = content_end > start && padding < 2;
            if (padding == 2 && end - start == 2) valid = false;
            if (padding == 0 && content_end > start && content_end < end) valid = false;
            for (std::size_t i = start; valid && i < content_end; ++i) {
                if (!is_base64_char(s[i])) valid = false;
            }
            if (valid) {
                const auto offset = joined.size();
                joined.append(s.data() + start, content_end - start);
                if (!has_phase[offset % 4]) {
                    has_phase[offset % 4] = true;
                    phase_start[offset % 4] = offset;
                }
                ++folded_lines;
                if (padding) flush_folded();
            } else {
                flush_folded();
            }
            if (newline == std::string_view::npos) break;
            pos = newline + 1;
        }
        flush_folded();
        auto start = s.find_first_not_of(" \t\r\n");
        if (start == s.npos || (s[start] != '{' && s[start] != '[' && s[start] != '"')) return;
        charge(s.size());
        auto j = Json::parse(s,[](int d,Json::parse_event_t,Json&){ if (d > max_json_depth) throw PolicyBlocked(); return true; },false);
        if (!j.is_discarded()) walk(j,depth+1,0);
    }
    void walk(const Json& j, unsigned depth, unsigned nesting) {
        if (nesting > max_json_depth) throw PolicyBlocked();
        if (j.is_string()) {
            auto& text = j.get_ref<const std::string&>();
            if (depth) check(text);
            inspect(text,depth);
        } else if (j.is_structured()) {
            std::string joined;
            unsigned blocks = 0;
            auto flush = [&]{
                if (blocks > 1) decoded(joined,depth ? depth-1 : 0);
                blocks = 0; joined.clear();
            };
            for (auto& [key,child] : j.items()) {
                if (j.is_object()) {
                    check(key);
                    inspect(key,depth);
                }
                if (j.is_array()) {
                    const auto& text = child.contains("text") ? child.at("text") : child;
                    if (text.is_string()) { joined += text.get_ref<const std::string&>(); ++blocks; }
                    else flush();
                }
                walk(child,depth,nesting+1);
            }
            flush();
        }
    }
};
}
void Masking::inspect_encoded(const Json& body) {
    try {
        if (decode_depth) Inspector{*this}.walk(body,0,0);
    } catch (const PolicyBlocked&) {
        if (shadow_) { ++counts.would_blocked; return; }
        throw ProtectedField(ProtectedField::Kind::encoded);
    }
}
}
