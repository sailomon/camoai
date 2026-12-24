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
        static const RE2 folded("(?:[A-Za-z0-9+/_-]{8,}[ \\t]*\\r?\\n[ \\t]*)+[A-Za-z0-9+/_-]{8,}={0,2}");
        std::string_view block;
        for (size_t i = 0; folded.Match(s,i,s.size(),RE2::UNANCHORED,&block,1); i = block.data()-s.data()+block.size()) {
            std::string joined;
            joined.reserve(block.size());
            for (char c : block) {
                if (c == '\r' || c == '\n' || c == ' ' || c == '\t' || c == '=') continue;
                joined += c;
            }
            if (joined.starts_with("CAMO_")) continue;
            auto raw = base64(joined);
            if (!raw.empty() && std::ranges::all_of(raw,[](unsigned char c){ return c >= 32 || c == '\n' || c == '\r' || c == '\t'; })) decoded(raw,depth);
        }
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
        throw ProtectedField(ProtectedField::Kind::encoded);
    }
}
}
