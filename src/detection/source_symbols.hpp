// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#pragma once
#include <array>
#include <fstream>
#include <set>
#include <nlohmann/json.hpp>
#include <re2/re2.h>

namespace camo {
// Index trusted local declarations once. Match references independently of upload order.
inline std::string source_expression(const nlohmann::json& options) {
    constexpr std::size_t max_source_bytes = 8 * 1024 * 1024;
    constexpr std::size_t max_symbols = 4096;
    auto files = options.value("files", nlohmann::json::array());
    auto names = options.value("symbols", nlohmann::json::array());
    if (!files.is_array() || !names.is_array() || options.size() != options.count("files") + options.count("symbols"))
        throw std::invalid_argument("Expected source files or symbols");
    static const RE2 identifier("[a-zA-Z_][a-zA-Z_0-9]*");
    static const RE2 lexer(R"lex((?s)(//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[a-zA-Z_][a-zA-Z_0-9]*|::|->|\S))lex");
    static const std::set<std::string_view> reserved{"if","else","for","while","switch","return","throw","new","delete","sizeof","alignof","decltype","noexcept","static_cast","catch","requires","operator","class","enum","struct","namespace","union","using","template","auto","void","int","bool","char","float","double","long","short","unsigned","signed","const","static","virtual","override","final","public","private","protected","std","main"};
    std::set<std::string> symbols;
    auto add = [&](std::string_view name) {
        if (!RE2::FullMatch(name, identifier) || reserved.contains(name))
            throw std::invalid_argument("Invalid source identifier");
        symbols.emplace(name);
        if (symbols.size() > max_symbols) throw std::length_error("Source symbol limit exceeded");
    };
    for (const auto& name : names) add(name.get<std::string>());
    std::size_t remaining = max_source_bytes;
    for (const auto& file : files) {
        std::ifstream input(file.get<std::string>(), std::ios::binary);
        if (!input) throw std::invalid_argument("Unreadable or oversized source");
        std::string source;
        std::array<char, 65536> buffer{};
        for (;;) {
            input.read(buffer.data(), static_cast<std::streamsize>(buffer.size()));
            const auto got = input.gcount();
            if (got > 0) {
                if (static_cast<std::size_t>(got) > remaining - source.size())
                    throw std::invalid_argument("Unreadable or oversized source");
                source.append(buffer.data(), static_cast<std::size_t>(got));
            }
            if (input.eof()) break;
            if (!input || got <= 0) throw std::invalid_argument("Source read failed");
        }
        remaining -= source.size();
        std::string_view rest(source), previous, current, next;
        bool qualified_namespace = false, macro_name = false;
        unsigned template_depth = 0;
        bool in_typedef = false;
        while (RE2::FindAndConsume(&rest, lexer, &next)) {
            if (next.starts_with("//") || next.starts_with("/*")) continue;
            if (current == "<" && (template_depth || previous == "template")) ++template_depth;
            if (current == ">" && template_depth) --template_depth;
            const bool scope = previous == "namespace" || qualified_namespace;
            const bool type = previous == "class" || previous == "struct" || previous == "enum" || previous == "union";
            if (current == "typedef") in_typedef = true;
            if (current == ";" || current == "{") in_typedef = false;
            const bool alias = (previous == "using" && next == "=") || (in_typedef && next == ";");
            const bool function = next == "(" && (previous == "*" || previous == "&" || previous == ">" ||
                (RE2::FullMatch(previous, identifier) && previous != "return" && previous != "new" && previous != "throw"));
            if (!template_depth && (scope || type || alias || function || macro_name) && RE2::FullMatch(current, identifier) && !reserved.contains(current)) add(current);
            qualified_namespace = scope && (next == "::" || current == "::");
            macro_name = previous == "#" && current == "define";
            previous = current;
            current = next;
        }
        if ((previous == "namespace" || qualified_namespace || macro_name) &&
            !reserved.contains(current) && RE2::FullMatch(current, identifier))
            add(current);
    }
    if (symbols.empty()) throw std::invalid_argument("No source symbols found");
    std::string result = R"(\b(?:)";
    for (const auto& symbol : symbols) result += symbol + '|';
    result.pop_back();
    return result + R"()\b)";
}
} // namespace camo
