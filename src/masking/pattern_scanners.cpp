// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "internal.hpp"
#include "masking/identifiers/catalog.hpp"
#include "masking/identifiers/shapes.hpp"

#include <cctype>
#include <cstddef>
#include <memory>
#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace camo::detail {

namespace {
using Cell = std::string_view;

Cell trim_cell(Cell s) {
    const auto first = s.find_first_not_of(" \t\r");
    if (first == Cell::npos) return {};
    return s.substr(first, s.find_last_not_of(" \t\r") - first + 1);
}

bool path_component_word(uint32_t cp) {
    if (cp < 0x80) {
        const auto c = static_cast<unsigned char>(cp);
        return std::isalnum(c) || c == '_';
    }
    return unicode_word_codepoint(cp);
}

bool path_component_char(uint32_t cp) {
    if (cp < 0x80) {
        const auto c = static_cast<unsigned char>(cp);
        if (path_component_word(cp)) return true;
        return c == '~' || c == '@' || c == '%' || c == '+' || c == '$' || c == '=' || c == '-' ||
               c == ' ' || c == '.' || c == '\'' || c == '(' || c == ')' || c == '[' ||
               c == ']' || c == ',' || c == '&' || c == '#' || c == '!' || c == ';' ||
               c == '?' || c == ':';
    }
    return cp == 0x2019 || unicode_word_codepoint(cp);
}

bool path_iequals(std::string_view text, std::size_t pos, std::string_view needle);
bool filesystem_path_token_start(std::string_view text, std::size_t pos);

bool path_list_separator(std::string_view text, std::size_t pos, uint32_t cp) {
    const std::size_t next = pos + 1;
    if (next >= text.size()) return false;
    if (cp == ':' || cp == ';') {
        const auto next_char = text[next];
        if (next_char == '/' || next_char == '\\') return true;
        return filesystem_path_token_start(text, next);
    }
    return false;
}

struct PathComponent {
    std::size_t next = 0;
    std::size_t end = 0;
    bool ok = false;
    bool separated = false;
};

PathComponent parse_path_component(std::string_view text, std::size_t start, char separator,
                                   bool url_path = false) {
    PathComponent result;
    if (start >= text.size()) return result;
    const auto [first_cp, first_size] = decode_codepoint(text, start);
    (void)first_size;
    if (first_cp == ' ' || first_cp == ',' || first_cp == ')' || first_cp == ']') return result;
    if (text[start] == '.') {
        const bool double_dot = start + 1 < text.size() && text[start + 1] == '.';
        const std::size_t dot_size = double_dot ? 2 : 1;
        const std::size_t after_dots = start + dot_size;
        const bool triple_dot = double_dot && after_dots < text.size() && text[after_dots] == '.';
        bool dot_terminator = after_dots == text.size();
        if (!dot_terminator && after_dots < text.size()) {
            const auto [next_cp, next_size] = decode_codepoint(text, after_dots);
            (void)next_size;
            if (text[after_dots] == separator || text[after_dots] == ' ' ||
                next_cp == 0x2019 || !path_component_char(next_cp))
                dot_terminator = true;
            else if (next_cp < 0x80) {
                const auto next = static_cast<unsigned char>(next_cp);
                dot_terminator = next == ')' || next == ']' || next == ',' || next == ';' ||
                    next == ':' || next == '!' || next == '?' || next == '&' || next == '#' ||
                    next == '\'' || next == '"';
            }
        }
        if (!triple_dot && dot_terminator) {
            result.ok = true;
            result.end = after_dots;
            result.separated = after_dots < text.size() && text[after_dots] == separator;
            result.next = result.separated ? after_dots + 1 : after_dots;
            return result;
        }
    }
    std::size_t pos = start;
    while (pos < text.size()) {
        if (text[pos] == separator) break;
        if (url_path && (text[pos] == '?' || text[pos] == '#')) break;
        const auto [cp, size] = decode_codepoint(text, pos);
        if (!path_component_char(cp)) break;
        if ((cp == ':' || cp == ';') && path_list_separator(text, pos, cp)) break;
        if ((cp == ',' || cp == ';') && pos + size < text.size() &&
            filesystem_path_token_start(text, pos + size))
            break;
        pos += size;
    }
    const std::size_t raw_end = pos;
    if (raw_end == start) return result;
    const bool separated = raw_end < text.size() && text[raw_end] == separator;
    result.next = separated ? raw_end + 1 : raw_end;
    result.separated = separated;
    const bool dot_segment = [&] {
        if (raw_end <= start || raw_end - start > 2) return false;
        for (std::size_t i = start; i < raw_end; ++i)
            if (text[i] != '.') return false;
        return true;
    }();
    std::size_t end = raw_end;
    if (!separated && !dot_segment) {
        for (std::size_t i = start; i < end;) {
            const auto [cp, size] = decode_codepoint(text, i);
            if ((cp == '.' || cp == ',' || cp == ';' || cp == ':' || cp == '!' || cp == '?') &&
                i + size < end && text[i + size] == ' ') {
                end = i;
                break;
            }
            i += size;
        }
        const auto first_space = text.substr(start, end - start).find(' ');
        if (first_space != std::string_view::npos) {
            const std::size_t space_pos = start + first_space;
            std::size_t accepted_end = space_pos;
            std::size_t i = space_pos + 1;
            while (i < end) {
                while (i < end && text[i] == ' ') ++i;
                if (i >= end) break;
                const std::size_t word_start = i;
                while (i < end && text[i] != ' ') ++i;
                const auto [cp, size] = decode_codepoint(text, word_start);
                (void)size;
                static const std::set<std::string, std::less<>> prose_words{
                    "a", "an", "the", "this", "that", "these", "those", "and", "or",
                    "but", "nor", "so", "yet", "of", "in", "on", "at", "to", "from",
                    "by", "with", "without", "about", "into", "onto", "over", "under",
                    "after", "before", "between", "through", "during", "as", "than",
                    "then", "for", "is", "am", "are", "was", "were", "be", "been",
                    "being", "do", "does", "did", "done", "has", "have", "had",
                    "having", "can", "could", "will", "would", "shall", "should",
                    "may", "might", "must", "i", "me", "my", "you", "your", "he",
                    "him", "his", "she", "her", "it", "its", "we", "us", "our",
                    "they", "them", "their", "not", "no", "yes", "if", "unless",
                    "while", "when", "where", "which", "who", "whom", "whose",
                    "what", "why", "how", "let", "know", "please", "created",
                    "yesterday", "now", "continue"
                };
                bool continues = cp == '(' || cp == '.' ||
                    (cp < 0x80 && (std::isupper(static_cast<unsigned char>(cp)) ||
                                   std::isdigit(static_cast<unsigned char>(cp)))) ||
                    cp >= 0x80;
                if (cp < 0x80 && std::islower(static_cast<unsigned char>(cp)))
                    continues = !prose_words.contains(
                        lowercase(text.substr(word_start, i - word_start)));
                if (!continues) {
                    for (std::size_t j = word_start; j + 1 < i; ++j) {
                        if (text[j] != '.') continue;
                        const auto [next_cp, next_size] = decode_codepoint(text, j + 1);
                        (void)next_size;
                        if (path_component_word(next_cp)) {
                            continues = true;
                            break;
                        }
                    }
                }
                if (!continues) {
                    end = accepted_end;
                    break;
                }
                accepted_end = i;
            }
        }
    }
    int round_balance = 0;
    int square_balance = 0;
    for (std::size_t i = start; i < end; ++i) {
        if (text[i] == '(') ++round_balance;
        else if (text[i] == ')') --round_balance;
        else if (text[i] == '[') ++square_balance;
        else if (text[i] == ']') --square_balance;
    }
    if (!dot_segment) {
        for (;;) {
            if (end <= start) break;
            if (text[end - 1] == ' ') {
                --end;
                continue;
            }
            const auto last = text[end - 1];
            if (last == ')' || last == ']') {
                int& balance = last == ')' ? round_balance : square_balance;
                if (balance < 0) {
                    ++balance;
                    --end;
                    continue;
                }
                break;
            }
            if (last == '(' || last == '[') {
                int& balance = last == '(' ? round_balance : square_balance;
                --balance;
                --end;
                continue;
            }
            if (last == '.' || last == ',' || last == '\'' || last == '&' || last == '#' ||
                last == '!' || last == ';' || last == '?' || last == ':') {
                --end;
                continue;
            }
            if (end >= start + 3 && text.substr(end - 3, 3) == "\xE2\x80\x99") {
                end -= 3;
                continue;
            }
            break;
        }
    }
    if (end <= start) return result;
    bool has_word = dot_segment;
    if (!has_word) {
        for (std::size_t i = start; i < end;) {
            const auto [cp, size] = decode_codepoint(text, i);
            if (path_component_word(cp)) {
                has_word = true;
                break;
            }
            i += size;
        }
    }
    if (!has_word) return result;
    result.end = end;
    result.ok = true;
    if (separated && end != raw_end) {
        result.separated = false;
        result.next = end;
    }
    return result;
}

struct PathSegments {
    std::size_t end = 0;
    bool ok = false;
};

PathSegments parse_path_segments(std::string_view text, std::size_t pos, char separator,
                                 std::size_t minimum, bool url_path = false) {
    PathSegments result;
    while (pos < text.size() && text[pos] == separator) ++pos;
    std::size_t count = 0;
    std::size_t last_end = pos;
    while (pos < text.size()) {
        auto component = parse_path_component(text, pos, separator, url_path);
        if (!component.ok) break;
        last_end = component.end;
        ++count;
        if (!component.separated) break;
        pos = component.next;
        while (pos < text.size() && text[pos] == separator) ++pos;
    }
    if (count < minimum) return result;
    result.end = last_end;
    result.ok = true;
    return result;
}

bool path_iequals(std::string_view text, std::size_t pos, std::string_view needle) {
    if (pos + needle.size() > text.size()) return false;
    for (std::size_t i = 0; i < needle.size(); ++i) {
        const auto a = static_cast<unsigned char>(text[pos + i]);
        const auto b = static_cast<unsigned char>(needle[i]);
        if (std::tolower(a) != std::tolower(b)) return false;
    }
    return true;
}

bool filesystem_path_token_start(std::string_view text, std::size_t pos) {
    if (pos >= text.size()) return false;
    if (text[pos] == '~' && pos + 1 < text.size() && text[pos + 1] == '/') return true;
    if (path_iequals(text, pos, "file://")) return true;
    if (pos + 2 < text.size() && std::isalpha(static_cast<unsigned char>(text[pos])) != 0 &&
        text[pos + 1] == ':' && (text[pos + 2] == '\\' || text[pos + 2] == '/'))
        return true;
    if (text.compare(pos, 7, "/Users/") == 0 || text.compare(pos, 6, "/home/") == 0 ||
        text.compare(pos, 5, "/root") == 0)
        return true;
    return pos + 1 < text.size() && text[pos] == '\\' && text[pos + 1] == '\\';
}

struct FilesystemUrlState {
    bool scheme = false;
    bool file_scheme = false;
    bool question = false;
    bool fragment = false;
    bool comma_boundary = false;
    bool assignment_comma = false;
    bool assignment_equals = false;

    void reset() {
        scheme = false;
        file_scheme = false;
        question = false;
        fragment = false;
        comma_boundary = false;
        assignment_comma = false;
        assignment_equals = false;
    }

    void consume(std::string_view text, std::size_t pos) {
        const auto c = static_cast<unsigned char>(text[pos]);
        if (std::isspace(c) || c == '"' || c == '\'' || c == '{' || c == '}' || c == '<' ||
            c == '>') {
            reset();
            return;
        }
        if (!(scheme && (!file_scheme || question || fragment)) &&
            c == ':' && pos + 1 < text.size() && text[pos + 1] == '/' &&
            (pos + 2 >= text.size() || text[pos + 2] != '/') &&
            (pos == 0 || text[pos - 1] == ',' || text[pos - 1] == ';' ||
             std::isspace(static_cast<unsigned char>(text[pos - 1])))) {
            reset();
            return;
        }
        if (pos >= 2 && text[pos - 2] == ':' && text[pos - 1] == '/' && c == '/') {
            const bool file = pos >= 6 && path_iequals(text, pos - 6, "file://");
            if (!scheme) {
                question = false;
                fragment = false;
            }
            if (!scheme || comma_boundary) file_scheme = file;
            scheme = true;
            comma_boundary = false;
        }
        if (c == '?') {
            question = true;
        } else if (c == '#') {
            fragment = true;
        } else if (c == ',' || c == ';') {
            if (scheme && !question && !fragment) {
                comma_boundary = true;
                if (!assignment_comma) {
                    assignment_comma = true;
                    assignment_equals = false;
                }
            }
        } else if (c == ':' && scheme && file_scheme && !question && !fragment &&
                   pos + 1 < text.size() &&
                   !(text[pos + 1] == '/' && pos + 2 < text.size() && text[pos + 2] == '/') &&
                   path_list_separator(text, pos, ':')) {
            comma_boundary = true;
        } else if (c == '=') {
            if (scheme && assignment_comma && !question && !fragment) assignment_equals = true;
        } else if (c == '/') {
            if (scheme) {
                assignment_comma = false;
                assignment_equals = false;
            }
        }
    }

    void advance(std::string_view text, std::size_t& cursor, std::size_t target) {
        while (cursor < target) consume(text, cursor++);
    }

    bool in_context(bool file_token) const {
        if (!scheme) return false;
        if (question || fragment) return true;
        if (file_token) return !comma_boundary;
        if (comma_boundary && file_scheme) return false;
        return !(assignment_comma && assignment_equals);
    }
};

bool filesystem_start_boundary(std::string_view text, std::size_t start) {
    if (start == 0) return true;
    const auto previous_start = previous_codepoint_start(text, start);
    const auto [cp, size] = decode_codepoint(text, previous_start);
    (void)size;
    if (path_component_word(cp)) return false;
    if (cp < 0x80) {
        const auto c = static_cast<unsigned char>(cp);
        if (c == '.' || c == '~' || c == '/' || c == '\\' || c == '@' || c == '%' ||
            c == '+' || c == '$') return false;
    }
    return true;
}

bool filesystem_end_boundary(std::string_view text, std::size_t end) {
    if (end >= text.size()) return true;
    const auto [cp, size] = decode_codepoint(text, end);
    if (path_component_word(cp)) return false;
    if (cp == '.' && end + size < text.size()) {
        const auto [next_cp, next_size] = decode_codepoint(text, end + size);
        (void)next_size;
        if (path_component_word(next_cp)) return false;
    }
    return true;
}

bool filesystem_unc_path(std::string_view text, std::size_t start, std::size_t& end) {
    std::size_t leading = 0;
    while (start + leading < text.size() && text[start + leading] == '\\') ++leading;
    if (leading != 2 && leading != 4) return false;
    const std::size_t separator_run = leading / 2;
    std::size_t pos = start + leading;
    std::size_t count = 0;
    std::size_t last_end = pos;
    while (pos < text.size()) {
        auto component = parse_path_component(text, pos, '\\', false);
        if (!component.ok) break;
        last_end = component.end;
        ++count;
        if (!component.separated) break;
        std::size_t run = 0;
        while (component.end + run < text.size() && text[component.end + run] == '\\') ++run;
        const std::size_t next_pos = component.end + run;
        const bool has_next = next_pos < text.size() &&
            parse_path_component(text, next_pos, '\\', false).ok &&
            (run == separator_run || !filesystem_end_boundary(text, next_pos));
        if (!has_next) {
            last_end = next_pos;
            break;
        }
        if (run != separator_run) return false;
        pos = next_pos;
    }
    if (count < 3) return false;
    end = last_end;
    return true;
}

bool filesystem_drive_users(std::string_view text, std::size_t pos, std::size_t& after) {
    if (pos + 9 > text.size()) return false;
    if (!std::isalpha(static_cast<unsigned char>(text[pos])) || text[pos + 1] != ':' ||
        text[pos + 2] != '\\' || !path_iequals(text, pos + 3, "Users") ||
        text[pos + 8] != '\\')
        return false;
    after = pos + 9;
    return true;
}

void filesystem_include_trailing_separator(std::string_view text, std::size_t& end, char separator) {
    while (end < text.size() && text[end] == separator) ++end;
}

bool filesystem_file_url(std::string_view text, std::size_t start, std::size_t& end) {
    constexpr std::string_view scheme = "file://";
    if (!path_iequals(text, start, scheme)) return false;
    std::size_t pos = start + scheme.size();
    std::size_t path_start = 0;
    if (pos < text.size() && text[pos] == '/') {
        if (pos + 1 >= text.size() || text[pos + 1] == '/') return false;
        path_start = pos + 1;
    } else if (path_iequals(text, pos, "localhost") &&
               pos + 9 < text.size() && text[pos + 9] == '/') {
        path_start = pos + 10;
    } else {
        return false;
    }
    if (path_start >= text.size()) return false;
    const bool windows_drive =
        path_start + 3 <= text.size() &&
        std::isalpha(static_cast<unsigned char>(text[path_start])) &&
        text[path_start + 1] == ':' && text[path_start + 2] == '/';
    if (!windows_drive && path_start + 1 < text.size() &&
        std::isalpha(static_cast<unsigned char>(text[path_start])) &&
        text[path_start + 1] == ':')
        return false;
    const std::size_t parse_from = windows_drive ? path_start + 3 : path_start;
    if (windows_drive && parse_from >= text.size()) {
        end = parse_from;
        return filesystem_end_boundary(text, end);
    }
    auto run = parse_path_segments(text, parse_from, '/', 1, true);
    if (!run.ok) {
        if (!windows_drive) return false;
        end = parse_from;
        filesystem_include_trailing_separator(text, end, '/');
        return filesystem_end_boundary(text, end);
    }
    end = run.end;
    filesystem_include_trailing_separator(text, end, '/');
    return filesystem_end_boundary(text, end);
}

bool filesystem_tilde_path(std::string_view text, std::size_t start, std::size_t& end) {
    if (start + 2 >= text.size() || text[start] != '~' || text[start + 1] != '/' ||
        text[start + 2] == '~')
        return false;
    auto run = parse_path_segments(text, start + 2, '/', 1);
    if (!run.ok) return false;
    end = run.end;
    filesystem_include_trailing_separator(text, end, '/');
    return filesystem_end_boundary(text, end);
}

void scan_filesystem_paths(std::string_view text, std::string_view, std::vector<Detection>& out) {
    FilesystemUrlState url_state;
    std::size_t state_pos = 0;
    for (std::size_t i = 0; i < text.size();) {
        url_state.advance(text, state_pos, i);
        std::size_t end = 0;
        bool matched = false;
        if (filesystem_start_boundary(text, i)) {
            if (text[i] == '~' && filesystem_tilde_path(text, i, end)) {
                if (!url_state.in_context(true)) out.emplace_back(i, end);
                i = end;
                continue;
            }
            if (filesystem_file_url(text, i, end)) {
                if (!url_state.in_context(true)) out.emplace_back(i, end);
                i = end;
                continue;
            }
            const bool extended = i + 4 <= text.size() &&
                (text.substr(i, 4) == "\\\\?\\" || text.substr(i, 4) == "\\\\.\\");
            if (extended) {
                const std::size_t pos = i + 4;
                std::size_t after = 0;
                if (filesystem_drive_users(text, pos, after)) {
                    auto run = parse_path_segments(text, after, '\\', 1);
                    if (run.ok) {
                        end = run.end;
                        filesystem_include_trailing_separator(text, end, '\\');
                        matched = true;
                    }
                } else if (path_iequals(text, pos, "UNC\\")) {
                    auto run = parse_path_segments(text, pos + 4, '\\', 3);
                    if (run.ok) {
                        end = run.end;
                        filesystem_include_trailing_separator(text, end, '\\');
                        matched = true;
                    }
                }
            } else {
                std::size_t after = 0;
                if (filesystem_drive_users(text, i, after)) {
                    auto run = parse_path_segments(text, after, '\\', 1);
                    if (run.ok) {
                        end = run.end;
                        filesystem_include_trailing_separator(text, end, '\\');
                        matched = true;
                    }
                } else if (i + 1 < text.size() && text[i] == '\\' && text[i + 1] == '\\') {
                    if (filesystem_unc_path(text, i, end)) matched = true;
                } else if (text.compare(i, 7, "/Users/") == 0) {
                    auto run = parse_path_segments(text, i + 7, '/', 1);
                    if (run.ok) {
                        end = run.end;
                        filesystem_include_trailing_separator(text, end, '/');
                        matched = true;
                    }
                } else if (text.compare(i, 6, "/home/") == 0) {
                    auto run = parse_path_segments(text, i + 6, '/', 1);
                    if (run.ok) {
                        end = run.end;
                        filesystem_include_trailing_separator(text, end, '/');
                        matched = true;
                    }
                } else if (text.compare(i, 5, "/root") == 0) {
                    const std::size_t after_root = i + 5;
                    if (after_root == text.size()) {
                        end = after_root;
                        matched = true;
                    } else if (text[after_root] == '/') {
                        auto run = parse_path_segments(text, after_root + 1, '/', 1);
                        if (run.ok) {
                            end = run.end;
                            filesystem_include_trailing_separator(text, end, '/');
                            matched = true;
                        } else {
                            end = after_root;
                            filesystem_include_trailing_separator(text, end, '/');
                            matched = true;
                        }
                    } else {
                        const auto [cp, size] = decode_codepoint(text, after_root);
                        bool reject = path_component_word(cp);
                        if (!reject && cp == '.' && after_root + size < text.size()) {
                            const auto [next_cp, next_size] = decode_codepoint(text, after_root + size);
                            (void)next_size;
                            reject = path_component_word(next_cp);
                        }
                        if (!reject) {
                            end = after_root;
                            matched = true;
                        }
                    }
                }
            }
        }
        if (matched && end > i && url_state.in_context(false)) {
            i = end;
            continue;
        }
        if (matched && end > i && filesystem_end_boundary(text, end) &&
            !url_state.in_context(false)) {
            out.emplace_back(i, end);
            i = end;
        } else {
            ++i;
        }
    }
}
} // namespace

std::shared_ptr<const Pattern::FastScanner> fast_scanner_for(std::string_view name) {
    if (name == "filesystem_path") return make_fast_scanner(scan_filesystem_paths);
    if (auto identifier = fast_scanner_identifier(name)) return identifier;
    using Factory = std::shared_ptr<const Pattern::FastScanner> (*)();
    static constexpr std::pair<std::string_view, Factory> scanners[] = {
        {"email", fast_scanner_email},
        {"bearer", fast_scanner_bearer},
        {"date_of_birth", fast_scanner_date_of_birth},
        {"pesel", fast_scanner_pesel},
        {"regon", fast_scanner_regon},
        {"ssn", fast_scanner_ssn},
        {"nip", fast_scanner_nip},
        {"ipv4", fast_scanner_ipv4},
        {"payment_card", fast_scanner_payment_card},
        {"iban", fast_scanner_iban},
    };
    for (const auto& [pattern, factory] : scanners)
        if (name == pattern) return factory();
    return nullptr;
}

GuardPtr builtin_prefilter(std::string_view name) {
    if (id::is_national_identifier(name))
        return guard([](std::string_view text, std::string_view) { return has_ascii_digit(text); });
    if (name == "private_key") return any_literal({{"PRIVATE KEY", false}});
    if (name == "email") return any_literal({{"@", false}});
    if (name == "openai") return any_literal({{"sk-", false}});
    if (name == "aws") return any_literal({{"AKIA", false}, {"ASIA", false}});
    if (name == "github") return any_literal({{"gh", false}});
    if (name == "gitlab") return any_literal({{"gl", false}});
    if (name == "azure") return any_literal({{"accountkey", true}, {"sharedaccesskey", true},
                                             {"azdo", true}, {"sig=", true}});
    if (name == "google") return any_literal({{"AIza", false}, {"ya29.", false}, {"GOCSPX-", false}});
    if (name == "api_key") return any_literal({{"sl.", true}, {"lnkd-", true}, {"fb-", true},
                                               {"sk-ant-", true}, {"pk_live_", true}, {"pk_test_", true},
                                               {"rk_live_", true}, {"rk_test_", true}, {"npm_", true},
                                               {"pypi-", true}, {"hf_", true}});
    if (name == "cookie_header") return any_literal({{"cookie", true}});
    if (name == "stripe") return any_literal({{"sk_", false}, {"rk_", false}, {"whsec_", false}});
    if (name == "connection_string")
        return any_literal({{"postgres", true}, {"mysql", true}, {"mariadb", true}, {"mongodb", true},
                            {"redis", true}, {"amqp", true}, {"mssql", true}, {"password", true},
                            {"pwd", true}});
    if (name == "github_pat") return any_literal({{"github_pat_", false}});
    if (name == "slack") return any_literal({{"xox", false}});
    if (name == "atlassian") return any_literal({{"atatt3", true}, {"atctt3", true}});
    if (name == "azure_ad_secret") return any_literal({{"q~", false}});
    if (name == "teams_webhook") return any_literal({{"webhook.office.com", true}});
    if (name == "sendgrid") return any_literal({{"sg.", true}});
    if (name == "shopify") return guard([](std::string_view text, std::string_view lowered) {
        return lowered.find("shpat_") != std::string_view::npos ||
               lowered.find("shpca_") != std::string_view::npos ||
               lowered.find("shppa_") != std::string_view::npos ||
               lowered.find("shpss_") != std::string_view::npos;
    });
    if (name == "digitalocean") return guard([](std::string_view text, std::string_view lowered) {
        return lowered.find("dop_v1_") != std::string_view::npos ||
               lowered.find("doo_v1_") != std::string_view::npos ||
               lowered.find("dor_v1_") != std::string_view::npos;
    });
    if (name == "notion") return any_literal({{"ntn_", false}});
    if (name == "linear") return any_literal({{"lin_api_", false}});
    if (name == "hashicorp") return guard([](std::string_view text, std::string_view lowered) {
        return lowered.find("hvs.") != std::string_view::npos ||
               lowered.find("hvb.") != std::string_view::npos ||
               lowered.find("hvr.") != std::string_view::npos ||
               lowered.find("atlasv1") != std::string_view::npos;
    });
    if (name == "postman") return any_literal({{"pmak-", true}});
    if (name == "square") return guard([](std::string_view text, std::string_view lowered) {
        return lowered.find("sq0atp-") != std::string_view::npos ||
               lowered.find("sq0csp-") != std::string_view::npos ||
               lowered.find("eaaa") != std::string_view::npos;
    });
    if (name == "databricks") return any_literal({{"dapi", false}});
    if (name == "grafana") return any_literal({{"glsa_", false}});
    if (name == "docker") return any_literal({{"dckr_pat_", false}});
    if (name == "doppler") return guard([](std::string_view text, std::string_view lowered) {
        return lowered.find("dp.pt.") != std::string_view::npos ||
               lowered.find("dp.st.") != std::string_view::npos ||
               lowered.find("dp.ct.") != std::string_view::npos;
    });
    if (name == "onepassword") return any_literal({{"ops_eyj", true}});
    if (name == "mailchimp") return any_literal({{"-us", false}});
    if (name == "groq") return any_literal({{"gsk_", false}});
    if (name == "perplexity") return any_literal({{"pplx-", false}});
    if (name == "mapbox") return guard([](std::string_view text, std::string_view lowered) {
        return lowered.find("pk.") != std::string_view::npos ||
               lowered.find("sk.") != std::string_view::npos;
    });
    if (name == "jwt") return any_literal({{"eyJ", false}});
    if (name == "uuid") return guard([](std::string_view text, std::string_view) {
        return text.size() >= 36 && text.find('-') != std::string_view::npos;
    });
    if (name == "cookie_pair") return guard([](std::string_view text, std::string_view lowered) {
        if (text.find('=') == std::string_view::npos || text.find(';') == std::string_view::npos)
            return false;
        return lowered.find("session") != std::string_view::npos ||
               lowered.find("sessid") != std::string_view::npos ||
               lowered.find("auth") != std::string_view::npos ||
               lowered.find("token") != std::string_view::npos ||
               lowered.find("sid") != std::string_view::npos;
    });
    if (name == "phone") return guard([](std::string_view text, std::string_view) {
        return count_ascii_digits(text) >= 7;
    });
    if (name == "ipv4") return guard([](std::string_view text, std::string_view) {
        return text.find('.') != std::string_view::npos && has_ascii_digit(text);
    });
    if (name == "ipv6") return guard([](std::string_view text, std::string_view) {
        return text.find(':') != std::string_view::npos && has_ascii_hex(text);
    });
    if (name == "mac_address") return guard([](std::string_view text, std::string_view) {
        auto hex = [](char c) { return std::isxdigit(static_cast<unsigned char>(c)) != 0; };
        auto shape = [&](std::size_t start, char separator, std::size_t width, std::size_t groups) {
            for (std::size_t group = 0; group < groups; ++group) {
                if (start + width > text.size()) return false;
                for (std::size_t i = 0; i < width; ++i)
                    if (!hex(text[start + i])) return false;
                start += width;
                if (group + 1 < groups) {
                    if (start >= text.size() || text[start] != separator) return false;
                    ++start;
                }
            }
            return true;
        };
        for (std::size_t i = 0; i < text.size();) {
            i = find_ascii_hex(text, i);
            if (i == std::string_view::npos) return false;
            if (shape(i, ':', 2, 6) || shape(i, '-', 2, 6) ||
                shape(i, ' ', 2, 6) || shape(i, '.', 4, 3)) return true;
            ++i;
        }
        return false;
    });
    if (name == "bic_swift") return guard([](std::string_view text, std::string_view) {
        return text.size() >= 8 && has_ascii_alpha_run(text, 6);
    });
    if (name == "payment_card") return guard([](std::string_view text, std::string_view) {
        return count_ascii_digits(text) >= 13;
    });
    if (name == "vin") return guard([](std::string_view text, std::string_view) {
        return has_ascii_alnum_run(text, 17);
    });
    if (name == "imei") return guard([](std::string_view text, std::string_view) {
        return has_digit_run(text, 15);
    });
    if (name == "iccid") return guard([](std::string_view text, std::string_view) {
        return has_digit_run(text, 18);
    });
    if (name == "iban") return guard([](std::string_view text, std::string_view) {
        return has_ascii_digit(text) && has_ascii_alpha(text);
    });
    if (name == "pesel") return guard([](std::string_view text, std::string_view) {
        return has_digit_run(text, 11);
    });
    if (name == "nip") return guard([](std::string_view text, std::string_view) {
        return count_ascii_digits(text) >= 10;
    });
    if (name == "regon") return guard([](std::string_view text, std::string_view) {
        return has_digit_run(text, 9);
    });
    if (name == "ssn") return guard([](std::string_view text, std::string_view) {
        return text.find('-') != std::string_view::npos && count_ascii_digits(text) >= 9;
    });
    if (name == "bearer") return any_literal({{"bearer", true}});
    if (name == "postal_address") {
        auto matcher = std::make_shared<LiteralMatcher>(std::vector<std::string>{
            "street", "st", "avenue", "ave", "road", "rd", "boulevard", "blvd", "lane", "ln",
            "drive", "dr", "court", "ct", "way", "place", "pl", "square", "sq", "terrace",
            "ter", "crescent", "cres", "circle", "cir", "parkway", "pkwy", "ul.", "al.", "aleja",
            "os.", "plac"}, true);
        return guard([matcher](std::string_view text, std::string_view lowered) {
            if (!has_ascii_digit(text) || !has_ascii_alpha(text)) return false;
            if (has_postal_code_shape(text)) return true;
            for (std::size_t i = 0; i + 6 < text.size();) {
                i = find_ascii_digit(text, i);
                if (i == std::string_view::npos || i + 6 >= text.size()) break;
                if (i && std::isdigit(static_cast<unsigned char>(text[i - 1]))) {
                    ++i;
                    continue;
                }
                std::size_t digits = 0;
                while (i + digits < text.size() &&
                       std::isdigit(static_cast<unsigned char>(text[i + digits]))) ++digits;
                if (digits == 5 && std::isspace(static_cast<unsigned char>(text[i + 5])) &&
                    (std::isalpha(static_cast<unsigned char>(text[i + 6])) != 0 ||
                     static_cast<unsigned char>(text[i + 6]) >= 0x80)) return true;
                ++i;
            }
            bool found = false;
            matcher->scan(lowered, [&](std::size_t start, std::size_t end) {
                if (found) return;
                const bool before = start == 0 ||
                    !fast_word(static_cast<unsigned char>(lowered[start - 1]));
                const bool after = end == lowered.size() ||
                    !fast_word(static_cast<unsigned char>(lowered[end]));
                if (before && after) found = true;
            });
            return found;
        });
    }
    if (name == "date_of_birth") return guard([](std::string_view text, std::string_view) {
        return has_ascii_digit(text) &&
               (text.find('-') != std::string_view::npos ||
                text.find('/') != std::string_view::npos ||
                text.find('.') != std::string_view::npos);
    });
    if (name == "filesystem_path") return any_literal({{"/users/", false}, {"/home/", false},
                                                       {"/root", false}, {":\\users\\", true},
                                                       {"\\\\", false}, {"~/", false}, {"file://", false}});
    if (name == "crypto_wallet") return guard([](std::string_view text, std::string_view) {
        auto base58 = [](unsigned char c) {
            return (c >= '1' && c <= '9') || (c >= 'A' && c <= 'H') ||
                   (c >= 'J' && c <= 'N') || (c >= 'P' && c <= 'Z') ||
                   (c >= 'a' && c <= 'k') || (c >= 'm' && c <= 'z');
        };
        for (std::size_t i = 0; i < text.size();) {
            i = find_ascii_any(text, i, "0bB13T");
            if (i == std::string_view::npos) return false;
            if (text[i] == '0' && i + 1 < text.size() && text[i + 1] == 'x') return true;
            if (text[i] == 'b' && i + 2 < text.size() &&
                text[i + 1] == 'c' && text[i + 2] == '1') return true;
            if (text[i] == 'B' && i + 2 < text.size() &&
                text[i + 1] == 'C' && text[i + 2] == '1') return true;
            if (base58(static_cast<unsigned char>(text[i])) &&
                (text[i] == '1' || text[i] == '3' || text[i] == 'T')) {
                std::size_t end = i + 1;
                while (end < text.size() && base58(static_cast<unsigned char>(text[end]))) ++end;
                const auto length = end - i;
                if ((text[i] != 'T' && length >= 25) || (text[i] == 'T' && length >= 34)) return true;
                i = end;
                continue;
            }
            ++i;
        }
        return false;
    });
    return nullptr;
}

} // namespace camo::detail
