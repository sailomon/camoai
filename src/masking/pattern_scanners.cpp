// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "internal.hpp"

#include <cctype>
#include <cstddef>
#include <memory>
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

// Require a record-specific label. Generic ID, protocol and product columns
// never gain authority from nearby numbers or a shared value prefix.
bool record_label(Cell label) {
    static const RE2 labels(R"((?i)(customer|patient|invoice|case|record|policy|member|claim)[ _-]*(id|identifier|number|no|reference|ref|code|file)?)");
    return RE2::FullMatch(label, labels);
}

void scan_record_layouts(Cell text, std::vector<Detection>& out) {
    struct Column {
        bool header = false;
        Cell label, pending;
        bool confirmed = false;
    };
    std::vector<Column> columns;
    std::vector<Cell> cells;
    char delimiter = 0;
    auto emit = [&](Cell value) {
        const auto start = static_cast<std::size_t>(value.data() - text.data());
        out.emplace_back(start, start + value.size());
    };
    for (Cell rest = text; !rest.empty();) {
        const auto newline = rest.find('\n');
        auto line = rest.substr(0, newline);
        rest.remove_prefix(newline == Cell::npos ? rest.size() : newline + 1);
        if (line.empty() || line.size() > 8192 || line.contains('"') || line.contains("\\|")) {
            columns.clear();
            continue;
        }
        const auto split = line.find_first_of("|,;\t");
        const char sep = split == Cell::npos ? 0 : line[split];
        cells.clear();
        for (;;) {
            const auto end = sep ? line.find(sep) : Cell::npos;
            cells.push_back(trim_cell(line.substr(0, end)));
            if (end == Cell::npos || cells.size() > 64) break;
            line.remove_prefix(end + 1);
        }
        if (cells.size() > 64) {
            columns.clear();
            continue;
        }
        if (delimiter != sep || columns.size() != cells.size()) {
            delimiter = sep;
            columns.assign(cells.size(), {});
        }
        if (sep == '|' && std::all_of(cells.begin(), cells.end(), [](Cell c) {
                return c.empty() || (c.contains("---") && c.find_first_not_of("-:") == Cell::npos);
            })) continue;
        if (std::any_of(cells.begin(), cells.end(), record_label)) {
            for (std::size_t i = 0; i < cells.size(); ++i) {
                columns[i] = {};
                columns[i].header = record_label(cells[i]);
            }
            continue;
        }
        for (std::size_t i = 0; i < cells.size(); ++i) {
            auto& col = columns[i];
            auto value = cells[i];
            // Missing data in a delimited row leaves the column's evidence intact.
            if (sep && col.header && value.empty()) continue;
            const auto marker = value.find_first_of(":=");
            if (marker != Cell::npos) {
                const auto label = trim_cell(value.substr(0, marker));
                if (label != col.label) col = {};
                if (!record_label(label)) continue;
                col.label = label;
                value = trim_cell(value.substr(marker + 1));
            } else if (!col.header) {
                col = {};
                continue;
            }
            if (!validate_record_id(value, 0, value.size()) || !std::isalnum(static_cast<unsigned char>(value.front())) ||
                !std::isalnum(static_cast<unsigned char>(value.back()))) {
                col = {};
                continue;
            }
            if (!col.confirmed && col.pending.empty()) {
                col.pending = value;
                continue;
            }
            if (!col.confirmed) emit(col.pending);
            col.confirmed = true;
            emit(value);
        }
    }
}

void scan_record_ids(Cell text, Cell, std::vector<Detection>& out) {
    static const RE2 prose(record_id_expression());
    Cell rest = text, match, value;
    while (RE2::FindAndConsume(&rest, prose, &match, &value)) {
        const auto start = static_cast<std::size_t>(value.data() - text.data());
        if (validate_record_id(text, start, start + value.size())) out.emplace_back(start, start + value.size());
    }
    // Court application numbers ("application no. 10424/05", "file nos.
    // 36529/97 and 37393/97") are record identifiers without an alphanumeric
    // prefix. Require the application/file label and a list of values so
    // ordinary dates such as 12/05/2024 or isolated fractions stay intact.
    static const RE2 applications(
        R"RE((?i)\b(?:applications?|appl?\.?|files?\s+(?:numbers?|nos?\.?))(?:\s*\(?\s*(?:numbers?|nos?\.?)?\s*)((?:\b\d{1,6}/\d{2}\b(?:(?:\s*,\s*(?:and\s+)?|\s+and\s+)\b\d{1,6}/\d{2}\b)*)))RE");
    static const RE2 application_value(R"RE((\b\d{1,6}/\d{2}\b))RE");
    Cell application_rest = text, numbers, number;
    while (RE2::FindAndConsume(&application_rest, applications, &numbers)) {
        Cell values = numbers;
        while (RE2::FindAndConsume(&values, application_value, &number)) {
            const auto start = static_cast<std::size_t>(number.data() - text.data());
            const auto end = start + number.size();
            if (!entity_boundaries(text, start, end)) continue;
            if ((start && text[start - 1] == '/') || (end < text.size() && text[end] == '/')) continue;
            if (validate_record_id(text, start, end)) out.emplace_back(start, end);
        }
    }
    if (text.contains('\n')) scan_record_layouts(text, out);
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

bool path_list_separator(std::string_view text, std::size_t pos, uint32_t cp) {
    const std::size_t next = pos + 1;
    if (next >= text.size()) return false;
    const auto next_char = text[next];
    if (cp == ':') return next_char == '/' || next_char == '\\';
    if (cp == ';') {
        if (next_char == '/' || next_char == '\\') return true;
        return next + 2 < text.size() &&
               std::isalpha(static_cast<unsigned char>(next_char)) != 0 &&
               text[next + 1] == ':' && (text[next + 2] == '\\' || text[next + 2] == '/');
    }
    return false;
}

struct PathComponent {
    std::size_t next = 0;
    std::size_t end = 0;
    bool ok = false;
    bool separated = false;
};

PathComponent parse_path_component(std::string_view text, std::size_t start, char separator) {
    PathComponent result;
    if (start >= text.size()) return result;
    const auto [first_cp, first_size] = decode_codepoint(text, start);
    (void)first_size;
    if (first_cp == ' ' || first_cp == ',' || first_cp == ')' || first_cp == ']') return result;
    std::size_t pos = start;
    while (pos < text.size()) {
        if (text[pos] == separator) break;
        const auto [cp, size] = decode_codepoint(text, pos);
        if (!path_component_char(cp)) break;
        if ((cp == ':' || cp == ';') && path_list_separator(text, pos, cp)) break;
        pos += size;
    }
    const std::size_t raw_end = pos;
    if (raw_end == start) return result;
    const bool separated = raw_end < text.size() && text[raw_end] == separator;
    result.next = separated ? raw_end + 1 : raw_end;
    result.separated = separated;
    std::size_t end = raw_end;
    if (!separated) {
        for (std::size_t i = start; i < end;) {
            const auto [cp, size] = decode_codepoint(text, i);
            if ((cp == '.' || cp == ',' || cp == ';' || cp == ':' || cp == '!' || cp == '?') &&
                i + size < end && text[i + size] == ' ') {
                end = i;
                break;
            }
            i += size;
        }
        const auto first_space = text.find(' ', start);
        if (first_space != std::string_view::npos && first_space < end) {
            bool keep_spaces = true;
            std::size_t i = first_space + 1;
            while (i < end) {
                while (i < end && text[i] == ' ') ++i;
                if (i >= end) break;
                const std::size_t word_start = i;
                while (i < end && text[i] != ' ') ++i;
                const auto [cp, size] = decode_codepoint(text, word_start);
                (void)size;
                bool continues = cp == '(' || cp == '.' ||
                    (cp < 0x80 && (std::isupper(static_cast<unsigned char>(cp)) ||
                                   std::isdigit(static_cast<unsigned char>(cp)))) ||
                    cp >= 0x80;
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
                    keep_spaces = false;
                    break;
                }
            }
            if (!keep_spaces) end = first_space;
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
    if (end <= start) return result;
    bool has_word = false;
    for (std::size_t i = start; i < end;) {
        const auto [cp, size] = decode_codepoint(text, i);
        if (path_component_word(cp)) {
            has_word = true;
            break;
        }
        i += size;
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
                                 std::size_t minimum) {
    PathSegments result;
    while (pos < text.size() && text[pos] == separator) ++pos;
    std::size_t count = 0;
    std::size_t last_end = pos;
    while (pos < text.size()) {
        auto component = parse_path_component(text, pos, separator);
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

bool filesystem_url_context(std::string_view text, std::size_t start) {
    std::size_t pos = start;
    while (pos > 0) {
        const auto c = static_cast<unsigned char>(text[pos - 1]);
        if (std::isspace(c) || c == '"' || c == '\'' || c == '{' || c == '}' || c == '<' ||
            c == '>')
            break;
        if (text[pos - 1] == ':' && text[pos] == '/' &&
            (pos + 1 >= text.size() || text[pos + 1] != '/'))
            break;
        --pos;
    }
    const auto window = text.substr(pos, start - pos);
    const auto scheme = window.find("://");
    if (scheme == std::string_view::npos) return false;
    for (std::size_t i = scheme + 3; i < window.size(); ++i) {
        if (window[i] != ',') continue;
        const auto tail = window.substr(i + 1);
        if (tail.find('=') != std::string_view::npos &&
            tail.find('/') == std::string_view::npos &&
            window.substr(0, i).find('?') == std::string_view::npos)
            return false;
    }
    return true;
}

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

bool filesystem_drive_users(std::string_view text, std::size_t pos, std::size_t& after) {
    if (pos + 9 > text.size()) return false;
    if (!std::isalpha(static_cast<unsigned char>(text[pos])) || text[pos + 1] != ':' ||
        text[pos + 2] != '\\' || !path_iequals(text, pos + 3, "Users") ||
        text[pos + 8] != '\\')
        return false;
    after = pos + 9;
    return true;
}

void scan_filesystem_paths(std::string_view text, std::string_view, std::vector<Detection>& out) {
    for (std::size_t i = 0; i < text.size();) {
        std::size_t end = 0;
        bool matched = false;
        if (filesystem_start_boundary(text, i)) {
            const bool extended = i + 4 <= text.size() &&
                (text.substr(i, 4) == "\\\\?\\" || text.substr(i, 4) == "\\\\.\\");
            if (extended) {
                const std::size_t pos = i + 4;
                std::size_t after = 0;
                if (filesystem_drive_users(text, pos, after)) {
                    auto run = parse_path_segments(text, after, '\\', 1);
                    if (run.ok) {
                        end = run.end;
                        matched = true;
                    }
                } else if (path_iequals(text, pos, "UNC\\")) {
                    auto run = parse_path_segments(text, pos + 4, '\\', 3);
                    if (run.ok) {
                        end = run.end;
                        matched = true;
                    }
                }
            } else {
                std::size_t after = 0;
                if (filesystem_drive_users(text, i, after)) {
                    auto run = parse_path_segments(text, after, '\\', 1);
                    if (run.ok) {
                        end = run.end;
                        matched = true;
                    }
                } else if (i + 1 < text.size() && text[i] == '\\' && text[i + 1] == '\\') {
                    auto run = parse_path_segments(text, i + 2, '\\', 3);
                    if (run.ok) {
                        end = run.end;
                        matched = true;
                    }
                } else if (text.compare(i, 7, "/Users/") == 0) {
                    auto run = parse_path_segments(text, i + 7, '/', 1);
                    if (run.ok) {
                        end = run.end;
                        matched = true;
                    }
                } else if (text.compare(i, 6, "/home/") == 0) {
                    auto run = parse_path_segments(text, i + 6, '/', 1);
                    if (run.ok) {
                        end = run.end;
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
                            matched = true;
                        } else {
                            end = after_root;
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
        if (matched && end > i && filesystem_end_boundary(text, end) &&
            !filesystem_url_context(text, i)) {
            out.emplace_back(i, end);
            i = end;
        } else {
            ++i;
        }
    }
}
} // namespace

std::shared_ptr<const Pattern::FastScanner> fast_scanner_for(std::string_view name) {
    if (name == "record_id") return make_fast_scanner(scan_record_ids);
    if (name == "filesystem_path") return make_fast_scanner(scan_filesystem_paths);
    using Factory = std::shared_ptr<const Pattern::FastScanner> (*)();
    static constexpr std::pair<std::string_view, Factory> scanners[] = {
        {"email", fast_scanner_email},
        {"bearer", fast_scanner_bearer},
        {"payment_code", fast_scanner_payment_code},
        {"date_of_birth", fast_scanner_date_of_birth},
        {"pesel", fast_scanner_pesel},
        {"regon", fast_scanner_regon},
        {"ssn", fast_scanner_ssn},
        {"nip", fast_scanner_nip},
        {"ipv4", fast_scanner_ipv4},
        {"payment_card", fast_scanner_payment_card},
        {"phone", fast_scanner_phone},
        {"iban", fast_scanner_iban},
    };
    for (const auto& [pattern, factory] : scanners)
        if (name == pattern) return factory();
    return nullptr;
}

GuardPtr builtin_prefilter(std::string_view name) {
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
    if (name == "jwt") return any_literal({{"eyJ", false}});
    if (name == "phone") return guard([](std::string_view text, std::string_view) {
        return (text.find('+') != std::string_view::npos || text.find("00") != std::string_view::npos) &&
               count_ascii_digits(text) >= 2;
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
        for (std::size_t i = 0; i < text.size(); ++i) {
            if (!hex(text[i])) continue;
            if (shape(i, ':', 2, 6) || shape(i, '-', 2, 6) || shape(i, '.', 4, 3)) return true;
        }
        return false;
    });
    if (name == "bic_swift") return guard([](std::string_view text, std::string_view) {
        if (text.size() < 8) return false;
        std::size_t run = 0;
        for (unsigned char c : text) {
            if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
                if (++run >= 6) return true;
            } else {
                run = 0;
            }
        }
        return false;
    });
    if (name == "payment_card") return guard([](std::string_view text, std::string_view) {
        return count_ascii_digits(text) >= 13;
    });
    if (name == "vin") return guard([](std::string_view text, std::string_view) {
        std::size_t run = 0;
        for (unsigned char c : text) {
            if (std::isalnum(c) != 0) {
                if (++run >= 17) return true;
            } else {
                run = 0;
            }
        }
        return false;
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
    if (name == "prose_secret") return any_literal({{"password", true}, {"passwd", true}, {"pwd", true},
                                                    {"passphrase", true}, {"passcode", true}, {"pin", true},
                                                    {"cvv", true}, {"cvc", true}, {"secret", true},
                                                    {"security", true}});
    if (name == "payment_code") return any_literal({{"pin", true}, {"security", true}, {"cvv", true},
                                                    {"cvc", true}});
    if (name == "postal_address") {
        auto matcher = std::make_shared<LiteralMatcher>(std::vector<std::string>{
            "street", "st", "avenue", "ave", "road", "rd", "boulevard", "blvd", "lane", "ln",
            "drive", "dr", "court", "ct", "way", "place", "pl", "square", "sq", "terrace",
            "ter", "crescent", "cres", "circle", "cir", "parkway", "pkwy", "ul.", "al.", "aleja",
            "os.", "plac"}, true);
        return guard([matcher](std::string_view text, std::string_view lowered) {
            if (!has_ascii_digit(text) || !has_ascii_alpha(text)) return false;
            if (has_postal_code_shape(text)) return true;
            for (std::size_t i = 0; i + 6 < text.size(); ++i) {
                if (i && std::isdigit(static_cast<unsigned char>(text[i - 1]))) continue;
                std::size_t digits = 0;
                while (i + digits < text.size() &&
                       std::isdigit(static_cast<unsigned char>(text[i + digits]))) ++digits;
                if (digits == 5 && std::isspace(static_cast<unsigned char>(text[i + 5])) &&
                    (std::isalpha(static_cast<unsigned char>(text[i + 6])) != 0 ||
                     static_cast<unsigned char>(text[i + 6]) >= 0x80)) return true;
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
    if (name == "date_of_birth") return any_literal({{"date of birth", true}, {"dob", true}, {"born", true},
                                                     {"birth", true}, {"urodzen", true}, {"urodz", true},
                                                     {"ur.", true}});
    if (name == "record_id") return any_literal({{"customer", true}, {"invoice", true}, {"patient", true},
                                                 {"case", true}, {"record", true}, {"policy", true},
                                                 {"member", true}, {"claim", true}, {"order", true}});
    if (name == "filesystem_path") return any_literal({{"/users/", false}, {"/home/", false},
                                                       {"/root", false}, {":\\users\\", true},
                                                       {"\\\\", false}});
    return nullptr;
}

} // namespace camo::detail
