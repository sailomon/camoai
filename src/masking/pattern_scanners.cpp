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
} // namespace

std::shared_ptr<const Pattern::FastScanner> fast_scanner_for(std::string_view name) {
    if (name == "record_id") return make_fast_scanner(scan_record_ids);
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
    if (name == "payment_card") return guard([](std::string_view text, std::string_view) {
        return count_ascii_digits(text) >= 13;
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
    return nullptr;
}

} // namespace camo::detail
