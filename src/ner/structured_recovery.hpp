// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include "masking/byte_kernels.hpp"
#include "ner/ner.hpp"

#include <re2/re2.h>

#include <algorithm>
#include <cctype>
#include <cstddef>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace camo::detail {

struct StructuredCandidate {
    std::string context;
    std::size_t focus_start = 0;
    std::size_t focus_end = 0;
    std::size_t value_start = 0;
};

namespace structured_detail {

#ifdef CAMOAI_TEST_INTERNALS
inline thread_local std::size_t structured_scan_chars = 0;
#endif

inline std::string_view trim_spaces(std::string_view value) {
    while (!value.empty() && std::isspace(static_cast<unsigned char>(value.front())))
        value.remove_prefix(1);
    while (!value.empty() && std::isspace(static_cast<unsigned char>(value.back())))
        value.remove_suffix(1);
    return value;
}

template<class String>
inline std::string ascii_lower(String value) {
    std::string result(value.begin(), value.end());
    if (result.size() >= simd::kMinBytes) {
        (void)simd::ascii_lower_inplace(result.data(), result.size());
        return result;
    }
    for (auto& c : result)
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    return result;
}

inline bool is_connector(std::string_view word) {
    static const std::set<std::string_view> words{
        "al", "ben", "bint", "da", "das", "de", "del", "della", "den", "der",
        "di", "do", "dos", "du", "e", "el", "i", "ibn", "la", "le", "les", "op",
        "san", "santa", "ten", "ter", "van", "von", "y", "zu", "zum", "zur"};
    return words.contains(word);
}

inline bool is_title(std::string_view word) {
    static const std::set<std::string_view> words{
        "dame", "dipl", "don", "dona", "dr", "drs", "fru", "fr", "herr", "frau",
        "ing", "madame", "mademoiselle", "mag", "mgr", "miss", "monsieur", "mr",
        "mrs", "ms", "pan", "pani", "prof", "rev", "señor", "señora", "senor",
        "senora", "signor", "signora", "sir", "st"};
    return words.contains(word);
}

inline bool is_suffix(std::string_view word) {
    static const std::set<std::string_view> words{
        "cpa", "esq", "ii", "iii", "iv", "jr", "mba", "md", "pe", "phd", "rn",
        "sr", "v"};
    return words.contains(word);
}

inline bool is_non_person_term(std::string_view word) {
    static const std::set<std::string_view> words{
        "ab", "address", "adres", "adresa", "adresse", "adress", "adresse",
        "ag", "agency", "airlines", "anschrift", "aps", "association", "azienda",
        "bank", "banks", "bv", "building", "business", "capital", "city",
        "college", "company", "consulting", "corp", "corporation", "co",
        "country", "court", "department", "direccion", "dirección", "distribution",
        "drive", "empresa", "energies", "endereco", "endereço", "enterprises",
        "factory", "firma", "floor", "foundation", "fund", "gesellschaft", "gmbh",
        "global", "group", "holding", "holdings", "hospital", "hotel", "house",
        "inc", "incorporated", "industries", "institute", "insurance",
        "international", "investments", "kft", "kg", "labs", "lane", "limited",
        "lines", "llc", "llp", "logistics", "ltd", "management", "media", "motors",
        "nv", "ohg", "oy", "partners", "pharma", "place", "plc", "plaza", "road",
        "sarl", "sas", "sa", "school", "services", "ship", "shipping", "shop",
        "sl", "societe", "société", "solutions", "spa", "srl", "spółka",
        "spolka", "store", "street", "studio", "supply", "systems", "technologies",
        "trading", "trust", "ug", "university", "ventures", "vessel", "works",
        "straße", "strasse", "suite", "apt", "apartment", "by", "swift", "bic",
        "iban", "vat", "tax", "email", "phone", "mobile", "fax", "currency",
        "amount", "total", "date", "time", "code", "type", "status", "number",
        "id", "reference", "description", "notes", "note", "reason", "product",
        "item", "file", "document", "table", "column", "field", "port",
        "department", "project", "role", "title", "position", "job", "salary",
        "price", "cost", "balance", "card", "routing", "branch"};
    return words.contains(word);
}

inline bool starts_upper(std::string_view word) {
    static const RE2 upper(R"(^[\p{Lu}\p{Lt}\p{Lo}])");
    return RE2::PartialMatch(word, upper);
}

inline std::size_t letter_count(std::string_view word) {
    std::size_t count = 0;
    for (unsigned char c : word)
        if ((c & 0xC0) != 0x80) ++count;
    return count;
}

inline std::string display_key(std::string_view key) {
    std::string result;
    bool pending_space = false;
    for (unsigned char c : key) {
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
            (c >= '0' && c <= '9') || c >= 0x80) {
            if (pending_space && !result.empty()) result.push_back(' ');
            pending_space = false;
            result.push_back(static_cast<char>(c >= 'A' && c <= 'Z' ? c - 'A' + 'a' : c));
        } else {
            pending_space = true;
        }
    }
    return result;
}

inline std::vector<std::string> key_words(std::string_view key) {
    std::vector<std::string> words;
    std::string current;
    for (unsigned char c : key) {
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
            (c >= '0' && c <= '9') || c >= 0x80) {
            current.push_back(static_cast<char>(c >= 'A' && c <= 'Z' ? c - 'A' + 'a' : c));
        } else if (!current.empty()) {
            words.push_back(std::move(current));
            current.clear();
        }
    }
    if (!current.empty()) words.push_back(std::move(current));
    return words;
}

inline const std::set<std::string_view>& person_role_words() {
    static const std::set<std::string_view> roles{
        "agent", "applicant", "attn", "attendee", "beneficiary", "borrower",
        "buyer", "client", "consignee", "consignatario", "contact", "contacto",
        "contractor", "creditor", "crediteur", "créditeur", "créancier", "creancier",
        "debtor", "debiteur", "débitur", "deudor", "destinatario", "destinataire",
        "driver", "employee", "employe", "employé", "empleado", "empfänger",
        "empfanger", "expediteur", "expéditeur", "expeditor", "fluggast",
        "foreman", "guarantor", "guardian", "holder", "insured", "kunde",
        "klient", "kontoinhaber", "lender", "manager", "member", "mitarbeiter",
        "nabywca", "notify", "odbiorca", "ordering", "owner", "pasajero",
        "passager", "passenger", "passeggero", "pasażer", "pasazer", "patient",
        "payee", "payer", "pembeli", "person", "posiadacz", "pracownik",
        "purchaser", "receiver", "recipient", "remitente", "remitter",
        "representative", "richiedente", "seller", "sender", "shipper",
        "signatory", "solicitante", "spouse", "student", "subscriber",
        "sprzedawca", "supplier", "titulaire", "titolare", "traveler", "traveller",
        "venditore", "vendedor", "vendor", "verkäufer", "verkaufer", "vendeur",
        "wnioskodawca", "absender", "acheteur", "acquirente", "beneficiario",
        "begünstigter", "begunstigter", "beneficiaire", "bénéficiaire"};
    return roles;
}

inline bool is_person_role_key(std::string_view key) {
    const auto words = key_words(key);
    for (const auto& word : words)
        if (person_role_words().contains(word)) return true;
    for (std::size_t i = 0; i + 1 < words.size(); ++i) {
        if (words[i] == "notify" && words[i + 1] == "party") return true;
        if (words[i] == "order" && (words[i + 1] == "party" || words[i + 1] == "customer"))
            return true;
        if (words[i] == "care" && words[i + 1] == "of") return true;
        if (words[i] == "emergency" && words[i + 1] == "contact") return true;
    }
    return false;
}

inline bool is_person_field_key(std::string_view key) {
    const auto words = key_words(key);
    if (words.empty()) return false;
    for (const auto& word : words)
        if (is_non_person_term(word)) return false;

    static const std::set<std::string_view> name_parts{
        "apellido", "apellidos", "achternaam", "cognome", "cognom", "efternavn",
        "efternamn", "etunimi", "family", "first", "forename", "fornavn", "fornamn",
        "full", "fullname", "familyname", "firstname", "given", "givenname", "ime",
        "imie", "imię", "ism", "jmeno", "jméno", "krestni", "křestní", "last",
        "lastname", "middle", "middlename", "name", "nachname", "nazwisko", "nom",
        "nombre", "nome", "prezime", "prijmeni", "příjmení", "prenom", "prénom",
        "sukunimi", "surname", "vorname"};
    for (const auto& word : words)
        if (name_parts.contains(word) || person_role_words().contains(word)) return true;
    return false;
}

inline bool valid_value_chars(std::string_view value) {
    if (value.size() >= simd::kMinBytes) return simd::valid_person_value_chars(value);
    for (unsigned char c : value) {
        if (c >= 0x80) continue;
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
            c == ' ' || c == '\'' || c == '-' || c == '.' || c == '`') continue;
        return false;
    }
    return true;
}

} // namespace structured_detail

inline bool looks_like_person_value(std::string_view raw) {
    using namespace structured_detail;
    const auto value = trim_spaces(raw);
    if (value.size() < 2 || value.size() > 96 || !valid_value_chars(value)) return false;
    static const RE2 token(R"(([\p{L}\p{M}]+(?:['’\-‐][\p{L}\p{M}]+)*\.?))");
    std::string_view remaining = value;
    std::size_t words = 0;
    std::size_t letters = 0;
    bool substantive = false;
    bool has_ascii_lower = false;
    bool has_ascii_upper = false;
    while (true) {
        while (!remaining.empty() && remaining.front() == ' ') remaining.remove_prefix(1);
        if (remaining.empty()) break;
        std::string_view word;
        if (!RE2::Consume(&remaining, token, &word)) return false;
        std::string lower = ascii_lower(word);
        bool period = !lower.empty() && lower.back() == '.';
        if (period) lower.pop_back();
        if (is_title(lower) || is_suffix(lower)) continue;
        if (is_connector(lower) && !starts_upper(word)) continue;
        if (!starts_upper(word)) return false;
        if (is_non_person_term(lower)) return false;
        ++words;
        letters += letter_count(lower);
        substantive = true;
        for (unsigned char c : word) {
            if (c >= 'a' && c <= 'z') has_ascii_lower = true;
            if (c >= 'A' && c <= 'Z') has_ascii_upper = true;
        }
    }
    if (!substantive || letters < 2 || words > 8) return false;
    if (words == 1 && letters <= 4 && has_ascii_upper && !has_ascii_lower) return false;
    return true;
}

inline std::vector<StructuredCandidate> plan_structured_candidates(
    std::string_view text) {
    using namespace structured_detail;

    struct Range { std::size_t start = 0; std::size_t end = 0; };
    struct ParsedField { Range range; };
    using ParsedRecord = std::vector<ParsedField>;

    auto trim_range = [&](std::size_t start, std::size_t end) -> Range {
        while (start < end && std::isspace(static_cast<unsigned char>(text[start]))) ++start;
        while (end > start && std::isspace(static_cast<unsigned char>(text[end - 1]))) --end;
        return {start, end};
    };
    auto parse_delimited = [&](char delimiter, std::size_t max_records = 512,
                               std::size_t total_record_cap = 512,
                               std::size_t min_score = 0) -> std::vector<ParsedRecord> {
        std::vector<ParsedRecord> records;
        std::size_t pos = 0;
        std::size_t width = 0;
        std::size_t consistent = 0;
#ifdef CAMOAI_TEST_INTERNALS
        auto count_scan = [&](std::size_t n) { structured_scan_chars += n; };
#else
        auto count_scan = [](std::size_t) {};
#endif
        while (pos < text.size() && records.size() < max_records) {
            ParsedRecord record;
            bool nonempty = false;
            while (true) {
                std::size_t q = pos;
                while (q < text.size() && text[q] != delimiter && text[q] != '\n' &&
                       text[q] != '\r' && (text[q] == ' ' || text[q] == '\t')) ++q;
                count_scan(q - pos);
                Range content{pos, pos};
                if (q < text.size() && text[q] == '"') {
                    const auto begin = q + 1;
                    std::size_t j = begin;
                    bool closed = false;
                    while (j < text.size()) {
                        if (text[j] == '"') {
                            if (j + 1 < text.size() && text[j + 1] == '"') {
                                j += 2;
                                continue;
                            }
                            closed = true;
                            break;
                        }
                        ++j;
                    }
                    count_scan(j - begin);
                    content = {begin, j};
                    pos = closed ? j + 1 : text.size();
                    const auto skip_start = pos;
                    while (pos < text.size() && text[pos] != delimiter && text[pos] != '\n' &&
                           text[pos] != '\r') ++pos;
                    count_scan(pos - skip_start);
                } else {
                    std::size_t j = q;
                    while (j < text.size() && text[j] != delimiter && text[j] != '\n' &&
                           text[j] != '\r') ++j;
                    count_scan(j - q);
                    content = {pos, j};
                    pos = j;
                }
                content = trim_range(content.start, content.end);
                if (content.start < content.end) nonempty = true;
                record.push_back({content});
                if (pos < text.size() && text[pos] == delimiter) {
                    ++pos;
                    continue;
                }
                if (pos < text.size() && text[pos] == '\r') ++pos;
                if (pos < text.size() && text[pos] == '\n') ++pos;
                break;
            }
            if (nonempty) {
                if (records.empty()) width = record.size();
                if (record.size() == width) ++consistent;
                records.push_back(std::move(record));
                if (min_score != 0 && width != 0) {
                    const std::size_t remaining_cap =
                        total_record_cap > records.size() ? total_record_cap - records.size() : 0;
                    if ((consistent + remaining_cap) * width <= min_score) return {};
                }
            }
        }
        return records;
    };

    std::vector<StructuredCandidate> candidates;
    std::set<std::pair<std::size_t, std::size_t>> seen_values;
    auto add_candidate = [&](std::string context, std::size_t focus_start,
                             std::size_t focus_end, std::size_t value_start) {
        if (candidates.size() >= 128 || focus_start >= focus_end ||
            focus_end > context.size()) return;
        const auto value = std::string_view(context).substr(focus_start, focus_end - focus_start);
        if (!looks_like_person_value(value)) return;
        const auto value_end = value_start + (focus_end - focus_start);
        if (!seen_values.insert({value_start, value_end}).second) return;
        candidates.push_back({std::move(context), focus_start, focus_end, value_start});
    };

    // Delimited tables: recover cells whose header has person/name semantics.
    constexpr char delimiters[] = {',', ';', '\t', '|'};
    bool delimiter_present[4] = {false, false, false, false};
    std::size_t content_line_count = 0;
    bool line_has_content = false;
    for (unsigned char c : text) {
        if (c == '\r' || c == '\n') {
            if (line_has_content) ++content_line_count;
            line_has_content = false;
            continue;
        }
        if (!std::isspace(c)) line_has_content = true;
        switch (c) {
        case ',': delimiter_present[0] = true; break;
        case ';': delimiter_present[1] = true; break;
        case '\t': delimiter_present[2] = true; break;
        case '|': delimiter_present[3] = true; break;
        default: break;
        }
    }
    if (line_has_content) ++content_line_count;

    char best_delimiter = 0;
    std::size_t best_score = 0;
    std::vector<ParsedRecord> best_records;
    const std::size_t record_cap = std::min<std::size_t>(content_line_count, 512);
    if (record_cap >= 2) {
        for (std::size_t d = 0; d < 4; ++d) {
            if (!delimiter_present[d]) continue;
            const char delimiter = delimiters[d];
            const auto header = parse_delimited(delimiter, 1);
            if (header.empty() || header.front().size() < 2) continue;
            const auto header_width = header.front().size();
            if (best_score != 0 && record_cap * header_width <= best_score) continue;
            auto records = parse_delimited(delimiter, 512, record_cap, best_score);
            if (records.size() < 2) continue;
            const auto width = records.front().size();
            if (width < 2) continue;
            std::size_t consistent = 0;
            for (const auto& record : records)
                if (record.size() == width) ++consistent;
            if (consistent < 2 || consistent * 2 < records.size()) continue;
            const auto score = consistent * width;
            if (score > best_score) {
                best_score = score;
                best_delimiter = delimiter;
                best_records = std::move(records);
            }
        }
    }
    if (best_delimiter != 0 && best_records.size() >= 2) {
        const auto& header = best_records.front();
        std::vector<bool> person_column(header.size(), false);
        std::vector<std::string> labels(header.size());
        for (std::size_t column = 0; column < header.size(); ++column) {
            const auto key = text.substr(header[column].range.start,
                                         header[column].range.end - header[column].range.start);
            if (!is_person_field_key(key)) continue;
            person_column[column] = true;
            labels[column] = display_key(key);
        }
        for (std::size_t row = 1; row < best_records.size(); ++row) {
            const auto& record = best_records[row];
            for (std::size_t column = 0; column < record.size() && column < header.size(); ++column) {
                if (!person_column[column]) continue;
                const auto range = record[column].range;
                if (range.start >= range.end) continue;
                const auto value = text.substr(range.start, range.end - range.start);
                if (value.find(' ') == std::string_view::npos &&
                    value.find('\t') == std::string_view::npos) continue;
                if (!looks_like_person_value(value)) continue;
                std::string context = labels[column] + ": ";
                const auto focus_start = context.size();
                context.append(value);
                add_candidate(std::move(context), focus_start,
                              focus_start + value.size(), range.start);
            }
        }
    }

    // Key/value and party blocks.
    for (std::size_t line_start = 0; line_start < text.size();) {
        std::size_t line_end = text.find('\n', line_start);
        if (line_end == std::string_view::npos) line_end = text.size();
        std::size_t line_stop = line_end;
        if (line_stop > line_start && text[line_stop - 1] == '\r') --line_stop;
        const auto trimmed_line = trim_range(line_start, line_stop);
        if (trimmed_line.start >= trimmed_line.end) {
            line_start = line_end < text.size() ? line_end + 1 : text.size();
            continue;
        }
        std::size_t separator = line_start;
        while (separator < line_stop && text[separator] != ':' && text[separator] != '=') ++separator;
        if (separator < line_stop && separator - line_start <= 48 &&
            !(text[trimmed_line.start] == ':')) {
            const auto key_range = trim_range(line_start, separator);
            const auto key = text.substr(key_range.start, key_range.end - key_range.start);
            bool allowed_key = key.size() >= 1 && key.size() <= 48;
            for (std::size_t i = 0; allowed_key && i < key.size(); ++i) {
                const unsigned char c = key[i];
                if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                    (c >= '0' && c <= '9') || c >= 0x80 || c == ' ' || c == '_' ||
                    c == '-' || c == '.' || c == '/') continue;
                allowed_key = false;
            }
            if (allowed_key && is_person_field_key(key)) {
                const auto value_range = trim_range(separator + 1, line_stop);
                if (value_range.start < value_range.end) {
                    const auto value = text.substr(value_range.start,
                                                   value_range.end - value_range.start);
                    const bool multiword = value.find(' ') != std::string_view::npos ||
                        value.find('\t') != std::string_view::npos;
                    if ((multiword || is_person_role_key(key)) &&
                        looks_like_person_value(value)) {
                        std::string context(text.substr(line_start, line_stop - line_start));
                        add_candidate(std::move(context), value_range.start - line_start,
                                      value_range.end - line_start, value_range.start);
                    }
                }
            }
        }

        // SWIFT/MT-style tagged records: evaluate each slash-delimited component
        // with the tag line as context.
        std::size_t tag = trimmed_line.start;
        if (text[tag] == ':' && tag + 4 < line_stop && text[tag + 1] >= '0' &&
            text[tag + 1] <= '9' && text[tag + 2] >= '0' && text[tag + 2] <= '9') {
            std::size_t after = tag + 3;
            if (after < line_stop && text[after] >= 'A' && text[after] <= 'Z') ++after;
            if (after < line_stop && text[after] == ':') {
                std::size_t component_start = after + 1;
                for (std::size_t pos = component_start; pos <= line_stop; ++pos) {
                    if (pos != line_stop && text[pos] != '/') continue;
                    const auto range = trim_range(component_start, pos);
                    if (range.start < range.end) {
                        const auto value = text.substr(range.start, range.end - range.start);
                        if (value.find(' ') != std::string_view::npos &&
                            looks_like_person_value(value)) {
                            std::string context(text.substr(line_start,
                                                            line_stop - line_start));
                            add_candidate(std::move(context), range.start - line_start,
                                          range.end - line_start, range.start);
                        }
                    }
                    component_start = pos + 1;
                }
            }
        }

        // EDIFACT-style segments: split components and evaluate plausible names
        // in isolation so surrounding codes and numbers do not dilute the model.
        std::size_t segment = trimmed_line.start;
        while (segment < line_stop && (text[segment] == '\'' || text[segment] == '"')) ++segment;
        if (segment + 4 <= line_stop &&
            text[segment] >= 'A' && text[segment] <= 'Z' &&
            text[segment + 1] >= 'A' && text[segment + 1] <= 'Z' &&
            text[segment + 2] >= 'A' && text[segment + 2] <= 'Z' &&
            text[segment + 3] == '+') {
            std::size_t component_start = segment;
            for (std::size_t pos = segment; pos <= line_stop; ++pos) {
                const bool boundary = pos == line_stop || text[pos] == '+' || text[pos] == ':' ||
                    text[pos] == '*' || text[pos] == '\'';
                if (!boundary) continue;
                std::size_t start = component_start;
                std::size_t end = pos;
                while (start < end && std::isspace(static_cast<unsigned char>(text[start])))
                    ++start;
                while (end > start && (std::isspace(static_cast<unsigned char>(text[end - 1])) ||
                                       text[end - 1] == '\'' || text[end - 1] == '"')) --end;
                if (start < end) {
                    const auto value = text.substr(start, end - start);
                    if (value.find(' ') != std::string_view::npos &&
                        looks_like_person_value(value)) {
                        add_candidate(std::string(value), 0, value.size(), start);
                    }
                }
                component_start = pos + 1;
            }
        }
        line_start = line_end < text.size() ? line_end + 1 : text.size();
    }
    return candidates;
}

} // namespace camo::detail
