// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "internal.hpp"
#include "masking/identifiers/catalog.hpp"
#include "masking/identifiers/checksums.hpp"

#include <arpa/inet.h>
#include <zlib.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <limits>
#include <map>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace camo::detail {

namespace {

enum class BicLabelStatus { none, valid, invalid };

#include "bic_wordlist.inc"

bool token_boundaries(std::string_view text, std::size_t start, std::size_t end) {
    if (start && (std::isalnum(static_cast<unsigned char>(text[start - 1])) || text[start - 1] == '_')) return false;
    if (end < text.size() && (std::isalnum(static_cast<unsigned char>(text[end])) || text[end] == '_')) return false;
    return true;
}

bool iso_country_code(std::string_view code) {
    static constexpr std::string_view codes =
        "ADAEAFAGAIALAMAOAQARASATAUAWAXAZBABBBDBEBFBGBHBIBJBLBMBNBOBQBRBSBTBVBWBYBZCA"
        "CCCDCFCGCHCICKCLCMCNCOCRCUCVCWCXCYCZDEDJDKDMDODZECEEEGEHERESETFIFJFKFMFOFRGA"
        "GBGDGEGFGGGHGIGLGMGNGPGQGRGSGTGUGWGYHKHMHNHRHTHUIDIEILIMINIOIQIRISITJEJMJOJP"
        "KEKGKHKIKMKNKPKRKWKYKZLALBLCLILKLRLSLTLULVLYMAMCMDMEMFMGMHMKMLMMMNMOMPMQMRMS"
        "MTMUMVMWMXMYMZNANCNENFNGNINLNONPNRNUNZOMPAPEPFPGPHPKPLPMPNPRPSPTPWPYQARERORS"
        "RURWSASBSCSDSESGSHSISJSKSLSMSNSOSRSSSTSVSXSYSZTCTDTFTGTHTJTKTLTMTNTOTRTTTVTW"
        "TZUAUGUMUSUYUZVAVCVEVGVIVNVUWFWSXKYEYTZAZMZW";
    for (std::size_t i = 0; i + 2 <= codes.size(); i += 2)
        if (codes.substr(i, 2) == code) return true;
    return false;
}

bool bic_space(unsigned char c) {
    return c == ' ' || c == '\t';
}

bool bic_label_separator(unsigned char c) {
    return c == ' ' || c == '\t' || c == '-' || c == '_' || c == '/';
}

bool valid_bic_label_phrase(const std::vector<std::string_view>& words) {
    if (words.empty() || words.size() > 4) return false;
    if (words.size() == 3 && ascii_lower(words[0]) == "bank" &&
        ascii_lower(words[1]) == "identifier" && ascii_lower(words[2]) == "code") return true;
    bool saw_marker = false;
    for (const auto raw : words) {
        const auto word = ascii_lower(raw);
        if (word == "bic" || word == "swift") {
            saw_marker = true;
            continue;
        }
        if (word == "code" || word == "identifier" || word == "id" ||
            word == "number" || word == "no") continue;
        return false;
    }
    return saw_marker;
}

bool parse_bic_label_phrase(std::string_view contents) {
    while (!contents.empty() && bic_space(static_cast<unsigned char>(contents.front()))) contents.remove_prefix(1);
    while (!contents.empty() && bic_space(static_cast<unsigned char>(contents.back()))) contents.remove_suffix(1);
    if (contents.empty() || contents.size() > 32) return false;
    std::vector<std::string_view> words;
    std::size_t pos = 0;
    while (pos < contents.size()) {
        const auto begin = pos;
        while (pos < contents.size() && std::isalpha(static_cast<unsigned char>(contents[pos]))) ++pos;
        if (begin == pos) return false;
        words.push_back(contents.substr(begin, pos - begin));
        if (words.size() > 4) return false;
        if (pos == contents.size()) break;
        if (!bic_label_separator(static_cast<unsigned char>(contents[pos]))) return false;
        while (pos < contents.size() && bic_label_separator(static_cast<unsigned char>(contents[pos]))) ++pos;
        if (pos == contents.size()) return false;
    }
    return valid_bic_label_phrase(words);
}

bool bic_label_boundary_before(std::string_view text, std::size_t pos) {
    if (!pos) return true;
    unsigned char c = static_cast<unsigned char>(text[pos - 1]);
    if (c == '"' || c == '\'') {
        if (pos == 1) return true;
        c = static_cast<unsigned char>(text[pos - 2]);
    }
    return !(std::isalnum(c) || c == '_' || c == '-' || c == '/');
}

void skip_bic_space_and_quote(std::string_view text, std::size_t& pos) {
    while (pos && bic_space(static_cast<unsigned char>(text[pos - 1]))) --pos;
    if (pos && (text[pos - 1] == '"' || text[pos - 1] == '\'')) --pos;
    while (pos && bic_space(static_cast<unsigned char>(text[pos - 1]))) --pos;
}

bool bic_label_like_before_with_newline(std::string_view text, std::size_t start) {
    std::size_t pos = start;
    bool crossed_newline = false;
    while (pos) {
        const unsigned char c = static_cast<unsigned char>(text[pos - 1]);
        if (c == '\n' || c == '\r') crossed_newline = true;
        else if (!bic_space(c) && c != '"' && c != '\'') break;
        --pos;
    }
    if (!pos || !crossed_newline) return false;
    const char c = text[pos - 1];
    return c == ':' || c == '=' || c == ')' || c == ']';
}

bool bic_label_like_after_with_newline(std::string_view text, std::size_t end) {
    std::size_t pos = end;
    bool crossed_newline = false;
    while (pos < text.size()) {
        const unsigned char c = static_cast<unsigned char>(text[pos]);
        if (c == '\n' || c == '\r') crossed_newline = true;
        else if (!bic_space(c) && c != '"' && c != '\'') break;
        ++pos;
    }
    if (pos >= text.size() || !crossed_newline) return false;
    return text[pos] == '(' || text[pos] == '[';
}

BicLabelStatus bic_label_before_status(std::string_view text, std::size_t start) {
    std::size_t pos = start;
    while (pos && bic_space(static_cast<unsigned char>(text[pos - 1]))) --pos;
    const std::size_t spaced = pos;
    if (pos && (text[pos - 1] == '"' || text[pos - 1] == '\'')) --pos;
    while (pos && bic_space(static_cast<unsigned char>(text[pos - 1]))) --pos;
    if (pos && (text[pos - 1] == ':' || text[pos - 1] == '=')) {
        --pos;
        skip_bic_space_and_quote(text, pos);
        const auto end = pos;
        while (pos && (std::isalpha(static_cast<unsigned char>(text[pos - 1])) ||
               bic_label_separator(static_cast<unsigned char>(text[pos - 1])))) --pos;
        if (!bic_label_boundary_before(text, pos)) return BicLabelStatus::invalid;
        return parse_bic_label_phrase(text.substr(pos, end - pos))
                   ? BicLabelStatus::valid : BicLabelStatus::invalid;
    }
    if (spaced && (text[spaced - 1] == ')' || text[spaced - 1] == ']')) {
        const char close = text[spaced - 1];
        const char open = close == ')' ? '(' : '[';
        const std::size_t close_pos = spaced - 1;
        std::size_t nonspace = 0;
        for (std::size_t scan = close_pos; scan > 0; ) {
            --scan;
            const unsigned char c = static_cast<unsigned char>(text[scan]);
            if (c == static_cast<unsigned char>(open)) {
                return bic_label_boundary_before(text, scan) &&
                       parse_bic_label_phrase(text.substr(scan + 1, close_pos - scan - 1))
                           ? BicLabelStatus::valid : BicLabelStatus::invalid;
            }
            if (c == ' ' || c == '\t') continue;
            if ((!std::isalpha(c) && !bic_label_separator(c)) || ++nonspace > 32)
                return BicLabelStatus::invalid;
        }
        return BicLabelStatus::invalid;
    }
    if (bic_label_like_before_with_newline(text, start)) return BicLabelStatus::invalid;
    return BicLabelStatus::none;
}

BicLabelStatus bic_label_after_status(std::string_view text, std::size_t end) {
    std::size_t pos = end;
    while (pos < text.size() && bic_space(static_cast<unsigned char>(text[pos]))) ++pos;
    if (pos < text.size() && (text[pos] == '(' || text[pos] == '[')) {
        const char close = text[pos] == '(' ? ')' : ']';
        std::size_t nonspace = 0;
        for (std::size_t scan = pos + 1; scan < text.size(); ++scan) {
            const unsigned char c = static_cast<unsigned char>(text[scan]);
            if (c == static_cast<unsigned char>(close)) {
                if (scan + 1 < text.size() &&
                    (std::isalnum(static_cast<unsigned char>(text[scan + 1])) ||
                     text[scan + 1] == '_' || text[scan + 1] == '-' || text[scan + 1] == '/'))
                    return BicLabelStatus::invalid;
                return parse_bic_label_phrase(text.substr(pos + 1, scan - pos - 1))
                           ? BicLabelStatus::valid : BicLabelStatus::invalid;
            }
            if (c == ' ' || c == '\t') continue;
            if ((!std::isalpha(c) && !bic_label_separator(c)) || ++nonspace > 32)
                return BicLabelStatus::invalid;
        }
        return BicLabelStatus::invalid;
    }
    if (bic_label_like_after_with_newline(text, end)) return BicLabelStatus::invalid;
    return BicLabelStatus::none;
}

BicLabelStatus bic_label_status(std::string_view text, std::size_t start, std::size_t end) {
    const auto before = bic_label_before_status(text, start);
    const auto after = bic_label_after_status(text, end);
    if (before == BicLabelStatus::invalid || after == BicLabelStatus::invalid)
        return BicLabelStatus::invalid;
    if (before == BicLabelStatus::valid || after == BicLabelStatus::valid)
        return BicLabelStatus::valid;
    return BicLabelStatus::none;
}

bool all_bic_uppercase(std::string_view raw) {
    for (char c : raw)
        if (c >= 'a' && c <= 'z') return false;
    return true;
}

bool hex_constant_token(std::string_view raw) {
    return std::all_of(raw.begin(), raw.end(), [](unsigned char c) {
        return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'F') || (c >= 'a' && c <= 'f');
    });
}

bool all_ascii_alpha(std::string_view value) {
    return std::all_of(value.begin(), value.end(), [](unsigned char c) {
        return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
    });
}

int bic_base64_value(unsigned char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

std::string decode_bic_base64() {
    std::string compressed;
    unsigned value = 0;
    int bits = 0;
    for (const unsigned char c : kBicDictionaryBase64) {
        if (c == '=') break;
        const int digit = bic_base64_value(c);
        if (digit < 0) continue;
        value = (value << 6) | static_cast<unsigned>(digit);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            compressed.push_back(static_cast<char>((value >> bits) & 0xFFu));
        }
    }
    return compressed;
}

const std::vector<std::string>& bic_dictionary() {
    static const std::vector<std::string> words = [] {
        const std::string compressed = decode_bic_base64();
        std::string raw(kBicDictionaryRawSize, '\0');
        uLongf raw_size = static_cast<uLongf>(raw.size());
        const int status = uncompress(
            reinterpret_cast<Bytef*>(raw.data()), &raw_size,
            reinterpret_cast<const Bytef*>(compressed.data()),
            static_cast<uLong>(compressed.size()));
        if (status != Z_OK || raw_size != kBicDictionaryRawSize)
            throw std::runtime_error("invalid embedded BIC dictionary");
        std::vector<std::string> result;
        result.reserve(kBicDictionaryStemCount);
        std::size_t pos = 0;
        std::string previous;
        while (pos < raw.size()) {
            const unsigned char header = static_cast<unsigned char>(raw[pos++]);
            const std::size_t prefix = header >> 4;
            const std::size_t suffix = header & 0x0Fu;
            if (prefix > previous.size() || pos + suffix > raw.size())
                throw std::runtime_error("invalid embedded BIC dictionary");
            std::string word = previous.substr(0, prefix);
            word.append(raw, pos, suffix);
            pos += suffix;
            result.push_back(word);
            previous = std::move(word);
        }
        return result;
    }();
    return words;
}

bool bic_dictionary_contains(std::string_view candidate) {
    const auto& words = bic_dictionary();
    const std::string key(candidate);
    return std::binary_search(words.begin(), words.end(), key);
}

bool ordinary_bic_alpha_form(std::string_view word) {
    if (word.size() < 4 || word.size() > 11 || !all_ascii_alpha(word)) return false;
    const auto has = [](std::string_view candidate) {
        return candidate.size() >= 4 && candidate.size() <= 11 &&
               all_ascii_alpha(candidate) && bic_dictionary_contains(candidate);
    };
    const auto has_stem_e = [&](std::string_view stem) {
        std::string extended(stem);
        extended.push_back('e');
        return has(extended);
    };
    const auto has_undoubled = [&](std::string_view stem) {
        if (stem.size() < 2 || stem[stem.size() - 1] != stem[stem.size() - 2]) return false;
        return has(stem.substr(0, stem.size() - 1));
    };
    if (has(word)) return true;
    if (word.ends_with("ies") || word.ends_with("ied") ||
        word.ends_with("ier")) {
        std::string candidate(word.substr(0, word.size() - 3));
        candidate.push_back('y');
        if (has(candidate)) return true;
    }
    if (word.ends_with("iest")) {
        std::string candidate(word.substr(0, word.size() - 4));
        candidate.push_back('y');
        if (has(candidate)) return true;
    }
    if (word.ends_with("s") && has(word.substr(0, word.size() - 1))) return true;
    if (word.ends_with("es") && has(word.substr(0, word.size() - 2))) return true;
    if (word.ends_with("ed")) {
        const auto stem = word.substr(0, word.size() - 2);
        if (has(stem) || has_undoubled(stem)) return true;
    }
    if (word.ends_with("d") && has(word.substr(0, word.size() - 1))) return true;
    if (word.ends_with("ing")) {
        const auto stem = word.substr(0, word.size() - 3);
        if (has(stem) || has_stem_e(stem) || has_undoubled(stem)) return true;
    }
    if (word.ends_with("est")) {
        const auto stem = word.substr(0, word.size() - 3);
        if (has(stem) || has_stem_e(stem) || has_undoubled(stem)) return true;
    }
    if (word.ends_with("er")) {
        const auto stem = word.substr(0, word.size() - 2);
        if (has(stem) || has_stem_e(stem) || has_undoubled(stem)) return true;
    }
    if (word.ends_with("ly")) {
        const auto stem = word.substr(0, word.size() - 2);
        if (has(stem)) return true;
        if (stem.ends_with('i')) {
            std::string candidate(stem.substr(0, stem.size() - 1));
            candidate.push_back('y');
            if (has(candidate)) return true;
        }
    }
    return false;
}

bool ordinary_bic_token(std::string_view raw) {
    std::string lowered(raw.size(), '\0');
    for (std::size_t i = 0; i < raw.size(); ++i)
        lowered[i] = static_cast<char>(std::tolower(static_cast<unsigned char>(raw[i])));
    if (ordinary_bic_alpha_form(lowered)) return true;
    if (lowered.size() == 11) {
        const std::string_view base(lowered.data(), 8);
        if (ordinary_bic_alpha_form(base)) return true;
    }
    return false;
}

bool vin_space(unsigned char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

void skip_vin_space_and_quote(std::string_view text, std::size_t& pos) {
    while (pos && vin_space(static_cast<unsigned char>(text[pos - 1]))) --pos;
    if (pos && (text[pos - 1] == '"' || text[pos - 1] == '\'')) --pos;
    while (pos && vin_space(static_cast<unsigned char>(text[pos - 1]))) --pos;
}

bool vin_label_boundary_before(std::string_view text, std::size_t pos) {
    if (!pos) return true;
    unsigned char c = static_cast<unsigned char>(text[pos - 1]);
    if (c == '"' || c == '\'') {
        if (pos == 1) return true;
        c = static_cast<unsigned char>(text[pos - 2]);
    }
    return !(std::isalnum(c) || c == '_' || c == '-' || c == '/');
}

bool valid_vin_label_phrase(std::string_view contents) {
    while (!contents.empty() && bic_space(static_cast<unsigned char>(contents.front())))
        contents.remove_prefix(1);
    while (!contents.empty() && bic_space(static_cast<unsigned char>(contents.back())))
        contents.remove_suffix(1);
    if (!contents.empty() && contents.back() == '.') {
        contents.remove_suffix(1);
        while (!contents.empty() && bic_space(static_cast<unsigned char>(contents.back())))
            contents.remove_suffix(1);
    }
    if (contents.empty() || contents.size() > 48) return false;
    std::vector<std::string_view> words;
    std::size_t pos = 0;
    while (pos < contents.size()) {
        const auto begin = pos;
        while (pos < contents.size() && std::isalpha(static_cast<unsigned char>(contents[pos]))) ++pos;
        if (begin == pos) return false;
        words.push_back(contents.substr(begin, pos - begin));
        if (words.size() > 5) return false;
        if (pos == contents.size()) break;
        if (!bic_label_separator(static_cast<unsigned char>(contents[pos]))) return false;
        while (pos < contents.size() && bic_label_separator(static_cast<unsigned char>(contents[pos]))) ++pos;
        if (pos == contents.size()) return false;
    }
    if (words.size() > 1 && ascii_lower(words.front()) == "the") words.erase(words.begin());
    if (words.empty() || words.size() > 4) return false;
    std::string phrase;
    for (const auto word : words) {
        if (!phrase.empty()) phrase += ' ';
        phrase += ascii_lower(word);
    }
    static constexpr std::string_view labels[] = {
        "vin", "vin number", "vin no", "vin id", "vin code", "vehicle vin",
        "vehicle identification number", "vehicle identification no",
        "vehicle identification id", "vehicle identification code",
        "vehicle id", "vehicle id number", "vehicle id no",
        "chassis number", "chassis no", "chassis id"
    };
    return std::ranges::any_of(labels, [&](std::string_view label) { return phrase == label; });
}

bool vin_label_before(std::string_view text, std::size_t start) {
    std::size_t pos = start;
    bool had_space = pos && vin_space(static_cast<unsigned char>(text[pos - 1]));
    if (!had_space && pos > 1 && (text[pos - 1] == '"' || text[pos - 1] == '\'') &&
        vin_space(static_cast<unsigned char>(text[pos - 2])))
        had_space = true;
    skip_vin_space_and_quote(text, pos);
    bool had_punctuation = false;
    while (pos && (text[pos - 1] == ':' || text[pos - 1] == '=' ||
                   text[pos - 1] == '#' || text[pos - 1] == '.')) {
        had_punctuation = true;
        --pos;
        skip_vin_space_and_quote(text, pos);
    }
    if (pos && (text[pos - 1] == ')' || text[pos - 1] == ']')) {
        const char close = text[pos - 1];
        const char open = close == ')' ? '(' : '[';
        const std::size_t close_pos = pos - 1;
        bool saw_label_char = false;
        for (std::size_t scan = close_pos; scan > 0;) {
            --scan;
            const auto c = static_cast<unsigned char>(text[scan]);
            if (c == static_cast<unsigned char>(open))
                return vin_label_boundary_before(text, scan) &&
                       valid_vin_label_phrase(text.substr(scan + 1, close_pos - scan - 1));
            if (bic_space(c)) continue;
            if (c == '.') {
                if (saw_label_char) return false;
                saw_label_char = true;
                continue;
            }
            if ((!std::isalpha(c) && !bic_label_separator(c)) || close_pos - scan > 48) return false;
            saw_label_char = true;
        }
        return false;
    } else if (!had_punctuation && !had_space) {
        return false;
    }
    const auto end = pos;
    std::size_t scanned = 0;
    while (pos && (std::isalpha(static_cast<unsigned char>(text[pos - 1])) ||
                   bic_label_separator(static_cast<unsigned char>(text[pos - 1])))) {
        if (++scanned > 48) return false;
        --pos;
    }
    if (pos == end) return false;
    if (!vin_label_boundary_before(text, pos)) return false;
    return valid_vin_label_phrase(text.substr(pos, end - pos));
}

bool vin_label_after(std::string_view text, std::size_t end) {
    std::size_t pos = end;
    while (pos < text.size() && bic_space(static_cast<unsigned char>(text[pos]))) ++pos;
    if (pos >= text.size() || (text[pos] != '(' && text[pos] != '[')) return false;
    const char close = text[pos] == '(' ? ')' : ']';
    bool saw_period = false;
    for (std::size_t scan = pos + 1; scan < text.size(); ++scan) {
        const auto c = static_cast<unsigned char>(text[scan]);
        if (c == static_cast<unsigned char>(close)) {
            if (scan + 1 < text.size() &&
                (std::isalnum(static_cast<unsigned char>(text[scan + 1])) || text[scan + 1] == '_'))
                return false;
            return valid_vin_label_phrase(text.substr(pos + 1, scan - pos - 1));
        }
        if (bic_space(c)) continue;
        if (saw_period) return false;
        if (c == '.') {
            saw_period = true;
            continue;
        }
        if ((!std::isalpha(c) && !bic_label_separator(c)) || scan - pos > 48) return false;
    }
    return false;
}

bool has_vin_label(std::string_view text, std::size_t start, std::size_t end) {
    return vin_label_before(text, start) || vin_label_after(text, end);
}

bool vin_check_digit_matches(std::string_view vin) {
    static constexpr int weights[17] = {8,7,6,5,4,3,2,10,0,9,8,7,6,5,4,3,2};
    int sum = 0;
    for (std::size_t i = 0; i < 17; ++i) {
        const char c = vin[i];
        int value = 0;
        if (c >= '0' && c <= '9') {
            value = c - '0';
        } else {
            switch (c) {
                case 'A': case 'J': value = 1; break;
                case 'B': case 'K': case 'S': value = 2; break;
                case 'C': case 'L': case 'T': value = 3; break;
                case 'D': case 'M': case 'U': value = 4; break;
                case 'E': case 'N': case 'V': value = 5; break;
                case 'F': case 'W': value = 6; break;
                case 'G': case 'P': case 'X': value = 7; break;
                case 'H': case 'Y': value = 8; break;
                case 'R': case 'Z': value = 9; break;
                default: return false;
            }
        }
        sum += value * weights[i];
    }
    const int remainder = sum % 11;
    const char expected = remainder == 10 ? 'X' : static_cast<char>('0' + remainder);
    return vin[8] == expected;
}

bool vin_check_digit_required(char wmi_first) {
    return (wmi_first >= '1' && wmi_first <= '5') || wmi_first == 'L';
}

bool luhn(std::string_view digits) {
    int sum = 0;
    bool doubled = false;
    for (auto it = digits.rbegin(); it != digits.rend(); ++it) {
        int digit = *it - '0';
        if (doubled) {
            digit *= 2;
            if (digit > 9) digit -= 9;
        }
        sum += digit;
        doubled = !doubled;
    }
    return sum % 10 == 0;
}

bool version_context(std::string_view text, std::size_t start) {
    auto position = start;
    while (position && (std::isspace(static_cast<unsigned char>(text[position - 1])) ||
           text[position - 1] == '(' || text[position - 1] == '[' || text[position - 1] == ':' ||
           text[position - 1] == '=' || text[position - 1] == '-' || text[position - 1] == '_')) --position;
    const auto begin = position;
    while (position && std::isalpha(static_cast<unsigned char>(text[position - 1]))) --position;
    const auto word = lowercase(text.substr(position, begin - position));
    return word == "v" || word == "ver" || word == "version" || word == "versions" ||
           word == "release" || word == "build";
}

} // namespace

int current_year() {
    const auto today = std::chrono::year_month_day{
        std::chrono::floor<std::chrono::days>(std::chrono::system_clock::now())};
    return static_cast<int>(today.year());
}

bool valid_calendar_date(int year, int month, int day) {
    if (month < 1 || month > 12 || day < 1) return false;
    static constexpr int days[] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    int limit = days[month - 1];
    const bool leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    if (month == 2 && leap) limit = 29;
    return day <= limit;
}

int parse_digits(std::string_view value) {
    constexpr int maximum = std::numeric_limits<int>::max();
    int result = 0;
    for (auto c : value) {
        if (c < '0' || c > '9') return -1;
        const int digit = c - '0';
        if (result > (maximum - digit) / 10) return -1;
        result = result * 10 + digit;
    }
    return result;
}



bool all_digits(std::string_view value) {
    return !value.empty() && std::all_of(value.begin(), value.end(), [](unsigned char c) { return std::isdigit(c); });
}

bool validate_bearer_token(std::string_view text, std::size_t start, std::size_t end) {
    const auto token = text.substr(start, end - start);
    if (token.size() < 12) return false;
    if (token.size() >= 20) return true;
    return std::any_of(token.begin(), token.end(), [](unsigned char c) {
        return std::isdigit(c) || c == '.' || c == '_' || c == '~' || c == '+' ||
               c == '/' || c == '=' || c == '-';
    });
}

bool validate_vin(std::string_view text, std::size_t start, std::size_t end) {
    if (!token_boundaries(text, start, end)) return false;
    const auto vin = text.substr(start, end - start);
    if (vin.size() != 17) return false;
    for (unsigned char c : vin) {
        if (!((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z'))) return false;
        if (c == 'I' || c == 'O' || c == 'Q') return false;
    }
    if (std::all_of(vin.begin(), vin.end(), [&](char c) { return c == vin.front(); })) return false;
    if (vin_check_digit_required(vin.front())) return vin_check_digit_matches(vin);
    return has_vin_label(text, start, end);
}

bool validate_imei(std::string_view text, std::size_t start, std::size_t end) {
    if (!token_boundaries(text, start, end)) return false;
    const auto imei = text.substr(start, end - start);
    if (imei.size() != 15 || !all_digits(imei)) return false;
    if (std::all_of(imei.begin(), imei.end(), [&](char c) { return c == imei.front(); })) return false;
    return luhn(imei);
}

bool validate_iccid(std::string_view text, std::size_t start, std::size_t end) {
    if (!token_boundaries(text, start, end)) return false;
    const auto iccid = text.substr(start, end - start);
    if (iccid.size() < 18 || iccid.size() > 22 || !all_digits(iccid)) return false;
    if (!iccid.starts_with("89")) return false;
    return luhn(iccid);
}

ValidationResult validate_credit_card(std::string_view text, std::size_t start, std::size_t end) {
    if (!token_boundaries(text, start, end)) return ValidationResult::reject();
    std::string digits;
    for (auto c : text.substr(start, end - start)) {
        if (c == ' ' || c == '-') continue;
        if (!std::isdigit(static_cast<unsigned char>(c))) return ValidationResult::reject();
        digits += c;
    }
    if (digits.size() < 13 || digits.size() > 19 || digits.front() < '2' || digits.front() > '6')
        return ValidationResult::reject();
    if (std::all_of(digits.begin(), digits.end(), [&](char c) { return c == digits.front(); }))
        return ValidationResult::reject();
    return luhn(digits) ? ValidationResult::accept() : ValidationResult::shape();
}

bool validate_phone(std::string_view text, std::size_t start, std::size_t end) {
    if (start && (std::isalnum(static_cast<unsigned char>(text[start - 1])) || text[start - 1] == '+')) return false;
    if (end < text.size() && (std::isalnum(static_cast<unsigned char>(text[end])) || text[end] == '+')) return false;
    if (end < text.size() && (text[end] == '-' || text[end] == '.') &&
        end + 1 < text.size() && std::isdigit(static_cast<unsigned char>(text[end + 1]))) return false;
    if (start >= 2 && (text[start - 1] == '-' || text[start - 1] == '.') &&
        std::isdigit(static_cast<unsigned char>(text[start - 2]))) return false;
    const auto raw = text.substr(start, end - start);
    std::string main(raw);
    std::size_t marker = std::string::npos;
    for (std::size_t i = 0; i < main.size(); ++i) {
        if (main[i] == 'x' || main[i] == 'X') {
            marker = i;
            break;
        }
        if (i + 3 <= main.size() &&
            ascii_lower(std::string_view(main).substr(i, 3)) == "ext") {
            marker = i;
            break;
        }
    }
    if (marker != std::string::npos) {
        std::size_t p = marker;
        if (main[p] == 'x' || main[p] == 'X') {
            ++p;
        } else {
            if (p + 3 > main.size() ||
                ascii_lower(std::string_view(main).substr(p, 3)) != "ext") return false;
            p += 3;
            if (p < main.size() && main[p] == '.') ++p;
        }
        while (p < main.size() && (main[p] == ' ' || main[p] == '\t')) ++p;
        const auto digits_begin = p;
        while (p < main.size() && std::isdigit(static_cast<unsigned char>(main[p]))) ++p;
        if (p == digits_begin || p - digits_begin > 6 || p != main.size()) return false;
        main.resize(marker);
        while (!main.empty() && (main.back() == ' ' || main.back() == '\t')) main.pop_back();
    }
    if (main.starts_with('+') || main.starts_with("00")) {
        std::string digits;
        for (char c : main) {
            if (c == ' ' || c == '-' || c == '(' || c == ')' || c == '.' || c == '+') continue;
            if (!std::isdigit(static_cast<unsigned char>(c))) return false;
            digits += c;
        }
        if (main.starts_with("00")) digits.erase(0, 2);
        if (digits.size() < 7 || digits.size() > 15 || digits.empty() || digits.front() == '0')
            return false;
        if (std::all_of(digits.begin(), digits.end(), [&](char c) { return c == digits.front(); }))
            return false;
        return true;
    }
    std::string digits;
    bool has_separator = false;
    for (char c : main) {
        if (c == ' ' || c == '-' || c == '.' || c == '(' || c == ')') {
            has_separator = true;
            continue;
        }
        if (!std::isdigit(static_cast<unsigned char>(c))) return false;
        digits += c;
    }
    if (!has_separator || digits.size() < 7 || digits.size() > 10) return false;
    if (std::all_of(digits.begin(), digits.end(), [&](char c) { return c == digits.front(); }))
        return false;
    std::vector<std::string_view> groups;
    std::vector<char> separators;
    for (std::size_t i = 0; i < main.size();) {
        if (std::isdigit(static_cast<unsigned char>(main[i]))) {
            std::size_t j = i;
            while (j < main.size() && std::isdigit(static_cast<unsigned char>(main[j]))) ++j;
            groups.push_back(std::string_view(main).substr(i, j - i));
            i = j;
        } else {
            if ((main[i] == '-' || main[i] == '.' || main[i] == '/' || main[i] == ' ') &&
                !groups.empty()) separators.push_back(main[i]);
            ++i;
        }
    }
    if (groups.size() == 3 && separators.size() == 2 && separators[0] == separators[1] &&
        (separators[0] == '-' || separators[0] == '.' || separators[0] == '/')) {
        auto number = [](std::string_view value) {
            int result = 0;
            for (char c : value) result = result * 10 + (c - '0');
            return result;
        };
        if (groups[0].size() == 4) {
            if (valid_calendar_date(number(groups[0]), number(groups[1]), number(groups[2])))
                return false;
        } else if (groups[2].size() == 4) {
            if (valid_calendar_date(number(groups[2]), number(groups[0]), number(groups[1])))
                return false;
        }
    }
    return true;
}

std::vector<std::pair<std::size_t, std::size_t>> split_phone_candidates(
        std::string_view text, std::size_t start, std::size_t end) {
    std::vector<std::pair<std::size_t, std::size_t>> result;
    auto split = [&](auto&& self, std::size_t begin, std::size_t limit) -> void {
        while (limit > begin && std::isspace(static_cast<unsigned char>(text[limit - 1]))) --limit;
        if (limit <= begin) return;
        if (validate_phone(text, begin, limit)) {
            result.emplace_back(begin, limit);
            return;
        }
        for (std::size_t position = begin + 1; position < limit; ++position) {
            const auto next = static_cast<unsigned char>(text[position]);
            if (std::isdigit(next) == 0 && next != '+') continue;
            if (std::isspace(static_cast<unsigned char>(text[position - 1])) == 0) continue;
            auto left_end = position;
            while (left_end > begin &&
                   std::isspace(static_cast<unsigned char>(text[left_end - 1]))) --left_end;
            if (left_end <= begin || !validate_phone(text, begin, left_end)) continue;
            result.emplace_back(begin, left_end);
            self(self, position, limit);
            return;
        }
    };
    split(split, start, end);
    return result;
}

bool validate_uuid(std::string_view text, std::size_t start, std::size_t end) {
    if (!token_boundaries(text, start, end)) return false;
    if (start && text[start - 1] == '-') return false;
    if (end < text.size() && text[end] == '-') return false;
    const auto raw = text.substr(start, end - start);
    if (raw.size() != 36) return false;
    auto hex = [](char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
    };
    for (std::size_t i = 0; i < raw.size(); ++i) {
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (raw[i] != '-') return false;
        } else if (!hex(raw[i])) return false;
    }
    if (raw[14] < '1' || raw[14] > '8') return false;
    const auto variant = static_cast<char>(std::tolower(static_cast<unsigned char>(raw[19])));
    return variant == '8' || variant == '9' || variant == 'a' || variant == 'b';
}

bool validate_ipv4(std::string_view text, std::size_t start, std::size_t end) {
    if (!token_boundaries(text, start, end)) return false;
    if (start && text[start - 1] == '.') return false;
    if (end < text.size() && text[end] == '.' &&
        end + 1 < text.size() && std::isdigit(static_cast<unsigned char>(text[end + 1]))) return false;
    if (version_context(text, start)) return false;
    const auto raw = text.substr(start, end - start);
    std::array<unsigned, 4> octets{};
    std::size_t count = 0;
    std::size_t position = 0;
    while (position <= raw.size()) {
        const auto dot = raw.find('.', position);
        const auto part = raw.substr(position, dot == std::string_view::npos ? raw.size() - position : dot - position);
        if (part.empty() || part.size() > 3 || !all_digits(part)) return false;
        if (part.size() > 1 && part.front() == '0') return false;
        unsigned value = 0;
        for (auto c : part) value = value * 10 + static_cast<unsigned>(c - '0');
        if (value > 255 || count >= 4) return false;
        octets[count++] = value;
        if (dot == std::string_view::npos) break;
        position = dot + 1;
    }
    if (count != 4) return false;
    if ((octets[0] == 0 && octets[1] == 0 && octets[2] == 0 && octets[3] == 0) ||
        octets[0] == 127 || octets[0] >= 224) return false;
    return true;
}

bool validate_ipv6(std::string_view text, std::size_t start, std::size_t end) {
    if (!token_boundaries(text, start, end)) return false;
    const auto raw = text.substr(start, end - start);
    if (raw.find(':') == std::string_view::npos) return false;
    if (start && (text[start - 1] == ':' || text[start - 1] == '.')) return false;
    if (end < text.size() && (text[end] == ':' || text[end] == '.')) return false;
    std::string value(raw);
    in6_addr address{};
    if (inet_pton(AF_INET6, value.c_str(), &address) != 1) return false;
    static const in6_addr loopback = IN6ADDR_LOOPBACK_INIT;
    static const in6_addr any = IN6ADDR_ANY_INIT;
    if (std::memcmp(&address, &loopback, sizeof(address)) == 0 ||
        std::memcmp(&address, &any, sizeof(address)) == 0) return false;
    if (address.s6_addr[0] == 0xff) return false;
    return true;
}

bool validate_mac_address(std::string_view text, std::size_t start, std::size_t end) {
    if (!token_boundaries(text, start, end)) return false;
    const auto raw = text.substr(start, end - start);
    char separator = 0;
    std::size_t width = 0;
    if (raw.size() == 17 && (raw[2] == ':' || raw[2] == '-' || raw[2] == ' ')) {
        separator = raw[2];
        width = 2;
    } else if (raw.size() == 14 && raw[4] == '.') {
        separator = '.';
        width = 4;
    } else {
        return false;
    }
    for (std::size_t i = 0; i < raw.size(); ++i) {
        if ((i + 1) % (width + 1) == 0) {
            if (raw[i] != separator) return false;
        } else if (std::isxdigit(static_cast<unsigned char>(raw[i])) == 0) {
            return false;
        }
    }
    auto is_separator = [](char c) { return c == ':' || c == '-' || c == '.'; };
    auto is_hex = [](char c) { return std::isxdigit(static_cast<unsigned char>(c)) != 0; };
    auto is_word = [](char c) {
        return std::isalnum(static_cast<unsigned char>(c)) != 0 || c == '_';
    };
    if (separator == ' ') {
        bool has_digit = false;
        for (char c : raw)
            if (std::isdigit(static_cast<unsigned char>(c))) has_digit = true;
        if (!has_digit) return false;
        if (start >= 3 && text[start - 1] == ' ' && is_hex(text[start - 2]) &&
            is_hex(text[start - 3]) && (start == 3 || !is_word(text[start - 4]))) return false;
        if (end < text.size() && text[end] == ' ' && end + 2 < text.size() &&
            is_hex(text[end + 1]) && is_hex(text[end + 2]) &&
            (end + 3 == text.size() || !is_word(text[end + 3]))) return false;
    }
    // Reject a MAC-shaped slice embedded in a longer separated hex run,
    // including IPv6-style "::" and groups of any hex width.
    if (start && is_separator(text[start - 1])) {
        std::size_t pos = start;
        char previous = 0;
        while (pos > 0 && is_separator(text[pos - 1])) {
            const char current = text[pos - 1];
            if (previous == ':' && current == ':') return false;
            previous = current;
            --pos;
        }
        auto hex_start = pos;
        while (hex_start > 0 && is_hex(text[hex_start - 1])) --hex_start;
        if (hex_start < pos && (hex_start == 0 || !is_word(text[hex_start - 1]))) return false;
    }
    if (end < text.size() && is_separator(text[end])) {
        std::size_t pos = end;
        char previous = 0;
        while (pos < text.size() && is_separator(text[pos])) {
            const char current = text[pos];
            if (previous == ':' && current == ':') return false;
            previous = current;
            ++pos;
        }
        auto hex_end = pos;
        while (hex_end < text.size() && is_hex(text[hex_end])) ++hex_end;
        if (hex_end > pos && (hex_end == text.size() || !is_word(text[hex_end]))) return false;
    }
    return true;
}

ValidationResult validate_iban(std::string_view text, std::size_t start, std::size_t end) {
    if (!token_boundaries(text, start, end)) return ValidationResult::reject();
    std::string normalized;
    bool previous_space = false;
    for (auto c : text.substr(start, end - start)) {
        if (c == ' ') {
            if (previous_space) return ValidationResult::reject();
            previous_space = true;
            continue;
        }
        if (c == '-') return ValidationResult::reject();
        previous_space = false;
        normalized += id::ascii_upper(c);
    }
    if (normalized.size() < 15 || normalized.size() > 34) return ValidationResult::reject();
    if (!std::isalpha(static_cast<unsigned char>(normalized[0])) ||
        !std::isalpha(static_cast<unsigned char>(normalized[1])) ||
        !std::isdigit(static_cast<unsigned char>(normalized[2])) ||
        !std::isdigit(static_cast<unsigned char>(normalized[3]))) return ValidationResult::reject();
    const auto country = normalized.substr(0, 2);
    const auto* entry = id::find_iban_country(country);
    if (!entry || entry->length != normalized.size()) return ValidationResult::reject();
    if (!id::iban_bban_matches(std::string_view(normalized).substr(4), entry->bban_format))
        return ValidationResult::reject();
    return id::iban_mod97(normalized) ? ValidationResult::accept() : ValidationResult::shape();
}

bool validate_bic_swift(std::string_view text, std::size_t start, std::size_t end) {
    if (!token_boundaries(text, start, end)) return false;
    const auto raw = text.substr(start, end - start);
    if (raw.size() != 8 && raw.size() != 11) return false;
    for (std::size_t i = 0; i < 6; ++i)
        if (!std::isalpha(static_cast<unsigned char>(raw[i]))) return false;
    for (std::size_t i = 6; i < raw.size(); ++i)
        if (!std::isalnum(static_cast<unsigned char>(raw[i]))) return false;
    char country[2] = {
        static_cast<char>(std::toupper(static_cast<unsigned char>(raw[4]))),
        static_cast<char>(std::toupper(static_cast<unsigned char>(raw[5])))
    };
    // Location and branch codes are alphanumeric; keep them permissive so
    // real-world codes with digits (for example HSBCGB2L) are accepted.
    if (!iso_country_code(std::string_view(country, 2))) return false;
    // Reject hexadecimal constants, including 11-character tokens whose
    // eight-character base is all hexadecimal (for example FACEBEEFXXX).
    if (hex_constant_token(raw.substr(0, 8))) return false;
    if (ordinary_bic_token(raw)) return false;
    const auto label = bic_label_status(text, start, end);
    if (label == BicLabelStatus::invalid) return false;
    // Lowercase and mixed-case codes require a valid explicit label; bare
    // tokens must be uppercase. Ordinary-word filtering above keeps labeled
    // prose such as "SWIFT: messages" and "BIC: business" untouched.
    return all_bic_uppercase(raw) || label == BicLabelStatus::valid;
}

ValidationResult validate_pesel(std::string_view text, std::size_t start, std::size_t end) {
    if (!token_boundaries(text, start, end)) return ValidationResult::reject();
    const auto raw = text.substr(start, end - start);
    if (raw.size() != 11 || !all_digits(raw)) return ValidationResult::reject();
    auto number = [&](int offset, int count) {
        int value = 0;
        for (int i = 0; i < count; ++i) value = value * 10 + (raw[offset + i] - '0');
        return value;
    };
    const int month = number(2, 2);
    const int day = number(4, 2);
    int century = 1900, month_base = month;
    if (month >= 1 && month <= 12) century = 1900;
    else if (month >= 21 && month <= 32) { century = 2000; month_base = month - 20; }
    else if (month >= 41 && month <= 52) { century = 2100; month_base = month - 40; }
    else if (month >= 61 && month <= 72) { century = 2200; month_base = month - 60; }
    else if (month >= 81 && month <= 92) { century = 2300; month_base = month - 80; }
    else return ValidationResult::reject();
    const int year = century + number(0, 2);
    static constexpr int days[12] = {31,28,31,30,31,30,31,31,30,31,30,31};
    int limit = days[month_base - 1];
    if (month_base == 2 && (year % 4 == 0 && (year % 100 != 0 || year % 400 == 0))) limit = 29;
    if (day < 1 || day > limit) return ValidationResult::reject();
    return id::pesel_checksum(raw) ? ValidationResult::accept() : ValidationResult::shape();
}

ValidationResult validate_nip(std::string_view text, std::size_t start, std::size_t end) {
    if (!token_boundaries(text, start, end)) return ValidationResult::reject();
    if (start && (text[start - 1] == '-' || text[start - 1] == '+' || text[start - 1] == '.'))
        return ValidationResult::reject();
    const auto raw = text.substr(start, end - start);
    std::string digits;
    for (auto c : raw) {
        if (c == '-') continue;
        if (!std::isdigit(static_cast<unsigned char>(c))) return ValidationResult::reject();
        digits += c;
    }
    if (digits.size() != 10) return ValidationResult::reject();
    return id::nip_checksum(digits) ? ValidationResult::accept() : ValidationResult::shape();
}

ValidationResult validate_regon(std::string_view text, std::size_t start, std::size_t end) {
    if (!token_boundaries(text, start, end)) return ValidationResult::reject();
    const auto raw = text.substr(start, end - start);
    if (!all_digits(raw) || (raw.size() != 9 && raw.size() != 14)) return ValidationResult::reject();
    if (raw.size() == 9)
        return id::regon9_checksum(raw) ? ValidationResult::accept() : ValidationResult::shape();
    if (!id::regon9_checksum(raw.substr(0, 9)) || !id::regon14_checksum(raw))
        return ValidationResult::shape();
    return ValidationResult::accept();
}

bool validate_ssn(std::string_view text, std::size_t start, std::size_t end) {
    if (!token_boundaries(text, start, end)) return false;
    const auto raw = text.substr(start, end - start);
    if (raw.size() != 11 || raw[3] != '-' || raw[6] != '-') return false;
    const auto area = raw.substr(0,3), group = raw.substr(4,2), serial = raw.substr(7,4);
    if (!all_digits(area) || !all_digits(group) || !all_digits(serial)) return false;
    int a = std::stoi(std::string(area));
    int g = std::stoi(std::string(group));
    int s = std::stoi(std::string(serial));
    if (a == 0 || a == 666 || a >= 900 || g == 0 || s == 0) return false;
    return true;
}

namespace {

std::array<std::uint8_t, 32> crypto_sha256(std::string_view data) {
    static constexpr std::uint32_t constants[64] = {
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
        0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
        0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
        0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
        0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
        0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
        0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
        0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
        0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
        0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
        0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
        0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
        0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
        0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
        0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
        0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
    };
    std::uint32_t state[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
    };
    auto rotr = [](std::uint32_t value, unsigned count) {
        return (value >> count) | (value << (32u - count));
    };
    std::string padded(data);
    padded.push_back(static_cast<char>(0x80));
    while (padded.size() % 64 != 56) padded.push_back('\0');
    const std::uint64_t bits = static_cast<std::uint64_t>(data.size()) * 8u;
    for (int shift = 56; shift >= 0; shift -= 8)
        padded.push_back(static_cast<char>((bits >> shift) & 0xffu));
    for (std::size_t offset = 0; offset < padded.size(); offset += 64) {
        std::uint32_t words[64];
        for (std::size_t i = 0; i < 16; ++i) {
            const auto* p = reinterpret_cast<const unsigned char*>(padded.data() + offset + i * 4);
            words[i] = (static_cast<std::uint32_t>(p[0]) << 24) |
                       (static_cast<std::uint32_t>(p[1]) << 16) |
                       (static_cast<std::uint32_t>(p[2]) << 8) |
                       static_cast<std::uint32_t>(p[3]);
        }
        for (std::size_t i = 16; i < 64; ++i) {
            const auto s0 = rotr(words[i - 15], 7) ^ rotr(words[i - 15], 18) ^ (words[i - 15] >> 3);
            const auto s1 = rotr(words[i - 2], 17) ^ rotr(words[i - 2], 19) ^ (words[i - 2] >> 10);
            words[i] = words[i - 16] + s0 + words[i - 7] + s1;
        }
        auto a = state[0], b = state[1], c = state[2], d = state[3];
        auto e = state[4], f = state[5], g = state[6], h = state[7];
        for (std::size_t i = 0; i < 64; ++i) {
            const auto s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            const auto ch = (e & f) ^ (~e & g);
            const auto temp1 = h + s1 + ch + constants[i] + words[i];
            const auto s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            const auto maj = (a & b) ^ (a & c) ^ (b & c);
            const auto temp2 = s0 + maj;
            h = g;
            g = f;
            f = e;
            e = d + temp1;
            d = c;
            c = b;
            b = a;
            a = temp1 + temp2;
        }
        state[0] += a;
        state[1] += b;
        state[2] += c;
        state[3] += d;
        state[4] += e;
        state[5] += f;
        state[6] += g;
        state[7] += h;
    }
    std::array<std::uint8_t, 32> digest{};
    for (std::size_t i = 0; i < 8; ++i) {
        digest[i * 4] = static_cast<std::uint8_t>(state[i] >> 24);
        digest[i * 4 + 1] = static_cast<std::uint8_t>(state[i] >> 16);
        digest[i * 4 + 2] = static_cast<std::uint8_t>(state[i] >> 8);
        digest[i * 4 + 3] = static_cast<std::uint8_t>(state[i]);
    }
    return digest;
}

std::uint64_t crypto_rotl64(std::uint64_t value, unsigned count) {
    return (value << count) | (value >> (64u - count));
}

void crypto_keccak_permute(std::array<std::uint64_t, 25>& state) {
    static constexpr std::uint64_t round_constants[24] = {
        0x0000000000000001ull, 0x0000000000008082ull, 0x800000000000808aull,
        0x8000000080008000ull, 0x000000000000808bull, 0x0000000080000001ull,
        0x8000000080008081ull, 0x8000000000008009ull, 0x000000000000008aull,
        0x0000000000000088ull, 0x0000000080008009ull, 0x000000008000000aull,
        0x000000008000808bull, 0x800000000000008bull, 0x8000000000008089ull,
        0x8000000000008003ull, 0x8000000000008002ull, 0x8000000000000080ull,
        0x000000000000800aull, 0x800000008000000aull, 0x8000000080008081ull,
        0x8000000000008080ull, 0x0000000080000001ull, 0x8000000080008008ull
    };
    static constexpr unsigned rotation[24] = {
        1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
        27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44
    };
    static constexpr unsigned lane[24] = {
        10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
        15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1
    };
    std::array<std::uint64_t, 5> column{};
    for (std::size_t round = 0; round < 24; ++round) {
        for (std::size_t i = 0; i < 5; ++i)
            column[i] = state[i] ^ state[i + 5] ^ state[i + 10] ^ state[i + 15] ^ state[i + 20];
        for (std::size_t i = 0; i < 5; ++i) {
            const auto t = column[(i + 4) % 5] ^ crypto_rotl64(column[(i + 1) % 5], 1);
            for (std::size_t j = 0; j < 25; j += 5) state[j + i] ^= t;
        }
        auto current = state[1];
        for (std::size_t i = 0; i < 24; ++i) {
            const auto j = lane[i];
            const auto next = state[j];
            state[j] = crypto_rotl64(current, rotation[i]);
            current = next;
        }
        for (std::size_t j = 0; j < 25; j += 5) {
            for (std::size_t i = 0; i < 5; ++i) column[i] = state[j + i];
            for (std::size_t i = 0; i < 5; ++i)
                state[j + i] ^= (~column[(i + 1) % 5]) & column[(i + 2) % 5];
        }
        state[0] ^= round_constants[round];
    }
}

std::array<std::uint8_t, 32> crypto_keccak256(std::string_view data) {
    constexpr std::size_t rate = 136;
    std::array<std::uint64_t, 25> state{};
    auto absorb = [&](const std::array<std::uint8_t, rate>& block) {
        for (std::size_t i = 0; i < rate; ++i)
            state[i / 8] ^= static_cast<std::uint64_t>(block[i]) << ((i % 8) * 8);
        crypto_keccak_permute(state);
    };
    std::size_t offset = 0;
    while (data.size() - offset >= rate) {
        std::array<std::uint8_t, rate> block{};
        std::memcpy(block.data(), data.data() + offset, rate);
        absorb(block);
        offset += rate;
    }
    std::array<std::uint8_t, rate> block{};
    const auto remaining = data.size() - offset;
    if (remaining) std::memcpy(block.data(), data.data() + offset, remaining);
    block[remaining] ^= 0x01;
    block[rate - 1] ^= 0x80;
    absorb(block);
    std::array<std::uint8_t, 32> digest{};
    for (std::size_t i = 0; i < 32; ++i)
        digest[i] = static_cast<std::uint8_t>(state[i / 8] >> ((i % 8) * 8));
    return digest;
}

int base58_value(char c) {
    static constexpr std::string_view alphabet =
        "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    const auto index = alphabet.find(c);
    return index == std::string_view::npos ? -1 : static_cast<int>(index);
}

bool validate_base58check(std::string_view raw, std::uint8_t expected_version) {
    std::vector<std::uint8_t> number;
    for (const char c : raw) {
        const int value = base58_value(c);
        if (value < 0) return false;
        int carry = value;
        for (auto& byte : number) {
            carry += byte * 58;
            byte = static_cast<std::uint8_t>(carry & 0xff);
            carry >>= 8;
        }
        while (carry > 0) {
            number.push_back(static_cast<std::uint8_t>(carry & 0xff));
            carry >>= 8;
        }
    }
    std::size_t zeros = 0;
    while (zeros < raw.size() && raw[zeros] == '1') ++zeros;
    if (zeros + number.size() != 25) return false;
    std::array<std::uint8_t, 25> bytes{};
    std::size_t cursor = 0;
    for (; cursor < zeros; ++cursor) bytes[cursor] = 0;
    for (std::size_t i = number.size(); i > 0; --i) bytes[cursor++] = number[i - 1];
    if (bytes[0] != expected_version) return false;
    const auto first = crypto_sha256(std::string_view(
        reinterpret_cast<const char*>(bytes.data()), 21));
    const auto second = crypto_sha256(std::string_view(
        reinterpret_cast<const char*>(first.data()), first.size()));
    for (std::size_t i = 0; i < 4; ++i)
        if (bytes[21 + i] != second[i]) return false;
    return true;
}

int bech32_value(char c) {
    static constexpr std::string_view charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    const auto index = charset.find(c);
    return index == std::string_view::npos ? -1 : static_cast<int>(index);
}

bool validate_bech32(std::string_view raw) {
    if (raw.size() < 14 || raw.size() > 90) return false;
    bool has_lower = false;
    bool has_upper = false;
    for (const char c : raw) {
        if (c >= 'a' && c <= 'z') has_lower = true;
        else if (c >= 'A' && c <= 'Z') has_upper = true;
    }
    if (has_lower && has_upper) return false;
    std::string lower(raw);
    for (auto& c : lower)
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    if (!lower.starts_with("bc1")) return false;
    std::vector<std::uint8_t> data;
    data.reserve(lower.size() - 3);
    for (std::size_t i = 3; i < lower.size(); ++i) {
        const int value = bech32_value(lower[i]);
        if (value < 0) return false;
        data.push_back(static_cast<std::uint8_t>(value));
    }
    if (data.size() < 11) return false;
    static constexpr std::uint32_t generator[5] = {
        0x3b6a57b2u, 0x26508e6du, 0x1ea119fau, 0x3d4233ddu, 0x2a1462b3u
    };
    auto polymod_step = [&](std::uint32_t checksum, std::uint8_t value) {
        const auto top = static_cast<std::uint8_t>(checksum >> 25);
        checksum = ((checksum & 0x1ffffffu) << 5) ^ value;
        for (std::size_t i = 0; i < 5; ++i)
            if ((top >> i) & 1u) checksum ^= generator[i];
        return checksum;
    };
    std::uint32_t checksum = 1;
    for (const char c : std::string_view("bc"))
        checksum = polymod_step(checksum, static_cast<std::uint8_t>(c >> 5));
    checksum = polymod_step(checksum, 0);
    for (const char c : std::string_view("bc"))
        checksum = polymod_step(checksum, static_cast<std::uint8_t>(c & 31));
    for (const auto value : data) checksum = polymod_step(checksum, value);
    const auto version = data.front();
    if (version > 16) return false;
    const std::uint32_t expected = version == 0 ? 1u : 0x2bc830a3u;
    if (checksum != expected) return false;
    const auto payload_size = data.size() - 6;
    std::vector<std::uint8_t> program;
    std::uint32_t accumulator = 0;
    int bits = 0;
    for (std::size_t i = 1; i < payload_size; ++i) {
        accumulator = (accumulator << 5) | data[i];
        bits += 5;
        if (bits >= 8) {
            bits -= 8;
            program.push_back(static_cast<std::uint8_t>((accumulator >> bits) & 0xffu));
        }
    }
    if (bits >= 5 || (accumulator & ((1u << bits) - 1u)) != 0) return false;
    if (version == 0) return program.size() == 20 || program.size() == 32;
    return program.size() >= 2 && program.size() <= 40;
}

bool validate_ethereum_address(std::string_view raw) {
    if (raw.size() != 42 || raw[0] != '0' || raw[1] != 'x') return false;
    std::string lower(40, '0');
    bool has_lower = false;
    bool has_upper = false;
    for (std::size_t i = 0; i < 40; ++i) {
        const char c = raw[2 + i];
        if (c >= '0' && c <= '9') lower[i] = c;
        else if (c >= 'a' && c <= 'f') {
            lower[i] = c;
            has_lower = true;
        } else if (c >= 'A' && c <= 'F') {
            lower[i] = static_cast<char>(c - 'A' + 'a');
            has_upper = true;
        } else return false;
    }
    // Precision-first policy: require EIP-55 mixed-case checksum casing.
    if (!has_lower || !has_upper) return false;
    const auto hash = crypto_keccak256(lower);
    for (std::size_t i = 0; i < 40; ++i) {
        const char c = raw[2 + i];
        if (c >= '0' && c <= '9') continue;
        const auto nibble = static_cast<std::uint8_t>(
            (i % 2 == 0) ? (hash[i / 2] >> 4) : (hash[i / 2] & 0x0f));
        const char expected = nibble >= 8
            ? static_cast<char>(lower[i] - 'a' + 'A') : lower[i];
        if (c != expected) return false;
    }
    return true;
}

} // namespace

bool validate_crypto_wallet(std::string_view text, std::size_t start, std::size_t end) {
    if (!token_boundaries(text, start, end)) return false;
    const auto raw = text.substr(start, end - start);
    if (raw.size() >= 3 &&
        ((raw[0] == 'b' && raw[1] == 'c' && raw[2] == '1') ||
         (raw[0] == 'B' && raw[1] == 'C' && raw[2] == '1'))) return validate_bech32(raw);
    if (raw.front() == '0') return validate_ethereum_address(raw);
    if (raw.front() == 'T') {
        if (raw.size() != 34) return false;
        return validate_base58check(raw, 0x41);
    }
    if (raw.front() == '1' || raw.front() == '3') {
        if (raw.size() < 25 || raw.size() > 34) return false;
        return validate_base58check(raw, raw.front() == '1' ? 0x00 : 0x05);
    }
    return false;
}

} // namespace camo::detail
