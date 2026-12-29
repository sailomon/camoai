// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "detail.hpp"

#include <algorithm>
#include <array>
#include <fstream>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <vector>

namespace camo::detail {

#ifdef CAMOAI_WITH_ONNX

Action parse_action(const std::string& value) {
    if (value == "allow") return Action::allow;
    if (value == "mask") return Action::mask;
    if (value == "redact") return Action::redact;
    if (value == "block") return Action::block;
    throw std::invalid_argument("Unknown NER action");
}

WordPiece::WordPiece(const std::filesystem::path& file) {
    std::ifstream input(file);
    if (!input) throw std::invalid_argument("Cannot open NER vocabulary");
    std::string line;
    while (std::getline(input, line)) {
        if (line.ends_with('\r')) line.pop_back();
        if (!vocabulary_.emplace(line, vocabulary_.size()).second) {
            throw std::invalid_argument("Duplicate WordPiece token");
        }
    }
    for (auto special : {"[CLS]", "[SEP]", "[UNK]"}) {
        if (!vocabulary_.contains(special)) throw std::invalid_argument("Invalid NER vocabulary");
    }
}

int64_t WordPiece::cls() const { return vocabulary_.at("[CLS]"); }
int64_t WordPiece::sep() const { return vocabulary_.at("[SEP]"); }

std::vector<Piece> WordPiece::tokenize(std::string_view text) const {
    std::vector<Piece> pieces;
    std::string_view word;
    std::size_t cursor = 0;
    while (words_.Match(text, cursor, text.size(), RE2::UNANCHORED, &word, 1)) {
        const auto start = static_cast<std::size_t>(word.data() - text.data());
        cursor = start + word.size();
        const auto before = pieces.size();
        for (auto pos = start; pos < cursor;) {
            auto end = std::min(cursor, pos + 128);
            for (; end > pos; --end) {
                const auto spelling = (pos == start ? "" : "##") + std::string(text.substr(pos, end - pos));
                auto found = vocabulary_.find(spelling);
                if (found != vocabulary_.end()) {
                    pieces.push_back({found->second, start, cursor, word});
                    break;
                }
            }
            if (end == pos) {
                pieces.resize(before);
                pieces.push_back({vocabulary_.at("[UNK]"), start, cursor, word});
                break;
            }
            pos = end;
        }
    }
    return pieces;
}

#endif

std::size_t utf8_length(unsigned char first) {
    if (first < 0x80) return 1;
    if ((first & 0xE0) == 0xC0) return 2;
    if ((first & 0xF0) == 0xE0) return 3;
    if ((first & 0xF8) == 0xF0) return 4;
    return 1;
}

std::string decode_base64(std::string_view input) {
    std::string output;
    output.reserve(input.size() * 3 / 4);
    unsigned value = 0;
    int bits = -8;
    for (unsigned char c : input) {
        if (c == '=') break;
        unsigned digit;
        if (c >= 'A' && c <= 'Z') digit = c - 'A';
        else if (c >= 'a' && c <= 'z') digit = c - 'a' + 26;
        else if (c >= '0' && c <= '9') digit = c - '0' + 52;
        else if (c == '+') digit = 62;
        else if (c == '/') digit = 63;
        else throw std::invalid_argument("Invalid NER normalizer charsmap");
        value = ((value << 6) | digit) & 0xFFFFFFu;
        bits += 6;
        if (bits >= 0) {
            output.push_back(static_cast<char>((value >> bits) & 0xFF));
            bits -= 8;
        }
    }
    return output;
}

std::pair<uint32_t, std::size_t> decode_utf8(std::string_view text, std::size_t position) {
    const auto first = static_cast<unsigned char>(text[position]);
    auto length = utf8_length(first);
    if (length > text.size() - position) length = 1;
    uint32_t cp = length == 1 ? first : first & ((1u << (8 - length - 1)) - 1u);
    if (length > 1) {
        for (std::size_t i = 1; i < length; ++i) {
            const auto next = static_cast<unsigned char>(text[position + i]);
            if ((next & 0xC0) != 0x80) { length = 1; cp = first; break; }
            cp = (cp << 6) | (next & 0x3F);
        }
    }
    return {cp, length};
}

#ifdef CAMOAI_WITH_ONNX

void append_utf8(std::string& output, uint32_t cp) {
    if (cp < 0x80) output.push_back(static_cast<char>(cp));
    else if (cp < 0x800) {
        output.push_back(static_cast<char>(0xC0 | (cp >> 6)));
        output.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else if (cp < 0x10000) {
        output.push_back(static_cast<char>(0xE0 | (cp >> 12)));
        output.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        output.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else {
        output.push_back(static_cast<char>(0xF0 | (cp >> 18)));
        output.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
        output.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        output.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    }
}

PrecompiledNormalizer PrecompiledNormalizer::from_base64(std::string_view encoded) {
    const auto bytes = decode_base64(encoded);
    if (bytes.size() < 4) throw std::invalid_argument("Invalid NER normalizer charsmap");
    auto read_u32 = [&](std::size_t at) {
        return static_cast<uint32_t>(static_cast<unsigned char>(bytes[at])) |
               (static_cast<uint32_t>(static_cast<unsigned char>(bytes[at + 1])) << 8) |
               (static_cast<uint32_t>(static_cast<unsigned char>(bytes[at + 2])) << 16) |
               (static_cast<uint32_t>(static_cast<unsigned char>(bytes[at + 3])) << 24);
    };
    const auto trie_size = read_u32(0);
    if (trie_size % 4 != 0 || trie_size > bytes.size() - 4)
        throw std::invalid_argument("Invalid NER normalizer charsmap");
    PrecompiledNormalizer result;
    const auto count = trie_size / 4;
    result.trie_.reserve(count);
    for (std::size_t i = 0; i < count; ++i) result.trie_.push_back(read_u32(4 + i * 4));
    result.normalized_ = bytes.substr(4 + trie_size);
    return result;
}

bool PrecompiledNormalizer::enabled() const { return !trie_.empty(); }

std::optional<std::string_view> PrecompiledNormalizer::transform(std::string_view chunk) const {
    if (!enabled() || chunk.empty()) return std::nullopt;
    std::size_t node_pos = 0;
    auto unit = trie_[0];
    node_pos ^= offset(unit);
    for (unsigned char c : chunk) {
        if (c == 0) break;
        node_pos ^= c;
        if (node_pos >= trie_.size()) return std::nullopt;
        unit = trie_[node_pos];
        if (label(unit) != c) return std::nullopt;
        node_pos ^= offset(unit);
        if (has_leaf(unit) && node_pos < trie_.size()) {
            const auto index = static_cast<std::size_t>(value(trie_[node_pos]));
            if (index >= normalized_.size()) return std::nullopt;
            auto end = normalized_.find('\0', index);
            if (end == std::string::npos) end = normalized_.size();
            return std::string_view(normalized_).substr(index, end - index);
        }
    }
    return std::nullopt;
}

#endif

bool is_combining_mark(uint32_t cp) {
    static constexpr std::array<std::pair<uint32_t, uint32_t>, 345> ranges{{
        {0x300, 0x36F}, {0x483, 0x489}, {0x591, 0x5BD}, {0x5BF, 0x5BF}, {0x5C1, 0x5C2}, {0x5C4, 0x5C5}, {0x5C7, 0x5C7}, {0x610, 0x61A},
        {0x64B, 0x65F}, {0x670, 0x670}, {0x6D6, 0x6DC}, {0x6DF, 0x6E4}, {0x6E7, 0x6E8}, {0x6EA, 0x6ED}, {0x711, 0x711}, {0x730, 0x74A},
        {0x7A6, 0x7B0}, {0x7EB, 0x7F3}, {0x7FD, 0x7FD}, {0x816, 0x819}, {0x81B, 0x823}, {0x825, 0x827}, {0x829, 0x82D}, {0x859, 0x85B},
        {0x898, 0x89F}, {0x8CA, 0x8E1}, {0x8E3, 0x902}, {0x93A, 0x93A}, {0x93C, 0x93C}, {0x941, 0x948}, {0x94D, 0x94D}, {0x951, 0x957},
        {0x962, 0x963}, {0x981, 0x981}, {0x9BC, 0x9BC}, {0x9C1, 0x9C4}, {0x9CD, 0x9CD}, {0x9E2, 0x9E3}, {0x9FE, 0x9FE}, {0xA01, 0xA02},
        {0xA3C, 0xA3C}, {0xA41, 0xA42}, {0xA47, 0xA48}, {0xA4B, 0xA4D}, {0xA51, 0xA51}, {0xA70, 0xA71}, {0xA75, 0xA75}, {0xA81, 0xA82},
        {0xABC, 0xABC}, {0xAC1, 0xAC5}, {0xAC7, 0xAC8}, {0xACD, 0xACD}, {0xAE2, 0xAE3}, {0xAFA, 0xAFF}, {0xB01, 0xB01}, {0xB3C, 0xB3C},
        {0xB3F, 0xB3F}, {0xB41, 0xB44}, {0xB4D, 0xB4D}, {0xB55, 0xB56}, {0xB62, 0xB63}, {0xB82, 0xB82}, {0xBC0, 0xBC0}, {0xBCD, 0xBCD},
        {0xC00, 0xC00}, {0xC04, 0xC04}, {0xC3C, 0xC3C}, {0xC3E, 0xC40}, {0xC46, 0xC48}, {0xC4A, 0xC4D}, {0xC55, 0xC56}, {0xC62, 0xC63},
        {0xC81, 0xC81}, {0xCBC, 0xCBC}, {0xCBF, 0xCBF}, {0xCC6, 0xCC6}, {0xCCC, 0xCCD}, {0xCE2, 0xCE3}, {0xD00, 0xD01}, {0xD3B, 0xD3C},
        {0xD41, 0xD44}, {0xD4D, 0xD4D}, {0xD62, 0xD63}, {0xD81, 0xD81}, {0xDCA, 0xDCA}, {0xDD2, 0xDD4}, {0xDD6, 0xDD6}, {0xE31, 0xE31},
        {0xE34, 0xE3A}, {0xE47, 0xE4E}, {0xEB1, 0xEB1}, {0xEB4, 0xEBC}, {0xEC8, 0xECE}, {0xF18, 0xF19}, {0xF35, 0xF35}, {0xF37, 0xF37},
        {0xF39, 0xF39}, {0xF71, 0xF7E}, {0xF80, 0xF84}, {0xF86, 0xF87}, {0xF8D, 0xF97}, {0xF99, 0xFBC}, {0xFC6, 0xFC6}, {0x102D, 0x1030},
        {0x1032, 0x1037}, {0x1039, 0x103A}, {0x103D, 0x103E}, {0x1058, 0x1059}, {0x105E, 0x1060}, {0x1071, 0x1074}, {0x1082, 0x1082}, {0x1085, 0x1086},
        {0x108D, 0x108D}, {0x109D, 0x109D}, {0x135D, 0x135F}, {0x1712, 0x1714}, {0x1732, 0x1733}, {0x1752, 0x1753}, {0x1772, 0x1773}, {0x17B4, 0x17B5},
        {0x17B7, 0x17BD}, {0x17C6, 0x17C6}, {0x17C9, 0x17D3}, {0x17DD, 0x17DD}, {0x180B, 0x180D}, {0x180F, 0x180F}, {0x1885, 0x1886}, {0x18A9, 0x18A9},
        {0x1920, 0x1922}, {0x1927, 0x1928}, {0x1932, 0x1932}, {0x1939, 0x193B}, {0x1A17, 0x1A18}, {0x1A1B, 0x1A1B}, {0x1A56, 0x1A56}, {0x1A58, 0x1A5E},
        {0x1A60, 0x1A60}, {0x1A62, 0x1A62}, {0x1A65, 0x1A6C}, {0x1A73, 0x1A7C}, {0x1A7F, 0x1A7F}, {0x1AB0, 0x1ACE}, {0x1B00, 0x1B03}, {0x1B34, 0x1B34},
        {0x1B36, 0x1B3A}, {0x1B3C, 0x1B3C}, {0x1B42, 0x1B42}, {0x1B6B, 0x1B73}, {0x1B80, 0x1B81}, {0x1BA2, 0x1BA5}, {0x1BA8, 0x1BA9}, {0x1BAB, 0x1BAD},
        {0x1BE6, 0x1BE6}, {0x1BE8, 0x1BE9}, {0x1BED, 0x1BED}, {0x1BEF, 0x1BF1}, {0x1C2C, 0x1C33}, {0x1C36, 0x1C37}, {0x1CD0, 0x1CD2}, {0x1CD4, 0x1CE0},
        {0x1CE2, 0x1CE8}, {0x1CED, 0x1CED}, {0x1CF4, 0x1CF4}, {0x1CF8, 0x1CF9}, {0x1DC0, 0x1DFF}, {0x200D, 0x200D}, {0x20D0, 0x20F0}, {0x2CEF, 0x2CF1},
        {0x2D7F, 0x2D7F}, {0x2DE0, 0x2DFF}, {0x302A, 0x302D}, {0x3099, 0x309A}, {0xA66F, 0xA672}, {0xA674, 0xA67D}, {0xA69E, 0xA69F}, {0xA6F0, 0xA6F1},
        {0xA802, 0xA802}, {0xA806, 0xA806}, {0xA80B, 0xA80B}, {0xA825, 0xA826}, {0xA82C, 0xA82C}, {0xA8C4, 0xA8C5}, {0xA8E0, 0xA8F1}, {0xA8FF, 0xA8FF},
        {0xA926, 0xA92D}, {0xA947, 0xA951}, {0xA980, 0xA982}, {0xA9B3, 0xA9B3}, {0xA9B6, 0xA9B9}, {0xA9BC, 0xA9BD}, {0xA9E5, 0xA9E5}, {0xAA29, 0xAA2E},
        {0xAA31, 0xAA32}, {0xAA35, 0xAA36}, {0xAA43, 0xAA43}, {0xAA4C, 0xAA4C}, {0xAA7C, 0xAA7C}, {0xAAB0, 0xAAB0}, {0xAAB2, 0xAAB4}, {0xAAB7, 0xAAB8},
        {0xAABE, 0xAABF}, {0xAAC1, 0xAAC1}, {0xAAEC, 0xAAED}, {0xAAF6, 0xAAF6}, {0xABE5, 0xABE5}, {0xABE8, 0xABE8}, {0xABED, 0xABED}, {0xFB1E, 0xFB1E},
        {0xFE00, 0xFE0F}, {0xFE20, 0xFE2F}, {0x101FD, 0x101FD}, {0x102E0, 0x102E0}, {0x10376, 0x1037A}, {0x10A01, 0x10A03}, {0x10A05, 0x10A06}, {0x10A0C, 0x10A0F},
        {0x10A38, 0x10A3A}, {0x10A3F, 0x10A3F}, {0x10AE5, 0x10AE6}, {0x10D24, 0x10D27}, {0x10EAB, 0x10EAC}, {0x10EFD, 0x10EFF}, {0x10F46, 0x10F50}, {0x10F82, 0x10F85},
        {0x11001, 0x11001}, {0x11038, 0x11046}, {0x11070, 0x11070}, {0x11073, 0x11074}, {0x1107F, 0x11081}, {0x110B3, 0x110B6}, {0x110B9, 0x110BA}, {0x110C2, 0x110C2},
        {0x11100, 0x11102}, {0x11127, 0x1112B}, {0x1112D, 0x11134}, {0x11173, 0x11173}, {0x11180, 0x11181}, {0x111B6, 0x111BE}, {0x111C9, 0x111CC}, {0x111CF, 0x111CF},
        {0x1122F, 0x11231}, {0x11234, 0x11234}, {0x11236, 0x11237}, {0x1123E, 0x1123E}, {0x11241, 0x11241}, {0x112DF, 0x112DF}, {0x112E3, 0x112EA}, {0x11300, 0x11301},
        {0x1133B, 0x1133C}, {0x11340, 0x11340}, {0x11366, 0x1136C}, {0x11370, 0x11374}, {0x11438, 0x1143F}, {0x11442, 0x11444}, {0x11446, 0x11446}, {0x1145E, 0x1145E},
        {0x114B3, 0x114B8}, {0x114BA, 0x114BA}, {0x114BF, 0x114C0}, {0x114C2, 0x114C3}, {0x115B2, 0x115B5}, {0x115BC, 0x115BD}, {0x115BF, 0x115C0}, {0x115DC, 0x115DD},
        {0x11633, 0x1163A}, {0x1163D, 0x1163D}, {0x1163F, 0x11640}, {0x116AB, 0x116AB}, {0x116AD, 0x116AD}, {0x116B0, 0x116B5}, {0x116B7, 0x116B7}, {0x1171D, 0x1171F},
        {0x11722, 0x11725}, {0x11727, 0x1172B}, {0x1182F, 0x11837}, {0x11839, 0x1183A}, {0x1193B, 0x1193C}, {0x1193E, 0x1193E}, {0x11943, 0x11943}, {0x119D4, 0x119D7},
        {0x119DA, 0x119DB}, {0x119E0, 0x119E0}, {0x11A01, 0x11A0A}, {0x11A33, 0x11A38}, {0x11A3B, 0x11A3E}, {0x11A47, 0x11A47}, {0x11A51, 0x11A56}, {0x11A59, 0x11A5B},
        {0x11A8A, 0x11A96}, {0x11A98, 0x11A99}, {0x11C30, 0x11C36}, {0x11C38, 0x11C3D}, {0x11C3F, 0x11C3F}, {0x11C92, 0x11CA7}, {0x11CAA, 0x11CB0}, {0x11CB2, 0x11CB3},
        {0x11CB5, 0x11CB6}, {0x11D31, 0x11D36}, {0x11D3A, 0x11D3A}, {0x11D3C, 0x11D3D}, {0x11D3F, 0x11D45}, {0x11D47, 0x11D47}, {0x11D90, 0x11D91}, {0x11D95, 0x11D95},
        {0x11D97, 0x11D97}, {0x11EF3, 0x11EF4}, {0x11F00, 0x11F01}, {0x11F36, 0x11F3A}, {0x11F40, 0x11F40}, {0x11F42, 0x11F42}, {0x13440, 0x13440}, {0x13447, 0x13455},
        {0x16AF0, 0x16AF4}, {0x16B30, 0x16B36}, {0x16F4F, 0x16F4F}, {0x16F8F, 0x16F92}, {0x16FE4, 0x16FE4}, {0x1BC9D, 0x1BC9E}, {0x1CF00, 0x1CF2D}, {0x1CF30, 0x1CF46},
        {0x1D167, 0x1D169}, {0x1D17B, 0x1D182}, {0x1D185, 0x1D18B}, {0x1D1AA, 0x1D1AD}, {0x1D242, 0x1D244}, {0x1DA00, 0x1DA36}, {0x1DA3B, 0x1DA6C}, {0x1DA75, 0x1DA75},
        {0x1DA84, 0x1DA84}, {0x1DA9B, 0x1DA9F}, {0x1DAA1, 0x1DAAF}, {0x1E000, 0x1E006}, {0x1E008, 0x1E018}, {0x1E01B, 0x1E021}, {0x1E023, 0x1E024}, {0x1E026, 0x1E02A},
        {0x1E08F, 0x1E08F}, {0x1E130, 0x1E136}, {0x1E2AE, 0x1E2AE}, {0x1E2EC, 0x1E2EF}, {0x1E4EC, 0x1E4EF}, {0x1E8D0, 0x1E8D6}, {0x1E944, 0x1E94A}, {0x1F3FB, 0x1F3FF},
        {0xE0100, 0xE01EF},
    }};
    auto found = std::upper_bound(ranges.begin(), ranges.end(), cp,
        [](uint32_t value, const auto& range) { return value < range.first; });
    if (found == ranges.begin()) return false;
    --found;
    return cp <= found->second;
}

bool is_unicode_space(uint32_t cp) {
    return cp == 0x20 || cp == 0x09 || cp == 0x0A || cp == 0x0D || cp == 0x0B || cp == 0x0C ||
           cp == 0x85 || cp == 0xA0 || cp == 0x1680 || (cp >= 0x2000 && cp <= 0x200A) ||
           cp == 0x2028 || cp == 0x2029 || cp == 0x202F || cp == 0x205F || cp == 0x3000;
}

#ifdef CAMOAI_WITH_ONNX

std::vector<NormalizedChar> normalize_text(const PrecompiledNormalizer& normalizer, std::string_view text) {
    struct RawChar {
        uint32_t cp;
        std::size_t start;
        std::size_t end;
    };
    std::vector<RawChar> raw;
    for (std::size_t position = 0; position < text.size();) {
        const auto [decoded, length] = decode_utf8(text, position);
        auto cp = decoded;
        if ((cp < 0x20 && cp != 0x09 && cp != 0x0A && cp != 0x0D) || (cp >= 0x7F && cp <= 0x9F))
            cp = ' ';
        raw.push_back({cp, position, position + length});
        position += length;
    }
    std::vector<NormalizedChar> result;
    auto emit = [&](std::string_view value, std::size_t old_begin, std::size_t old_end) {
        std::size_t output_index = 0;
        for (std::size_t position = 0; position < value.size();) {
            const auto [cp, length] = decode_utf8(value, position);
            std::size_t start = 0, end = 0;
            if (old_end > old_begin) {
                // Match tokenizers' alignment: a contraction maps to the
                // corresponding earlier original char; an expansion shares the
                // last original char alignment.
                const auto offset = std::min(output_index, old_end - old_begin - 1);
                start = raw[old_begin + offset].start;
                end = raw[old_begin + offset].end;
            }
            result.push_back({std::string(value.substr(position, length)), cp, start, end});
            ++output_index;
            position += length;
        }
    };
    auto encode = [](uint32_t cp) {
        std::string value;
        append_utf8(value, cp);
        return value;
    };
    for (std::size_t i = 0; i < raw.size();) {
        std::size_t j = i + 1;
        if (raw[i].cp == 0x0D && j < raw.size() && raw[j].cp == 0x0A) ++j;
        else while (j < raw.size() && is_combining_mark(raw[j].cp)) ++j;
        std::string chunk;
        for (auto k = i; k < j; ++k) chunk += encode(raw[k].cp);
        bool mapped = false;
        if (normalizer.enabled() && chunk.size() < 6) {
            if (auto transformed = normalizer.transform(chunk)) {
                emit(*transformed, i, j);
                mapped = true;
            }
        }
        if (!mapped) {
            for (auto k = i; k < j; ++k) {
                auto part = encode(raw[k].cp);
                if (auto transformed = normalizer.transform(part)) {
                    emit(*transformed, k, k + 1);
                } else {
                    emit(part, k, k + 1);
                }
            }
        }
        i = j;
    }
    return result;
}

std::string find_metaspace(const Json& node, std::string fallback) {
    if (!node.is_object()) return fallback;
    if (node.value("type", "") == "Metaspace" && node.contains("replacement") &&
        node.at("replacement").is_string())
        return node.at("replacement").get<std::string>();
    for (const auto& [key, value] : node.items()) {
        (void)key;
        if (value.is_structured()) {
            auto found = find_metaspace(value, {});
            if (!found.empty()) return found;
        }
    }
    return fallback;
}

#endif

} // namespace camo::detail
