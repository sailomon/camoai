#include "ner.hpp"
#include "ner_context.hpp"
#ifdef CAMOAI_TEST_NER_TRACE
#include <iomanip>
#include <iostream>
#endif
#include "work_sharing.hpp"

#include <nlohmann/json.hpp>

#include <set>
#include <stdexcept>
#include <string>

#ifdef CAMOAI_WITH_ONNX
#include <onnxruntime_cxx_api.h>
#include <re2/re2.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <fstream>
#include <limits>
#include <list>
#include <map>
#include <memory>
#include <mutex>
#include <thread>
#include <unordered_map>
#include <utility>
#endif

#include <cctype>

namespace camo {
using Json = nlohmann::json;

namespace {

const std::set<std::string_view> ner_option_keys{
    "model", "vocab", "config", "tokenizer", "architecture", "labels",
    "inputs", "output", "outputs", "threshold", "verified_samples",
    "exceptions", "thresholds", "continuation_margin", "max_tokens", "intra_op_threads",
    "actions", "default_action", "recheck"
};

void validate_ner_options(const Json& options) {
    if (!options.is_object()) throw std::invalid_argument("Expected a ner object");
    for (const auto& [key, value] : options.items()) {
        (void)value;
        if (!ner_option_keys.contains(key)) throw std::invalid_argument("Unknown ner option: " + key);
    }
}

} // namespace

#ifdef CAMOAI_WITH_ONNX
namespace {

enum class Action { allow, mask, redact, block };

Action parse_action(const std::string& value) {
    if (value == "allow") return Action::allow;
    if (value == "mask") return Action::mask;
    if (value == "redact") return Action::redact;
    if (value == "block") return Action::block;
    throw std::invalid_argument("Unknown NER action");
}

struct Piece {
    int64_t id;
    std::size_t start;
    std::size_t end;
    std::string_view word;
};

class Tokenizer {
public:
    virtual ~Tokenizer() = default;
    virtual int64_t cls() const = 0;
    virtual int64_t sep() const = 0;
    virtual std::vector<Piece> tokenize(std::string_view text) const = 0;
};

class WordPiece final : public Tokenizer {
    std::unordered_map<std::string, int64_t> vocabulary_;
    const RE2 words_{R"([!-/:-@\[-`{-~\p{P}\p{Han}]|[^\s\p{Z}\p{P}\p{Han}!-/:-@\[-`{-~]+)"};

public:
    explicit WordPiece(const std::filesystem::path& file) {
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

    int64_t cls() const override { return vocabulary_.at("[CLS]"); }
    int64_t sep() const override { return vocabulary_.at("[SEP]"); }

    std::vector<Piece> tokenize(std::string_view text) const override {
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
};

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

class PrecompiledNormalizer {
    std::vector<uint64_t> trie_;
    std::string normalized_;
    static bool has_leaf(uint64_t unit) { return ((unit >> 8) & 1u) != 0; }
    static uint64_t value(uint64_t unit) { return unit & ((1ULL << 31) - 1); }
    static uint64_t label(uint64_t unit) { return unit & ((1ULL << 31) | 0xFFu); }
    static uint64_t offset(uint64_t unit) {
        return (unit >> 10) << ((unit & (1ULL << 9)) >> 6);
    }
public:
    static PrecompiledNormalizer from_base64(std::string_view encoded) {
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
    bool enabled() const { return !trie_.empty(); }
    std::optional<std::string_view> transform(std::string_view chunk) const {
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
};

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

struct NormalizedChar {
    std::string bytes;
    uint32_t cp;
    std::size_t start;
    std::size_t end;
};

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

class UnigramTokenizer final : public Tokenizer {
    struct Entry {
        int64_t id;
        double score;
    };
    std::vector<std::string> tokens_;
    std::unordered_map<std::string_view, Entry> vocabulary_;
    std::unordered_map<std::string, int64_t> added_;
    std::string replacement_;
    PrecompiledNormalizer normalizer_;
    int64_t cls_id_ = -1;
    int64_t sep_id_ = -1;
    int64_t unk_id_ = -1;
    std::size_t max_token_bytes_ = 1;
    double min_score_ = std::numeric_limits<double>::infinity();

    int64_t find_id(std::initializer_list<const char*> names) const {
        for (auto* name : names) {
            if (auto found = added_.find(name); found != added_.end()) return found->second;
            if (auto found = vocabulary_.find(std::string_view(name)); found != vocabulary_.end())
                return found->second.id;
        }
        return -1;
    }

public:
    explicit UnigramTokenizer(const std::filesystem::path& file) {
        try {
            std::ifstream input(file, std::ios::binary);
            if (!input) throw std::invalid_argument("Cannot open NER tokenizer");
            input.seekg(0, std::ios::end);
            const auto size = input.tellg();
            if (size <= 0 || size > 64 * 1024 * 1024)
                throw std::invalid_argument("Invalid NER tokenizer file size");
            input.seekg(0, std::ios::beg);
            std::string data(static_cast<std::size_t>(size), '\0');
            input.read(data.data(), static_cast<std::streamsize>(data.size()));
            if (!input) throw std::invalid_argument("Cannot read NER tokenizer");
            const auto root = Json::parse(data);
            const auto& model = root.at("model");
            if (model.at("type") != "Unigram")
                throw std::invalid_argument("Unsupported NER tokenizer model");
            const auto& vocab = model.at("vocab");
            if (!vocab.is_array() || vocab.size() < 4 || vocab.size() > 1000000)
                throw std::invalid_argument("Invalid NER tokenizer vocabulary");
            tokens_.reserve(vocab.size());
            for (const auto& entry : vocab) {
                if (!entry.is_array() || entry.size() != 2 || !entry.at(0).is_string() ||
                    !entry.at(1).is_number())
                    throw std::invalid_argument("Invalid NER tokenizer vocabulary entry");
                const auto token = entry.at(0).get<std::string>();
                if (token.empty() || token.size() > 256 || tokens_.size() > std::numeric_limits<int64_t>::max())
                    throw std::invalid_argument("Invalid NER tokenizer token");
                const auto id = static_cast<int64_t>(tokens_.size());
                tokens_.push_back(token);
                const auto score = entry.at(1).get<double>();
                if (!vocabulary_.emplace(std::string_view(tokens_.back()), Entry{id, score}).second)
                    throw std::invalid_argument("Duplicate NER tokenizer token");
                max_token_bytes_ = std::max(max_token_bytes_, token.size());
                min_score_ = std::min(min_score_, score);
            }
            if (root.contains("normalizer") && root.at("normalizer").is_object()) {
                const auto& normalizer = root.at("normalizer");
                if (normalizer.value("type", "") == "Precompiled") {
                    if (!normalizer.contains("precompiled_charsmap") ||
                        !normalizer.at("precompiled_charsmap").is_string())
                        throw std::invalid_argument("Invalid NER tokenizer normalizer");
                    normalizer_ = PrecompiledNormalizer::from_base64(
                        normalizer.at("precompiled_charsmap").get_ref<const std::string&>());
                }
            }
            if (root.contains("added_tokens")) {
                for (const auto& entry : root.at("added_tokens")) {
                    if (!entry.is_object() || !entry.contains("id") || !entry.at("id").is_number_integer() ||
                        !entry.contains("content") || !entry.at("content").is_string())
                        throw std::invalid_argument("Invalid NER tokenizer special token");
                    const auto id = entry.at("id").get<int64_t>();
                    if (id < 0) throw std::invalid_argument("Invalid NER tokenizer token id");
                    added_[entry.at("content").get<std::string>()] = id;
                }
            }
            const auto unk = model.contains("unk_id") && model.at("unk_id").is_number_integer()
                ? model.at("unk_id").get<int64_t>() : find_id({"<unk>", "[UNK]"});
            unk_id_ = unk >= 0 ? unk : find_id({"<unk>", "[UNK]"});
            cls_id_ = find_id({"<s>", "<cls>", "[CLS]"});
            sep_id_ = find_id({"</s>", "<sep>", "[SEP]"});
            if (unk_id_ < 0 || cls_id_ < 0 || sep_id_ < 0)
                throw std::invalid_argument("Invalid NER tokenizer special tokens");
            replacement_ = find_metaspace(root.value("pre_tokenizer", Json::object()), "\xE2\x96\x81");
            if (replacement_.empty() || replacement_.size() > 16)
                throw std::invalid_argument("Invalid NER tokenizer metaspace");
        } catch (const Json::exception&) {
            throw std::invalid_argument("Invalid NER tokenizer JSON");
        }
    }

    int64_t cls() const override { return cls_id_; }
    int64_t sep() const override { return sep_id_; }

    std::vector<Piece> tokenize(std::string_view text) const override {
        std::vector<Piece> pieces;
        const auto normalized = normalize_text(normalizer_, text);
        std::size_t cursor = 0;
        while (cursor < normalized.size()) {
            while (cursor < normalized.size() && is_unicode_space(normalized[cursor].cp)) ++cursor;
            if (cursor >= normalized.size()) break;
            const auto word_first = cursor;
            while (cursor < normalized.size() && !is_unicode_space(normalized[cursor].cp)) ++cursor;
            const auto word_last = cursor;
            const auto word_start = normalized[word_first].start;
            const auto word_end = normalized[word_last - 1].end;

            struct Unit {
                std::size_t orig_start;
                std::size_t orig_end;
                std::size_t bytes;
                bool synthetic;
            };
            std::string transformed;
            std::size_t reserve = replacement_.size();
            for (auto k = word_first; k < word_last; ++k) reserve += normalized[k].bytes.size();
            transformed.reserve(reserve);
            std::vector<Unit> units;
            units.push_back({word_start, word_start, replacement_.size(), true});
            transformed += replacement_;
            for (auto k = word_first; k < word_last; ++k) {
                transformed += normalized[k].bytes;
                units.push_back({normalized[k].start, normalized[k].end, normalized[k].bytes.size(), false});
            }
            const auto count = units.size();
            std::vector<std::size_t> trans(count + 1, 0);
            for (std::size_t u = 0; u < count; ++u) trans[u + 1] = trans[u] + units[u].bytes;

            const double unknown_score = min_score_ - 10.0;
            std::vector<double> best(count + 1, -std::numeric_limits<double>::infinity());
            std::vector<int> previous(count + 1, -1);
            std::vector<int64_t> token_id(count + 1, -1);
            best[0] = 0;
            for (std::size_t i = 0; i < count; ++i) {
                if (!std::isfinite(best[i])) continue;
                bool has_single = false;
                for (std::size_t j = i + 1; j <= count; ++j) {
                    const auto length = trans[j] - trans[i];
                    if (length > max_token_bytes_) break;
                    const std::string_view candidate(transformed.data() + trans[i], length);
                    if (auto found = vocabulary_.find(candidate); found != vocabulary_.end()) {
                        if (j == i + 1) has_single = true;
                        const auto score = best[i] + found->second.score;
                        if (score > best[j]) {
                            best[j] = score;
                            previous[j] = static_cast<int>(i);
                            token_id[j] = found->second.id;
                        }
                    }
                }
                if (!has_single && unk_id_ >= 0 && best[i] + unknown_score > best[i + 1]) {
                    best[i + 1] = best[i] + unknown_score;
                    previous[i + 1] = static_cast<int>(i);
                    token_id[i + 1] = unk_id_;
                }
            }
            struct Segment { std::size_t begin, end; int64_t id; };
            std::vector<Segment> segments;
            for (std::size_t position = count; position > 0;) {
                const auto parent = previous[position];
                if (parent < 0) {
                    segments.clear();
                    break;
                }
                segments.push_back({static_cast<std::size_t>(parent), position, token_id[position]});
                position = static_cast<std::size_t>(parent);
            }
            std::reverse(segments.begin(), segments.end());
            if (segments.empty()) {
                pieces.push_back({unk_id_, word_start, word_end, text.substr(word_start, word_end - word_start)});
                continue;
            }
            std::vector<Segment> fused;
            for (const auto& segment : segments) {
                if (!fused.empty() && fused.back().id == unk_id_ && segment.id == unk_id_)
                    fused.back().end = segment.end;
                else
                    fused.push_back(segment);
            }
            for (const auto& segment : fused) {
                std::size_t start = word_start;
                std::size_t end = word_end;
                bool found = false;
                for (auto u = segment.begin; u < segment.end; ++u) {
                    if (units[u].synthetic) continue;
                    if (!found) start = units[u].orig_start;
                    end = units[u].orig_end;
                    found = true;
                }
                if (!found && units.size() > 1) {
                    start = units[1].orig_start;
                    end = units[1].orig_end;
                    found = true;
                }
                const auto word = found ? text.substr(start, end - start) : std::string_view{};
                pieces.push_back({segment.id, start, end, word});
            }
        }
        return pieces;
    }
};

std::unique_ptr<Tokenizer> load_tokenizer(const Json& options, const std::filesystem::path& directory) {
    auto resolve = [&](const std::string& relative) {
        if (relative.empty() || relative.find(char(0)) != std::string::npos)
            throw std::invalid_argument("Invalid NER tokenizer path");
        return directory / relative;
    };
    if (options.contains("tokenizer")) {
        const auto& tokenizer = options.at("tokenizer");
        if (tokenizer.is_string()) {
            const auto path = tokenizer.get<std::string>();
            if (path.ends_with(".json")) return std::make_unique<UnigramTokenizer>(resolve(path));
            return std::make_unique<WordPiece>(resolve(path));
        }
        if (!tokenizer.is_object()) throw std::invalid_argument("Expected NER tokenizer path or object");
        std::string type = tokenizer.value("type", "");
        for (const auto& [key, value] : tokenizer.items()) {
            (void)value;
            if (key != "type" && key != "vocab" && key != "path" && key != "file")
                throw std::invalid_argument("Unknown NER tokenizer setting: " + key);
        }
        if (type.empty()) throw std::invalid_argument("Expected NER tokenizer type");
        if (type == "wordpiece") {
            if (!tokenizer.contains("vocab") || !tokenizer.at("vocab").is_string())
                throw std::invalid_argument("WordPiece tokenizer requires vocab");
            return std::make_unique<WordPiece>(resolve(tokenizer.at("vocab").get<std::string>()));
        }
        if (type == "unigram" || type == "tokenizer_json" || type == "xlm-r" || type == "sentencepiece") {
            const auto file = tokenizer.contains("path") ? tokenizer.at("path") :
                tokenizer.contains("file") ? tokenizer.at("file") : Json();
            if (!file.is_string()) throw std::invalid_argument("JSON tokenizer requires path");
            return std::make_unique<UnigramTokenizer>(resolve(file.get<std::string>()));
        }
        throw std::invalid_argument("Unsupported NER tokenizer type: " + type);
    }
    if (options.contains("vocab")) {
        if (!options.at("vocab").is_string()) throw std::invalid_argument("Expected NER vocabulary path");
        return std::make_unique<WordPiece>(resolve(options.at("vocab").get<std::string>()));
    }
    throw std::invalid_argument("Missing NER tokenizer or vocab");
}

struct Label {
    std::string tag;
    Action action;
    double threshold = 0;
    std::set<std::string, std::less<>> exceptions{};
};

struct WindowToken {
    std::size_t start = 0;
    std::size_t end = 0;
    std::size_t label = 0;
    bool active = false;
    double probability = 0;
};

class WindowCache {
    struct Entry {
        std::string key;
        std::vector<WindowToken> tokens;
        std::size_t charge = 0;
    };
    static constexpr std::size_t max_entries = 4096;
    static constexpr std::size_t max_bytes = 32 * 1024 * 1024;
    mutable std::mutex mutex_;
    mutable std::list<Entry> entries_;
    mutable std::unordered_map<std::string, std::list<Entry>::iterator> index_;
    mutable std::size_t bytes_ = 0;

public:
    bool find(const std::string& key, std::vector<WindowToken>& tokens) const {
        std::lock_guard lock(mutex_);
        auto found = index_.find(key);
        if (found == index_.end()) return false;
        entries_.splice(entries_.begin(), entries_, found->second);
        tokens = found->second->tokens;
        return true;
    }

    void store(std::string key, std::vector<WindowToken> tokens) const {
        const auto charge = sizeof(Entry) + 2 * key.size() + tokens.capacity() * sizeof(WindowToken);
        if (charge > max_bytes) return;
        std::lock_guard lock(mutex_);
        if (index_.contains(key)) return;
        while (!entries_.empty() && (entries_.size() >= max_entries || bytes_ + charge > max_bytes)) {
            bytes_ -= entries_.back().charge;
            index_.erase(entries_.back().key);
            entries_.pop_back();
        }
        entries_.push_front(Entry{std::move(key), std::move(tokens), charge});
        index_.emplace(entries_.front().key, entries_.begin());
        bytes_ += charge;
    }
};

std::vector<std::string> read_label_tags(const Json& options, const std::filesystem::path& directory,
                                         Json& metadata, bool& has_metadata) {
    has_metadata = false;
    if (options.contains("config")) {
        if (!options.at("config").is_string()) throw std::invalid_argument("Expected NER config path");
        std::ifstream input(directory / options.at("config").get<std::string>());
        if (!input) throw std::invalid_argument("Cannot open NER metadata");
        metadata = Json::parse(input);
        has_metadata = true;
        static const std::set<std::string_view> model_types{
            "bert", "xlm-roberta", "roberta", "deberta", "deberta-v2",
            "openai_privacy_filter", "modernbert"
        };
        if (!metadata.is_object() || !metadata.contains("model_type") ||
            !metadata.at("model_type").is_string() ||
            !model_types.contains(metadata.at("model_type").get_ref<const std::string&>()))
            throw std::invalid_argument("Unsupported NER model architecture metadata");
    }
    std::vector<std::string> tags;
    if (options.contains("labels")) {
        const auto& labels = options.at("labels");
        if (labels.is_array()) {
            for (const auto& entry : labels) {
                if (!entry.is_string()) throw std::invalid_argument("Expected NER label string");
                tags.push_back(entry.get<std::string>());
            }
        } else if (labels.is_object()) {
            const auto expected_keys = labels.size();
            for (std::size_t i = 0; i < expected_keys; ++i) {
                const auto key = std::to_string(i);
                if (!labels.contains(key) || !labels.at(key).is_string())
                    throw std::invalid_argument("Expected contiguous NER label ids");
                tags.push_back(labels.at(key).get<std::string>());
            }
        } else {
            throw std::invalid_argument("Expected NER labels array or id map");
        }
    } else if (has_metadata) {
        const auto& labels = metadata.at("id2label");
        if (!labels.is_object() || labels.size() < 2)
            throw std::invalid_argument("Expected token classification labels");
        const auto count = labels.size();
        for (std::size_t i = 0; i < count; ++i) {
            const auto key = std::to_string(i);
            if (!labels.contains(key) || !labels.at(key).is_string())
                throw std::invalid_argument("Expected contiguous id2label entries");
            tags.push_back(labels.at(key).get<std::string>());
        }
    } else {
        throw std::invalid_argument("Expected ner.labels or ner.config");
    }
    if (tags.size() < 2 || tags.size() > 1024)
        throw std::invalid_argument("Expected 2-1024 NER labels");
    std::set<std::string> seen;
    for (const auto& tag : tags) {
        if (!seen.insert(tag).second) throw std::invalid_argument("Duplicate NER label");
        if (tag == "O") continue;
        if (tag.size() < 3 || (tag[0] != 'B' && tag[0] != 'I' && tag[0] != 'E' && tag[0] != 'S') ||
            tag[1] != '-' || tag.substr(2).empty())
            throw std::invalid_argument("Expected BIO or BIOES labels");
    }
    return tags;
}

class BertDetector final : public EntityDetector {
    Ort::Env env_{ORT_LOGGING_LEVEL_FATAL, "CamoAI"};
    mutable Ort::Session session_{nullptr};
    std::unique_ptr<Tokenizer> tokenizer_;
    std::vector<Label> labels_;
    struct InputBinding {
        enum class Role { ids, mask, types } role;
        std::string name;
    };
    std::vector<InputBinding> inputs_;
    std::string output_name_;
    std::size_t window_;
    double threshold_;
    double continuation_margin_ = 0;
    std::shared_ptr<WorkSharing> workers_;
    mutable std::atomic_size_t inferences_{0};
    mutable WindowCache window_cache_;
    bool recheck_enabled_ = true;
    std::size_t recheck_max_fragments_ = 4;
    std::size_t recheck_context_chars_ = 128;
    unsigned recheck_timeout_ms_ = 50;
    double recheck_margin_ = 0.1;
    mutable std::atomic_size_t recheck_fragments_{0};
    mutable std::atomic_size_t recheck_timeouts_{0};
    mutable std::atomic_size_t recheck_detections_{0};

    struct Probe {
        std::size_t start, end;
        std::string_view category;
        bool detected = false;
    };
    std::string quality_;

    void run_window(const std::vector<Piece>& pieces, std::size_t begin, std::size_t end,
                    std::vector<WindowToken>& tokens, Probe* probe) const {
        const auto count = end - begin + 2;
        std::vector<int64_t> ids{tokenizer_->cls()};
        ids.reserve(count);
        for (auto i = begin; i < end; ++i) ids.push_back(pieces[i].id);
        ids.push_back(tokenizer_->sep());
        std::vector<int64_t> attention(count, 1);
        std::vector<int64_t> segments(count, 0);
        const std::array<int64_t, 2> shape{1, static_cast<int64_t>(count)};
        auto memory = Ort::MemoryInfo::CreateCpu(OrtArenaAllocator, OrtMemTypeDefault);
        std::vector<Ort::Value> tensors;
        std::vector<const char*> names;
        for (const auto& binding : inputs_) {
            names.push_back(binding.name.c_str());
            auto& data = binding.role == InputBinding::Role::ids ? ids :
                binding.role == InputBinding::Role::mask ? attention : segments;
            tensors.push_back(Ort::Value::CreateTensor<int64_t>(memory, data.data(), count, shape.data(), shape.size()));
        }
        const char* output = output_name_.c_str();
        auto result = session_.Run(Ort::RunOptions{nullptr}, names.data(), tensors.data(), names.size(), &output, 1);
        const auto info = result.front().GetTensorTypeAndShapeInfo();
        const auto dims = info.GetShape();
        if (info.GetElementType() != ONNX_TENSOR_ELEMENT_DATA_TYPE_FLOAT || dims.size() != 3 ||
            dims[0] != 1 || dims[1] != static_cast<int64_t>(count) ||
            dims[2] != static_cast<int64_t>(labels_.size())) throw InferenceFailed();
        const auto* logits = result.front().GetTensorData<float>();
        ::camoai::detail::ContinuationContext context;
        for (auto i = begin; i < end; ++i) {
            const auto* scores = logits + (i - begin + 1) * labels_.size();
            const auto* best = std::max_element(scores, scores + labels_.size());
            double sum = 0;
            for (std::size_t j = 0; j < labels_.size(); ++j) sum += std::exp(scores[j] - *best);
            if (!std::isfinite(sum)) throw InferenceFailed();
            const auto label_index = static_cast<std::size_t>(best - scores);
            const auto& label = labels_[label_index];
            const double probability = 1.0 / sum;
#ifdef CAMOAI_TEST_NER_TRACE
            if (!probe) std::cout << begin << ' ' << i << ' ' << label_index << ' '
                                  << std::setprecision(17) << probability << '\n';
#endif
            const bool eligible = label.action != Action::allow && !label.exceptions.contains(pieces[i].word);
            const bool active = continuation_margin_ == 0 ? eligible && probability >= label.threshold :
                context.accept(label.tag, probability, label.threshold, continuation_margin_, eligible,
                               pieces[i].start < pieces[i].end);
            if (probe) {
                if (active && pieces[i].start < probe->end && pieces[i].end > probe->start &&
                    std::string_view(label.tag).substr(2) == probe->category)
                    probe->detected = true;
                continue;
            }
            if (active && label.action == Action::block) throw PolicyBlocked();
            if (pieces[i].start == pieces[i].end) continue;
            tokens.push_back({pieces[i].start, pieces[i].end, label_index, active, probability});
        }
    }

    // Evaluate one reviewed word/category pair per sample, outside live traffic.
    void evaluate(const Json& samples) {
        if (!samples.is_array() || samples.empty() || samples.size() > 128)
            throw std::invalid_argument("Expected 1-128 verified NER samples");
        struct Stats { std::size_t tp = 0, fp = 0, tn = 0, fn = 0; };
        std::size_t tp = 0, fp = 0, tn = 0, fn = 0;
        std::map<std::pair<std::string, std::string>, Stats> groups;
        std::set<std::array<std::string,3>> seen;
        for (const auto& sample : samples) {
            if (!sample.is_object() || !sample.contains("text") || !sample.contains("word") ||
                !sample.contains("category") || !sample.contains("expected"))
                throw std::invalid_argument("Invalid or duplicate verified NER sample");
            std::string language = "unspecified";
            if (sample.contains("language")) {
                if (!sample.at("language").is_string())
                    throw std::invalid_argument("Expected verified NER sample language string");
                language = sample.at("language").get<std::string>();
                if (language.empty() || language.size() > 32 ||
                    language.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-") != std::string::npos)
                    throw std::invalid_argument("Invalid verified NER sample language");
            }
            const auto text = sample.at("text").get<std::string>();
            const auto word = sample.at("word").get<std::string>();
            const auto category = sample.at("category").get<std::string>();
            const auto allowed_size = sample.contains("language") ? 5u : 4u;
            if (sample.size()!=allowed_size || !sample.at("expected").is_boolean() || text.size()>2048 || word.empty() ||
                !seen.insert({text,word,category}).second ||
                std::none_of(labels_.begin(),labels_.end(),[&](const auto& label) {
                    return label.action != Action::allow && label.tag.substr(2)==category;
                })) throw std::invalid_argument("Invalid or duplicate verified NER sample");
            const auto pieces = tokenizer_->tokenize(text);
            std::size_t occurrence = std::string::npos;
            std::size_t occurrences = 0;
            for (auto position = text.find(word); position != std::string::npos;
                 position = text.find(word, position + 1)) {
                const auto end = position + word.size();
                if (position) {
                    const auto previous = previous_char_start(text, position);
                    if (is_word_char(decode_utf8(text, previous).first)) continue;
                }
                if (end < text.size() && is_word_char(decode_utf8(text, end).first)) continue;
                occurrence = position;
                ++occurrences;
            }
            if (occurrences != 1 || pieces.size()>window_-2)
                throw std::invalid_argument("Expected one unique review word in a single NER window");
            Probe probe{occurrence, occurrence + word.size(), category};
            std::vector<WindowToken> unused;
            run_window(pieces,0,pieces.size(),unused,&probe);
            auto& group = groups[{language, category}];
            if (sample.at("expected").get<bool>()) {
                if (probe.detected) { ++tp; ++group.tp; } else { ++fn; ++group.fn; }
            } else {
                if (probe.detected) { ++fp; ++group.fp; } else { ++tn; ++group.tn; }
            }
        }
        quality_ = "camoai_ner_verified_samples " + std::to_string(samples.size()) + "\n" +
            "camoai_ner_verified_false_positives " + std::to_string(fp) + "\n" +
            "camoai_ner_verified_true_negatives " + std::to_string(tn) + "\n" +
            "camoai_ner_verified_true_positives " + std::to_string(tp) + "\n" +
            "camoai_ner_verified_false_negatives " + std::to_string(fn) + "\n";
        if (fp+tn) quality_ += "camoai_ner_verified_false_positive_ratio " +
            std::to_string(static_cast<double>(fp)/(fp+tn)) + "\n";
        if (tp+fn) quality_ += "camoai_ner_verified_false_negative_ratio " +
            std::to_string(static_cast<double>(fn)/(tp+fn)) + "\n";
        for (const auto& [key, stats] : groups) {
            const auto suffix = "{language=\"" + key.first + "\",category=\"" + key.second + "\"}";
            const auto count = stats.tp + stats.fn + stats.fp + stats.tn;
            quality_ += "camoai_ner_verified_samples" + suffix + " " + std::to_string(count) + "\n" +
                "camoai_ner_verified_false_positives" + suffix + " " + std::to_string(stats.fp) + "\n" +
                "camoai_ner_verified_true_negatives" + suffix + " " + std::to_string(stats.tn) + "\n" +
                "camoai_ner_verified_true_positives" + suffix + " " + std::to_string(stats.tp) + "\n" +
                "camoai_ner_verified_false_negatives" + suffix + " " + std::to_string(stats.fn) + "\n";
            if (stats.fp + stats.tn) quality_ += "camoai_ner_verified_false_positive_ratio" + suffix + " " +
                std::to_string(static_cast<double>(stats.fp)/(stats.fp+stats.tn)) + "\n";
            if (stats.tp + stats.fn) quality_ += "camoai_ner_verified_false_negative_ratio" + suffix + " " +
                std::to_string(static_cast<double>(stats.fn)/(stats.tp+stats.fn)) + "\n";
        }
    }

public:
    std::string quality_metrics() const override {
        return quality_ +
            "camoai_ner_recheck_fragments_total " + std::to_string(recheck_fragments_.load()) + "\n" +
            "camoai_ner_recheck_timeouts_total " + std::to_string(recheck_timeouts_.load()) + "\n" +
            "camoai_ner_recheck_detections_total " + std::to_string(recheck_detections_.load()) + "\n";
    }

    BertDetector(const Json& options, const std::filesystem::path& directory,
                 std::shared_ptr<WorkSharing> workers, std::string_view profile)
        : tokenizer_(load_tokenizer(options, directory)),
          window_(options.value("max_tokens", std::size_t{512})), threshold_(options.value("threshold", 0.85)),
          workers_(std::move(workers)) {
        static const std::set<std::string_view> profiles{"balanced", "strict", "maximum"};
        if (!profile.empty() && !profiles.contains(profile))
            throw std::invalid_argument("Unknown privacy profile");
        auto category_kind = [](std::string_view category) {
            if (category == "PERSON" || category == "PER" || category == "CONTACT" ||
                category == "ADDRESS" || category == "GOV_ID" || category == "FINANCIAL" ||
                category == "NETWORK_ID" || category == "RECORD_ID" || category == "DATE_OF_BIRTH" ||
                category == "SECRET") return 1;
            if (category == "ORGANIZATION" || category == "ORGANISATION" || category == "ORG" ||
                category == "LOCATION" || category == "LOC" || category == "DATE" ||
                category == "AGE" || category == "DEMOGRAPHIC" || category == "OTHER" ||
                category == "MISC") return 2;
            return 0;
        };
        const auto actions = options.value("actions", Json::object());
        if (!actions.is_object() || window_ < 8 || window_ > 512 || threshold_ < 0 || threshold_ > 1) {
            throw std::invalid_argument("Invalid NER options");
        }
        if (options.contains("recheck")) {
            const auto& recheck = options.at("recheck");
            if (!recheck.is_object()) throw std::invalid_argument("Expected ner.recheck object");
            for (const auto& [key, value] : recheck.items()) {
                (void)value;
                if (key != "enabled" && key != "max_fragments" && key != "context_chars" &&
                    key != "timeout_ms" && key != "margin")
                    throw std::invalid_argument("Unknown ner.recheck setting: " + key);
            }
            if (recheck.contains("enabled")) {
                if (!recheck.at("enabled").is_boolean())
                    throw std::invalid_argument("Expected ner.recheck.enabled boolean");
                recheck_enabled_ = recheck.at("enabled").get<bool>();
            }
            auto read_size = [&](const char* name, std::size_t fallback, std::size_t minimum, std::size_t maximum) {
                if (!recheck.contains(name)) return fallback;
                const auto& value = recheck.at(name);
                if (!value.is_number_unsigned() || value < minimum || value > maximum)
                    throw std::invalid_argument(std::string("Invalid ner.recheck.") + name);
                return value.get<std::size_t>();
            };
            recheck_max_fragments_ = read_size("max_fragments", 4, 0, 64);
            recheck_context_chars_ = read_size("context_chars", 128, 16, 2048);
            recheck_timeout_ms_ = static_cast<unsigned>(read_size("timeout_ms", 50, 1, 5000));
            if (recheck.contains("margin")) {
                const auto& value = recheck.at("margin");
                if (!value.is_number() || value <= 0 || value > 0.5)
                    throw std::invalid_argument("Expected ner.recheck.margin between 0 and 0.5");
                recheck_margin_ = value.get<double>();
            }
        }
        static const std::set<std::string_view> architectures{
            "token_classification", "bert", "bert_token_classification",
            "xlmr", "xlm-r", "xlm-roberta", "roberta", "deberta", "deberta-v2",
            "openai_privacy_filter"
        };
        if (options.contains("architecture")) {
            if (!options.at("architecture").is_string() ||
                !architectures.contains(options.at("architecture").get_ref<const std::string&>()))
                throw std::invalid_argument("Unsupported NER architecture");
        }
        Action profile_fallback = profile == "strict" || profile == "maximum" ? Action::mask : Action::allow;
        const auto fallback = options.contains("default_action")
            ? parse_action(options.value("default_action", "mask"))
            : (profile.empty() ? Action::mask : profile_fallback);
        Json metadata;
        bool has_metadata = false;
        const auto tags = read_label_tags(options, directory, metadata, has_metadata);
        if (has_metadata) {
            const auto configured_window = metadata.value("max_position_embeddings", std::size_t{512});
            if (window_ > configured_window)
                throw std::invalid_argument("NER max_tokens exceeds model position limit");
        }
        if (options.contains("continuation_margin")) {
            const auto& margin = options.at("continuation_margin");
            if (!margin.is_number() || !(margin >= 0 && margin <= 1))
                throw std::invalid_argument("Expected ner.continuation_margin between 0 and 1");
            continuation_margin_ = margin.get<double>();
        }
        auto thresholds = options.value("thresholds", Json::object());
        if (!thresholds.is_object()) throw std::invalid_argument("Expected ner.thresholds object");
        auto exceptions = options.value("exceptions", Json::object());
        if (!exceptions.is_object()) throw std::invalid_argument("Expected ner.exceptions object");
        auto unused = actions;
        for (std::size_t i = 0; i < tags.size(); ++i) {
            const auto& tag = tags[i];
            if (tag == "O") {
                labels_.push_back({tag, Action::allow});
                continue;
            }
            const auto category = tag.substr(2);
            const auto overrides = options.find("thresholds");
            double cutoff = threshold_;
            if (overrides != options.end() && overrides->contains(category)) {
                const auto& value = overrides->at(category);
                if (!value.is_number() || !(value >= 0 && value <= 1))
                    throw std::invalid_argument("Expected NER threshold between 0 and 1");
                cutoff = value.get<double>();
                thresholds.erase(category);
            }
            unused.erase(category);
            Action action = fallback;
            if (actions.contains(category)) {
                action = parse_action(actions.at(category).get<std::string>());
            } else if (!profile.empty()) {
                const auto kind = category_kind(category);
                if (profile == "balanced") {
                    if (kind == 1) action = category == "SECRET" ? Action::redact : Action::mask;
                    else if (kind == 2) action = Action::allow;
                } else if (profile == "strict") {
                    if (category == "SECRET") action = Action::redact;
                    else if (kind == 1) action = Action::mask;
                    else if (kind == 2) action = category == "OTHER" || category == "MISC" ? Action::allow : Action::mask;
                } else if (profile == "maximum") {
                    if (category == "SECRET") action = Action::redact;
                    else if (kind == 1 || kind == 2) action = Action::mask;
                }
            }
            labels_.push_back({tag, action, cutoff});
            if (options.contains("exceptions") && options.at("exceptions").contains(category)) {
                const auto& words = options.at("exceptions").at(category);
                if (!words.is_array() || words.empty() || words.size() > 1024 || labels_.back().action == Action::allow)
                    throw std::invalid_argument("Expected 1-1024 exceptions for an active NER category");
                for (const auto& entry : words) {
                    const auto& word = entry.get_ref<const std::string&>();
                    if (word.empty() || word.size() > 256 || !labels_.back().exceptions.insert(word).second)
                        throw std::invalid_argument("Invalid or duplicate NER exception");
                    const auto pieces = tokenizer_->tokenize(word);
                    if (pieces.empty() || pieces.front().word != word)
                        throw std::invalid_argument("NER exceptions must be single words");
                }
                exceptions.erase(category);
            }
        }
        if (!exceptions.empty()) throw std::invalid_argument("Unknown NER exception category");
        if (!thresholds.empty()) throw std::invalid_argument("Unknown NER threshold category");
        if (!unused.empty()) throw std::invalid_argument("Unknown NER label: " + unused.begin().key());
        Ort::SessionOptions settings;
        auto intra = std::clamp(std::thread::hardware_concurrency(), 1u, 4u);
        if (options.contains("intra_op_threads")) {
            const auto& value = options.at("intra_op_threads");
            if (!value.is_number_integer() || value < 1 || value > 64)
                throw std::invalid_argument("Expected an integer ner.intra_op_threads from 1 to 64");
            intra = value.get<unsigned>();
        }
        settings.SetIntraOpNumThreads(static_cast<int>(intra));
        settings.SetInterOpNumThreads(1);
        if (!options.contains("model") || !options.at("model").is_string())
            throw std::invalid_argument("Missing NER model path");
        const auto file = directory / options.at("model").get<std::string>();
        session_ = Ort::Session(env_, file.c_str(), settings);
        Ort::AllocatorWithDefaultOptions allocator;
        std::vector<std::string> model_inputs;
        std::set<std::string> input_names;
        for (std::size_t i = 0; i < session_.GetInputCount(); ++i) {
            const std::string name = session_.GetInputNameAllocated(i, allocator).get();
            model_inputs.push_back(name);
        }
        Json input_config;
        if (options.contains("inputs")) {
            input_config = options.at("inputs");
            if (!input_config.is_object())
                throw std::invalid_argument("Expected ner.inputs object");
            for (const auto& [role, name] : input_config.items()) {
                if (role != "input_ids" && role != "attention_mask" && role != "token_type_ids")
                    throw std::invalid_argument("Unknown NER input role: " + role);
                if (!name.is_string() || name.get_ref<const std::string&>().empty())
                    throw std::invalid_argument("Expected NER input tensor name");
                if (!input_names.insert(name.get<std::string>()).second)
                    throw std::invalid_argument("Duplicate NER input tensor name");
            }
            if (input_config.size() != input_names.size())
                throw std::invalid_argument("Duplicate NER input tensor name");
        }
        auto bind = [&](const char* role, InputBinding::Role kind, bool required) {
            std::string name = role;
            if (input_config.is_object() && input_config.contains(role)) {
                name = input_config.at(role).get<std::string>();
            } else if (input_config.is_object()) {
                if (std::find(model_inputs.begin(), model_inputs.end(), name) == model_inputs.end()) {
                    if (required) throw std::invalid_argument(std::string("Missing NER model input: ") + name);
                    return;
                }
            }
            if (std::find(model_inputs.begin(), model_inputs.end(), name) == model_inputs.end()) {
                if (required) throw std::invalid_argument(std::string("Missing NER model input: ") + name);
                return;
            }
            inputs_.push_back({kind, name});
        };
        if (input_config.is_object()) {
            bind("input_ids", InputBinding::Role::ids, true);
            if (input_config.contains("attention_mask")) bind("attention_mask", InputBinding::Role::mask, false);
            if (input_config.contains("token_type_ids")) bind("token_type_ids", InputBinding::Role::types, false);
            for (const auto& name : model_inputs) {
                const auto bound = std::ranges::any_of(inputs_, [&](const auto& binding) { return binding.name == name; });
                if (!bound) throw std::invalid_argument("Unmapped NER model input: " + name);
            }
        } else {
            bind("input_ids", InputBinding::Role::ids, true);
            bind("attention_mask", InputBinding::Role::mask, false);
            bind("token_type_ids", InputBinding::Role::types, false);
            for (const auto& name : model_inputs) {
                const auto bound = std::ranges::any_of(inputs_, [&](const auto& binding) { return binding.name == name; });
                if (!bound) throw std::invalid_argument("Unsupported NER model input: " + name);
            }
        }
        Ort::AllocatorWithDefaultOptions output_allocator;
        std::vector<std::string> model_outputs;
        for (std::size_t i = 0; i < session_.GetOutputCount(); ++i)
            model_outputs.push_back(session_.GetOutputNameAllocated(i, output_allocator).get());
        if (model_outputs.empty()) throw std::invalid_argument("NER model has no outputs");
        std::string configured_output;
        if (options.contains("output")) {
            if (!options.at("output").is_string())
                throw std::invalid_argument("Expected NER output tensor name");
            configured_output = options.at("output").get<std::string>();
        }
        if (options.contains("outputs")) {
            const auto& outputs = options.at("outputs");
            if (!outputs.is_object() || outputs.size() != outputs.count("logits") ||
                !outputs.at("logits").is_string())
                throw std::invalid_argument("Expected ner.outputs.logits");
            if (!configured_output.empty()) throw std::invalid_argument("Specify only one NER output");
            configured_output = outputs.at("logits").get<std::string>();
        }
        if (configured_output.empty()) {
            output_name_ = model_outputs.front();
        } else {
            if (std::find(model_outputs.begin(), model_outputs.end(), configured_output) == model_outputs.end())
                throw std::invalid_argument("Unknown NER output tensor: " + configured_output);
            output_name_ = configured_output;
        }
        std::vector<WindowToken> warmup;
        run_window({}, 0, 0, warmup, nullptr);
        if (options.contains("verified_samples")) evaluate(options.at("verified_samples"));
    }

    std::size_t active_rules() const override {
        std::set<std::string> categories;
        for (const auto& label : labels_) {
            if (label.action != Action::allow) categories.insert(label.tag.substr(2));
        }
        return categories.size();
    }

    std::size_t inferences() const override { return inferences_; }

    static bool is_word_char(uint32_t cp) {
        if (cp < 0x80) return std::isalnum(static_cast<unsigned char>(cp)) != 0;
        if (is_unicode_space(cp) || is_combining_mark(cp)) return !is_unicode_space(cp);
        if ((cp >= 0x80 && cp <= 0xBF) || cp == 0xD7 || cp == 0xF7) return false;
        if (cp >= 0x2000 && cp <= 0x2BFF) return false;
        if (cp >= 0x3000 && cp <= 0x303F) return false;
        if (cp >= 0xFF01 && cp <= 0xFF0F) return false;
        if (cp >= 0xFF1A && cp <= 0xFF20) return false;
        if (cp >= 0xFF3B && cp <= 0xFF40) return false;
        if (cp >= 0xFF5B && cp <= 0xFF65) return false;
        return true;
    }

    static std::size_t previous_char_start(std::string_view text, std::size_t position) {
        auto start = position;
        while (start > 0 && (static_cast<unsigned char>(text[start - 1]) & 0xC0) == 0x80) --start;
        if (start > 0) --start;
        return start;
    }

    static void extend_span(std::string_view text, Detection& span) {
        while (span.end < text.size()) {
            const auto [cp, length] = decode_utf8(text, span.end);
            if (cp < 0x300 || cp == 0x200D || (cp >= 0x1F3FB && cp <= 0x1F3FF) ||
                !is_combining_mark(cp)) break;
            span.end += length;
        }
        auto count_chars = [](std::string_view value, std::size_t begin, std::size_t end) {
            std::size_t count = 0;
            while (begin < end) {
                ++count;
                begin += decode_utf8(value, begin).second;
            }
            return count;
        };
        if (span.start > 0 && span.start < text.size()) {
            const auto previous = previous_char_start(text, span.start);
            if (is_word_char(decode_utf8(text, previous).first) &&
                is_word_char(decode_utf8(text, span.start).first)) {
                auto candidate = span.start;
                while (candidate > 0) {
                    const auto start = previous_char_start(text, candidate);
                    if (!is_word_char(decode_utf8(text, start).first)) break;
                    candidate = start;
                }
                if (count_chars(text, candidate, span.start) <= 64) span.start = candidate;
            }
        }
        if (span.end > 0 && span.end < text.size()) {
            const auto previous = previous_char_start(text, span.end);
            if (is_word_char(decode_utf8(text, previous).first) &&
                is_word_char(decode_utf8(text, span.end).first)) {
                auto candidate = span.end;
                while (candidate < text.size()) {
                    const auto [cp, length] = decode_utf8(text, candidate);
                    if (!is_word_char(cp)) break;
                    candidate += length;
                }
                if (count_chars(text, span.end, candidate) <= 64) span.end = candidate;
            }
        }
    }

    void detect(std::string_view text, std::vector<Detection>& matches) const override {
        const auto pieces = tokenizer_->tokenize(text);
        const auto capacity = window_ - 2;
        // Mirror the reference geometry: a 256-token window shares 64 tokens.
        const auto overlap = std::min<std::size_t>(window_ / 4, capacity / 2);
        if (pieces.empty()) return;
        const auto stride = capacity - overlap;
        const auto count = pieces.size() <= capacity ? 1 : 1 + (pieces.size() - capacity + stride - 1) / stride;
        try {
            std::vector<std::vector<WindowToken>> windows(count);
            const bool use_cache = count > 1;
            auto word_boundary = [&](std::size_t position) {
                if (position == 0 || position >= text.size()) return true;
                const auto previous = previous_char_start(text, position);
                return !(is_word_char(decode_utf8(text, previous).first) &&
                         is_word_char(decode_utf8(text, position).first));
            };
            auto process = [&](std::size_t i) {
                const auto begin = i * stride;
                const auto end = std::min(pieces.size(), begin + capacity);
                const auto base = pieces[begin].start;
                const auto stop = pieces[end - 1].end;
                const bool aligned = use_cache && stop - base <= 64 * 1024 &&
                    (begin == 0 || (pieces[begin - 1].start != pieces[begin].start &&
                                    word_boundary(pieces[begin].start))) &&
                    (end == pieces.size() || (pieces[end].start != pieces[end - 1].start &&
                                              word_boundary(stop)));
                if (!aligned) {
                    ++inferences_;
                    run_window(pieces, begin, end, windows[i], nullptr);
                    return;
                }
                std::string key(text.substr(base, stop - base));
                std::vector<WindowToken> cached;
                if (window_cache_.find(key, cached)) {
                    for (auto token : cached) {
                        token.start += base;
                        token.end += base;
                        windows[i].push_back(token);
                    }
                    return;
                }
                ++inferences_;
                run_window(pieces, begin, end, windows[i], nullptr);
                std::vector<WindowToken> relative;
                relative.reserve(windows[i].size());
                for (const auto& token : windows[i])
                    relative.push_back({token.start - base, token.end - base, token.label,
                                        token.active, token.probability});
                try { window_cache_.store(std::move(key), std::move(relative)); } catch (...) {}
            };
            if (workers_) workers_->run(count, text.size(), true, process);
            else for (std::size_t i = 0; i < count; ++i) process(i);
            auto same_offsets = [](const WindowToken& a, const WindowToken& b) {
                return a.start == b.start && a.end == b.end;
            };
            auto shared_run = [&](const std::vector<WindowToken>& previous,
                                  const std::vector<WindowToken>& current, std::size_t expected) {
                const auto limit = std::min(previous.size(), current.size());
                expected = std::min(expected, limit);
                if (expected) {
                    bool equal = true;
                    for (std::size_t i = 0; i < expected; ++i)
                        if (!same_offsets(previous[previous.size() - expected + i], current[i])) {
                            equal = false;
                            break;
                        }
                    if (equal) return expected;
                }
                for (std::size_t run = limit; run > 0; --run) {
                    bool equal = true;
                    for (std::size_t i = 0; i < run; ++i)
                        if (!same_offsets(previous[previous.size() - run + i], current[i])) {
                            equal = false;
                            break;
                        }
                    if (equal) return run;
                }
                return std::size_t{0};
            };
            std::vector<WindowToken> stitched;
            if (windows.size() == 1) {
                stitched = windows.front();
            } else if (!windows.empty()) {
                std::vector<std::size_t> shared(windows.size() - 1);
                for (std::size_t r = 0; r + 1 < windows.size(); ++r)
                    shared[r] = shared_run(windows[r], windows[r + 1], overlap);
                for (std::size_t r = 0; r < windows.size(); ++r) {
                    const auto head = r > 0 ? shared[r - 1] / 2 : 0;
                    auto tail = windows[r].size();
                    if (r + 1 < windows.size()) tail -= shared[r] - shared[r] / 2;
                    if (head < tail)
                        stitched.insert(stitched.end(), windows[r].begin() + head, windows[r].begin() + tail);
                }
            }
            std::vector<Detection> decoded;
            bool open = false;
            std::string_view category;
            std::size_t span_start = 0, span_end = 0;
            bool span_redact = false;
            float span_confidence = 0;
            auto flush = [&]() {
                if (!open) return;
                decoded.push_back({span_start, span_end, span_redact, false, 0,
                                   span_confidence, DetectionSource::ner});
                open = false;
                span_confidence = 0;
            };
            for (const auto& token : stitched) {
                if (!token.active) { flush(); continue; }
                const auto& label = labels_[token.label];
                if (label.action == Action::allow) { flush(); continue; }
                if (label.action == Action::block) throw PolicyBlocked();
                const auto prefix = label.tag[0];
                const auto entity = std::string_view(label.tag).substr(2);
                const bool redact = label.action == Action::redact;
                if (prefix == 'S') {
                    flush();
                    decoded.push_back({token.start, token.end, redact, false, 0,
                                       static_cast<float>(token.probability), DetectionSource::ner});
                    continue;
                }
                if (prefix == 'B') {
                    flush();
                    open = true;
                    category = entity;
                    span_start = token.start;
                    span_end = token.end;
                    span_redact = redact;
                    span_confidence = static_cast<float>(token.probability);
                    continue;
                }
                if (open && category == entity) {
                    span_start = std::min(span_start, token.start);
                    span_end = std::max(span_end, token.end);
                    span_redact = span_redact || redact;
                    span_confidence = std::max(span_confidence, static_cast<float>(token.probability));
                    if (prefix == 'E') flush();
                } else {
                    flush();
                    open = true;
                    category = entity;
                    span_start = token.start;
                    span_end = token.end;
                    span_redact = redact;
                    span_confidence = static_cast<float>(token.probability);
                }
            }
            flush();
            for (auto& span : decoded) extend_span(text, span);
            // Bounded second pass for low-confidence fragments near the active
            // threshold. Only a limited number of fragments are re-evaluated
            // with surrounding context and the deadline stops additional work;
            // timeout keeps the first-pass decision instead of failing the request.
            if (recheck_enabled_ && recheck_max_fragments_ > 0) {
                struct Fragment {
                    std::size_t start = 0;
                    std::size_t end = 0;
                    std::string_view category;
                };
                std::vector<Fragment> fragments;
                for (const auto& token : stitched) {
                    if (fragments.size() >= recheck_max_fragments_) break;
                    if (token.active) continue;
                    const auto& label = labels_[token.label];
                    if (label.action == Action::allow) continue;
                    const auto probability = token.probability;
                    if (probability < label.threshold - recheck_margin_ ||
                        probability >= label.threshold) continue;
                    if (!label.exceptions.empty()) {
                        const auto surface = text.substr(token.start, token.end - token.start);
                        if (label.exceptions.contains(surface)) continue;
                    }
                    const auto entity = std::string_view(label.tag).substr(2);
                    if (!fragments.empty() && token.start <= fragments.back().end + 2 &&
                        fragments.back().category == entity) {
                        fragments.back().end = std::max(fragments.back().end, token.end);
                    } else {
                        fragments.push_back({token.start, token.end, entity});
                    }
                }
                const auto deadline = std::chrono::steady_clock::now() +
                    std::chrono::milliseconds(recheck_timeout_ms_);
                for (const auto& fragment : fragments) {
                    ++recheck_fragments_;
                    if (std::chrono::steady_clock::now() >= deadline) {
                        ++recheck_timeouts_;
                        break;
                    }
                    std::size_t context_start = fragment.start;
                    for (std::size_t count = 0; count < recheck_context_chars_ && context_start > 0; ++count) {
                        --context_start;
                        while (context_start > 0 &&
                               (static_cast<unsigned char>(text[context_start]) & 0xC0) == 0x80)
                            --context_start;
                    }
                    std::size_t context_end = fragment.end;
                    for (std::size_t count = 0; count < recheck_context_chars_ && context_end < text.size(); ++count) {
                        const auto [cp, length] = decode_utf8(text, context_end);
                        (void)cp;
                        context_end += std::max<std::size_t>(1, length);
                    }
                    const auto context = text.substr(context_start, context_end - context_start);
                    const auto context_pieces = tokenizer_->tokenize(context);
                    if (context_pieces.empty()) continue;
                    const auto frag_start = fragment.start - context_start;
                    const auto frag_end = fragment.end - context_start;
                    std::size_t first = 0;
                    while (first < context_pieces.size() && context_pieces[first].end <= frag_start) ++first;
                    std::size_t last = first;
                    while (last < context_pieces.size() && context_pieces[last].start < frag_end) ++last;
                    if (first >= last) continue;
                    const auto capacity = window_ - 2;
                    if (last - first > capacity) {
                        const auto center = (first + last) / 2;
                        first = center > capacity / 2 ? center - capacity / 2 : 0;
                        if (first + capacity > context_pieces.size())
                            first = context_pieces.size() > capacity ? context_pieces.size() - capacity : 0;
                        last = std::min(context_pieces.size(), first + capacity);
                    }
                    std::vector<WindowToken> rechecked;
                    ++inferences_;
                    run_window(context_pieces, first, last, rechecked, nullptr);
                    bool added = false;
                    for (const auto& token : rechecked) {
                        if (!token.active) continue;
                        const auto start = token.start + context_start;
                        const auto end = token.end + context_start;
                        if (start >= fragment.end || end <= fragment.start) continue;
                        const auto& label = labels_[token.label];
                        if (label.action == Action::allow || label.action == Action::block) continue;
                        Detection detection{start, end, label.action == Action::redact, false, 0,
                                            static_cast<float>(token.probability), DetectionSource::ner};
                        extend_span(text, detection);
                        decoded.push_back(detection);
                        added = true;
                    }
                    if (added) ++recheck_detections_;
                }
            }
            std::sort(decoded.begin(), decoded.end(), [](const Detection& a, const Detection& b) {
                return a.start < b.start || (a.start == b.start && a.end < b.end);
            });
            std::vector<Detection> merged;
            for (auto span : decoded) {
                if (span.start >= span.end) continue;
                if (!merged.empty() && span.start < merged.back().end) {
                    merged.back().end = std::max(merged.back().end, span.end);
                    merged.back().redact = merged.back().redact || span.redact;
                    merged.back().block = merged.back().block || span.block;
                } else {
                    merged.push_back(span);
                }
            }
            matches.insert(matches.end(), merged.begin(), merged.end());
        } catch (const Ort::Exception&) {
            throw InferenceFailed();
        }
    }
};

class CompositeDetector final : public EntityDetector {
    std::vector<Detector> detectors_;
public:
    explicit CompositeDetector(std::vector<Detector> detectors) : detectors_(std::move(detectors)) {}

    std::string quality_metrics() const override {
        std::string result;
        for (const auto& detector : detectors_) result += detector->quality_metrics();
        return result;
    }

    std::size_t active_rules() const override {
        std::size_t total = 0;
        for (const auto& detector : detectors_) total += detector->active_rules();
        return total;
    }

    std::size_t inferences() const override {
        std::size_t total = 0;
        for (const auto& detector : detectors_) total += detector->inferences();
        return total;
    }

    void detect(std::string_view text, std::vector<Detection>& matches) const override {
        for (const auto& detector : detectors_) detector->detect(text, matches);
    }
};

Detector load_single_model(const Json& options, const std::filesystem::path& directory,
                           std::shared_ptr<WorkSharing> workers, std::string_view profile) {
    if (options.contains("max_tokens") && !options.at("max_tokens").is_number_unsigned())
        throw std::invalid_argument("Expected an integer ner.max_tokens");
    if (options.contains("threshold") && !options.at("threshold").is_number())
        throw std::invalid_argument("Expected ner.threshold number");
    if (options.contains("model") && !options.at("model").is_string())
        throw std::invalid_argument("Expected ner.model path");
    return std::make_shared<BertDetector>(options, directory, std::move(workers), profile);
}

} // namespace
#endif

Detector load_ner(const Json& options, const std::filesystem::path& directory,
                  std::shared_ptr<WorkSharing> workers, std::string_view profile) {
    if (!options.is_object()) throw std::invalid_argument("Expected a ner object");
    if (options.contains("models")) {
        if (options.size() != 1) throw std::invalid_argument("ner.models cannot be combined with other ner options");
        const auto& models = options.at("models");
        if (!models.is_object() || models.empty() || models.size() > 16)
            throw std::invalid_argument("Expected 1-16 named NER models");
        for (const auto& [name, spec] : models.items()) {
            if (name.empty() || name.size() > 64 ||
                name.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-") != std::string::npos)
                throw std::invalid_argument("Invalid NER model name");
            validate_ner_options(spec);
            if (spec.contains("models")) throw std::invalid_argument("Nested ner.models are not supported");
        }
#ifdef CAMOAI_WITH_ONNX
        std::vector<Detector> detectors;
        detectors.reserve(models.size());
        for (const auto& [name, spec] : models.items()) {
            (void)name;
            detectors.push_back(load_single_model(spec, directory, workers, profile));
        }
        if (detectors.size() == 1) return detectors.front();
        return std::make_shared<CompositeDetector>(std::move(detectors));
#else
        throw std::runtime_error("NER requires a build with CAMOAI_ONNXRUNTIME_ROOT");
#endif
    }
    validate_ner_options(options);
#ifdef CAMOAI_WITH_ONNX
    return load_single_model(options, directory, std::move(workers), profile);
#else
    throw std::runtime_error("NER requires a build with CAMOAI_ONNXRUNTIME_ROOT");
#endif
}

std::vector<NerToken> tokenize_ner_file(const std::filesystem::path& tokenizer_path,
                                        std::string_view text) {
#ifdef CAMOAI_WITH_ONNX
    std::unique_ptr<Tokenizer> tokenizer;
    if (tokenizer_path.extension() == ".json") tokenizer = std::make_unique<UnigramTokenizer>(tokenizer_path);
    else tokenizer = std::make_unique<WordPiece>(tokenizer_path);
    std::vector<NerToken> result;
    for (const auto& piece : tokenizer->tokenize(text))
        result.push_back({piece.id, piece.start, piece.end});
    return result;
#else
    (void)tokenizer_path;
    (void)text;
    throw std::runtime_error("NER requires a build with CAMOAI_ONNXRUNTIME_ROOT");
#endif
}

} // namespace camo
