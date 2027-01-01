// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include "ner/ner.hpp"

#include <filesystem>
#include <cstdint>
#include <initializer_list>
#include <limits>
#include <list>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

#include "core/json.hpp"

#ifdef CAMOAI_WITH_ONNX
#include <re2/re2.h>
#endif

namespace camo::detail {

using Json = camo::Json;

inline const std::set<std::string_view> ner_option_keys{
    "model", "fallback_model", "backend", "vocab", "config", "tokenizer",
    "architecture", "labels", "inputs", "output", "outputs", "threshold",
    "verified_samples", "exceptions", "thresholds", "continuation_margin",
    "max_tokens", "intra_op_threads", "actions", "default_action", "recheck"
};

void validate_ner_options(const Json& options);

std::pair<uint32_t, std::size_t> decode_utf8(std::string_view text, std::size_t position);
bool is_combining_mark(uint32_t cp);
bool is_unicode_space(uint32_t cp);
bool is_word_char(uint32_t cp);
std::size_t previous_char_start(std::string_view text, std::size_t position);
void extend_span(std::string_view text, Detection& span);

struct WindowToken {
    std::size_t start = 0;
    std::size_t end = 0;
    std::size_t label = 0;
    bool active = false;
    double probability = 0;
    float person_score = 0;
};

class WindowCache {
    struct Entry {
        std::string key;
        std::vector<WindowToken> tokens;
        std::size_t charge = 0;
    };
    std::size_t max_entries = 4096;
    std::size_t max_bytes = 32 * 1024 * 1024;
    mutable std::mutex mutex_;
    mutable std::list<Entry> entries_;
    mutable std::unordered_map<std::string, std::list<Entry>::iterator> index_;
    mutable std::size_t bytes_ = 0;

public:
    WindowCache() = default;
    WindowCache(std::size_t entries_limit, std::size_t bytes_limit)
        : max_entries(entries_limit), max_bytes(bytes_limit) {}
    bool find(const std::string& key, std::vector<WindowToken>& tokens) const;
    void store(std::string key, std::vector<WindowToken> tokens) const;
};

#ifdef CAMOAI_WITH_ONNX

enum class Action { allow, mask, redact, block };

Action parse_action(const std::string& value);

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
    explicit WordPiece(const std::filesystem::path& file);
    int64_t cls() const override;
    int64_t sep() const override;
    std::vector<Piece> tokenize(std::string_view text) const override;
};

std::string decode_base64(std::string_view input);
void append_utf8(std::string& output, uint32_t cp);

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
    static PrecompiledNormalizer from_base64(std::string_view encoded);
    bool enabled() const;
    std::optional<std::string_view> transform(std::string_view chunk) const;
};

struct NormalizedChar {
    std::string bytes;
    uint32_t cp;
    std::size_t start;
    std::size_t end;
};

std::vector<NormalizedChar> normalize_text(const PrecompiledNormalizer& normalizer, std::string_view text);
std::string find_metaspace(const Json& node, std::string fallback);

class UnigramTokenizer final : public Tokenizer {
    struct Entry {
        int64_t id;
        double score;
    };
    std::vector<std::string> tokens_;
    std::unordered_map<std::string_view, Entry> vocabulary_;
    std::vector<bool> candidate_bits_;
    std::unordered_map<std::string, int64_t> added_;
    std::string replacement_;
    PrecompiledNormalizer normalizer_;
    int64_t cls_id_ = -1;
    int64_t sep_id_ = -1;
    int64_t unk_id_ = -1;
    std::size_t max_token_bytes_ = 1;
    double min_score_ = std::numeric_limits<double>::infinity();

    int64_t find_id(std::initializer_list<const char*> names) const;

public:
    explicit UnigramTokenizer(const std::filesystem::path& file);
    int64_t cls() const override;
    int64_t sep() const override;
    std::vector<Piece> tokenize(std::string_view text) const override;
};

std::unique_ptr<Tokenizer> load_tokenizer(const Json& options, const std::filesystem::path& directory);

struct Label {
    std::string tag;
    Action action;
    double threshold = 0;
    std::set<std::string, std::less<>> exceptions{};
};

std::vector<std::string> read_label_tags(const Json& options, const std::filesystem::path& directory,
                                         Json& metadata, bool& has_metadata);

Detector load_single_model(const Json& options, const std::filesystem::path& directory,
                           std::shared_ptr<WorkSharing> workers, std::string_view profile);

#endif

} // namespace camo::detail
