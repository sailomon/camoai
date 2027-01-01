// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "detail.hpp"

#ifdef CAMOAI_WITH_ONNX
#include <algorithm>
#include <cmath>
#include <fstream>
#include <limits>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <vector>

namespace camo::detail {

// Incremental filter only. The vocabulary still checks every possible match.
static constexpr std::size_t candidate_bit_count = 1u << 21; // 256 KiB per tokenizer
static uint32_t extend_hash(uint32_t hash, std::string_view bytes) {
    for (unsigned char byte : bytes) hash = hash * 16777619u ^ byte;
    return hash;
}

int64_t UnigramTokenizer::find_id(std::initializer_list<const char*> names) const {
    for (auto* name : names) {
        if (auto found = added_.find(name); found != added_.end()) return found->second;
        if (auto found = vocabulary_.find(std::string_view(name)); found != vocabulary_.end())
            return found->second.id;
    }
    return -1;
}

UnigramTokenizer::UnigramTokenizer(const std::filesystem::path& file) {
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
        candidate_bits_.resize(candidate_bit_count);
        for (const auto& entry : vocab) {
            if (!entry.is_array() || entry.size() != 2 || !entry.at(0).is_string() ||
                !entry.at(1).is_number())
                throw std::invalid_argument("Invalid NER tokenizer vocabulary entry");
            const auto token = entry.at(0).get<std::string>();
            if (token.empty() || token.size() > 256 || tokens_.size() > std::numeric_limits<int64_t>::max())
                throw std::invalid_argument("Invalid NER tokenizer token");
            const auto id = static_cast<int64_t>(tokens_.size());
            tokens_.push_back(token);
            candidate_bits_[extend_hash(0, token) % candidate_bit_count] = true;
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

int64_t UnigramTokenizer::cls() const { return cls_id_; }
int64_t UnigramTokenizer::sep() const { return sep_id_; }

std::vector<Piece> UnigramTokenizer::tokenize(std::string_view text) const {
    std::vector<Piece> pieces;
    const auto normalized = normalize_text(normalizer_, text);
    struct Segment { std::size_t begin, end; int64_t id; };
    std::vector<Segment> segments, fused;
    std::string transformed;
    std::vector<std::size_t> trans;
    std::vector<double> best;
    std::vector<int> previous;
    std::vector<int64_t> token_id;
    std::size_t cursor = 0;
    while (cursor < normalized.size()) {
        while (cursor < normalized.size() && is_unicode_space(normalized[cursor].cp)) ++cursor;
        if (cursor >= normalized.size()) break;
        const auto word_first = cursor;
        while (cursor < normalized.size() && !is_unicode_space(normalized[cursor].cp)) ++cursor;
        const auto word_last = cursor;
        const auto word_start = normalized[word_first].start;
        const auto word_end = normalized[word_last - 1].end;

        // Unit zero is synthetic. Unit k > 0 maps to normalized[word_first + k - 1].
        const auto count = word_last - word_first + 1;
        transformed = replacement_;
        trans.resize(count + 1);
        trans[0] = 0;
        trans[1] = transformed.size();
        for (auto k = word_first; k < word_last; ++k) {
            transformed += normalized[k].bytes;
            trans[k - word_first + 2] = transformed.size();
        }

        const double unknown_score = min_score_ - 10.0;
        best.assign(count + 1, -std::numeric_limits<double>::infinity());
        previous.assign(count + 1, -1);
        token_id.resize(count + 1);
        best[0] = 0;
        for (std::size_t i = 0; i < count; ++i) {
            if (!std::isfinite(best[i])) continue;
            bool has_single = false;
            uint32_t hash = 0;
            for (std::size_t j = i + 1; j <= count; ++j) {
                const auto length = trans[j] - trans[i];
                if (length > max_token_bytes_) break;
                hash = extend_hash(hash, {transformed.data() + trans[j - 1], trans[j] - trans[j - 1]});
                if (!candidate_bits_[hash % candidate_bit_count]) continue;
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
        segments.clear();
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
        fused.clear();
        for (const auto& segment : segments) {
            if (!fused.empty() && fused.back().id == unk_id_ && segment.id == unk_id_)
                fused.back().end = segment.end;
            else
                fused.push_back(segment);
        }
        for (const auto& segment : fused) {
            const bool found = segment.end > 1;
            const auto start = segment.begin == 0 ? word_start : normalized[word_first + segment.begin - 1].start;
            const auto end = found ? normalized[word_first + segment.end - 2].end : word_start;
            const auto word = found ? text.substr(start, end - start) : std::string_view{};
            pieces.push_back({segment.id, start, end, word});
        }
    }
    return pieces;
}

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

} // namespace camo::detail
#endif
