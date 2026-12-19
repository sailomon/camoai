#include "ner.hpp"
#include "work_sharing.hpp"

#include <nlohmann/json.hpp>

#ifdef CAMOAI_WITH_ONNX
#include <onnxruntime_cxx_api.h>
#include <re2/re2.h>

#include <algorithm>
#include <array>
#include <cmath>
#include <fstream>
#include <limits>
#include <list>
#include <map>
#include <memory>
#include <mutex>
#include <set>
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
    "exceptions", "thresholds", "max_tokens", "intra_op_threads",
    "actions", "default_action"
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
    int64_t cls_id_ = -1;
    int64_t sep_id_ = -1;
    int64_t unk_id_ = -1;
    std::size_t max_token_bytes_ = 1;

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
                if (!vocabulary_.emplace(std::string_view(tokens_.back()), Entry{id, entry.at(1).get<double>()}).second)
                    throw std::invalid_argument("Duplicate NER tokenizer token");
                max_token_bytes_ = std::max(max_token_bytes_, token.size());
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
        std::size_t cursor = 0;
        auto space = [](unsigned char c) {
            return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v';
        };
        while (cursor < text.size()) {
            while (cursor < text.size() && space(static_cast<unsigned char>(text[cursor]))) ++cursor;
            if (cursor >= text.size()) break;
            const auto word_start = cursor;
            while (cursor < text.size() && !space(static_cast<unsigned char>(text[cursor]))) ++cursor;
            const auto word_end = cursor;

            struct Unit {
                std::size_t orig_start;
                std::size_t orig_end;
                bool synthetic;
            };
            std::string transformed;
            transformed.reserve(replacement_.size() + (word_end - word_start));
            std::vector<Unit> units;
            units.push_back({word_start, word_start, true});
            transformed += replacement_;
            for (auto position = word_start; position < word_end;) {
                const auto length = std::min<std::size_t>(
                    utf8_length(static_cast<unsigned char>(text[position])), word_end - position);
                transformed.append(text.substr(position, length));
                units.push_back({position, position + length, false});
                position += length;
            }
            const auto count = units.size();
            std::vector<std::size_t> trans(count + 1, 0);
            std::size_t running = 0;
            for (std::size_t u = 0; u < count; ++u) {
                trans[u] = running;
                running += u == 0 ? replacement_.size() : units[u].orig_end - units[u].orig_start;
            }
            trans[count] = running;

            const double unknown_score = -1000.0;
            std::vector<double> best(count + 1, -std::numeric_limits<double>::infinity());
            std::vector<int> previous(count + 1, -1);
            std::vector<int64_t> token_id(count + 1, -1);
            best[0] = 0;
            for (std::size_t i = 0; i < count; ++i) {
                if (!std::isfinite(best[i])) continue;
                for (std::size_t j = i + 1; j <= count; ++j) {
                    const auto length = trans[j] - trans[i];
                    if (length > max_token_bytes_) break;
                    const std::string_view candidate(transformed.data() + trans[i], length);
                    if (auto found = vocabulary_.find(candidate); found != vocabulary_.end()) {
                        const auto score = best[i] + found->second.score;
                        if (score > best[j]) {
                            best[j] = score;
                            previous[j] = static_cast<int>(i);
                            token_id[j] = found->second.id;
                        }
                    }
                }
                if (best[i] + unknown_score > best[i + 1]) {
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
            for (const auto& segment : segments) {
                std::size_t start = word_start;
                std::size_t end = word_start;
                bool found = false;
                for (auto u = segment.begin; u < segment.end; ++u) {
                    if (units[u].synthetic) continue;
                    if (!found) start = units[u].orig_start;
                    end = units[u].orig_end;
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

class WindowCache {
    struct Entry {
        std::string key;
        std::vector<Detection> spans;
        std::size_t charge = 0;
    };
    static constexpr std::size_t max_entries = 4096;
    static constexpr std::size_t max_bytes = 32 * 1024 * 1024;
    mutable std::mutex mutex_;
    mutable std::list<Entry> entries_;
    mutable std::unordered_map<std::string, std::list<Entry>::iterator> index_;
    mutable std::size_t bytes_ = 0;

public:
    bool find(const std::string& key, std::vector<Detection>& spans) const {
        std::lock_guard lock(mutex_);
        auto found = index_.find(key);
        if (found == index_.end()) return false;
        entries_.splice(entries_.begin(), entries_, found->second);
        spans = found->second->spans;
        return true;
    }

    void store(std::string key, std::vector<Detection> spans) const {
        const auto charge = sizeof(Entry) + 2 * key.size() + spans.capacity() * sizeof(Detection);
        if (charge > max_bytes) return;
        std::lock_guard lock(mutex_);
        if (index_.contains(key)) return;
        while (!entries_.empty() && (entries_.size() >= max_entries || bytes_ + charge > max_bytes)) {
            bytes_ -= entries_.back().charge;
            index_.erase(entries_.back().key);
            entries_.pop_back();
        }
        entries_.push_front(Entry{std::move(key), std::move(spans), charge});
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
    std::shared_ptr<WorkSharing> workers_;
    mutable std::atomic_size_t inferences_{0};
    mutable WindowCache window_cache_;

    void classify(const std::vector<Piece>& pieces, std::size_t begin, std::size_t end,
                  std::vector<Detection>& matches) const {
        infer(pieces, begin, end, matches, nullptr);
    }

    struct Probe {
        std::size_t start, end;
        std::string_view category;
        bool detected = false;
    };
    std::string quality_;

    void infer(const std::vector<Piece>& pieces, std::size_t begin, std::size_t end,
               std::vector<Detection>& matches, Probe* probe) const {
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
        std::string previous;
        for (auto i = begin; i < end; ++i) {
            const auto* scores = logits + (i - begin + 1) * labels_.size();
            const auto* best = std::max_element(scores, scores + labels_.size());
            double sum = 0;
            for (std::size_t j = 0; j < labels_.size(); ++j) sum += std::exp(scores[j] - *best);
            if (!std::isfinite(sum)) throw InferenceFailed();
            const auto& label = labels_[best - scores];
            if (label.action == Action::allow || 1.0 / sum < label.threshold ||
                label.exceptions.contains(pieces[i].word)) {
                previous.clear();
                continue;
            }
            if (probe) {
                if (pieces[i].start < probe->end && pieces[i].end > probe->start &&
                    std::string_view(label.tag).substr(2) == probe->category)
                    probe->detected = true;
                continue;
            }
            if (label.action == Action::block) throw PolicyBlocked();
            if (pieces[i].start == pieces[i].end) {
                previous.clear();
                continue;
            }
            const auto category = label.tag.substr(2);
            const auto prefix = label.tag[0];
            if (prefix == 'I' && previous == category) {
                matches.back().end = pieces[i].end;
            } else {
                matches.push_back({pieces[i].start, pieces[i].end, label.action == Action::redact});
            }
            if (prefix == 'E' || prefix == 'S') previous.clear();
            else previous = category;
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
            auto word_char = [](unsigned char c) {
                return std::isalnum(c) != 0 || c >= 0x80 || c == '_';
            };
            std::size_t occurrence = std::string::npos;
            std::size_t occurrences = 0;
            for (auto position = text.find(word); position != std::string::npos;
                 position = text.find(word, position + 1)) {
                const auto end = position + word.size();
                if ((position && word_char(static_cast<unsigned char>(text[position - 1]))) ||
                    (end < text.size() && word_char(static_cast<unsigned char>(text[end]))))
                    continue;
                occurrence = position;
                ++occurrences;
            }
            if (occurrences != 1 || pieces.size()>window_-2)
                throw std::invalid_argument("Expected one unique review word in a single NER window");
            Probe probe{occurrence, occurrence + word.size(), category};
            std::vector<Detection> unused;
            infer(pieces,0,pieces.size(),unused,&probe);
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
    std::string quality_metrics() const override { return quality_; }

    BertDetector(const Json& options, const std::filesystem::path& directory,
                 std::shared_ptr<WorkSharing> workers)
        : tokenizer_(load_tokenizer(options, directory)),
          window_(options.value("max_tokens", std::size_t{512})), threshold_(options.value("threshold", 0.85)),
          workers_(std::move(workers)) {
        const auto actions = options.value("actions", Json::object());
        if (!actions.is_object() || window_ < 8 || window_ > 512 || threshold_ < 0 || threshold_ > 1) {
            throw std::invalid_argument("Invalid NER options");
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
        const auto fallback = parse_action(options.value("default_action", "mask"));
        Json metadata;
        bool has_metadata = false;
        const auto tags = read_label_tags(options, directory, metadata, has_metadata);
        if (has_metadata) {
            const auto configured_window = metadata.value("max_position_embeddings", std::size_t{512});
            if (window_ > configured_window)
                throw std::invalid_argument("NER max_tokens exceeds model position limit");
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
            labels_.push_back({tag, actions.contains(category) ?
                parse_action(actions.at(category).get<std::string>()) : fallback, cutoff});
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
        std::vector<Detection> warmup;
        classify({}, 0, 0, warmup);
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

    void detect(std::string_view text, std::vector<Detection>& matches) const override {
        const auto pieces = tokenizer_->tokenize(text);
        const auto capacity = window_ - 2;
        const auto overlap = std::min<std::size_t>(32, capacity / 4);
        if (pieces.empty()) return;
        const auto stride = capacity - overlap;
        const auto count = pieces.size() <= capacity ? 1 : 1 + (pieces.size() - capacity + stride - 1) / stride;
        try {
            std::vector<std::vector<Detection>> windows(count);
            const bool use_cache = count > 1;
            auto process = [&](std::size_t i) {
                const auto begin = i * stride;
                const auto end = std::min(pieces.size(), begin + capacity);
                const auto base = pieces[begin].start;
                const auto stop = pieces[end - 1].end;
                const bool aligned = use_cache && stop - base <= 64 * 1024 &&
                    (begin == 0 || pieces[begin - 1].start != pieces[begin].start) &&
                    (end == pieces.size() || pieces[end].start != pieces[end - 1].start);
                if (!aligned) {
                    ++inferences_;
                    classify(pieces, begin, end, windows[i]);
                    return;
                }
                std::string key(text.substr(base, stop - base));
                std::vector<Detection> cached;
                if (window_cache_.find(key, cached)) {
                    for (const auto& span : cached)
                        windows[i].push_back({span.start + base, span.end + base, span.redact, span.block, span.group});
                    return;
                }
                ++inferences_;
                classify(pieces, begin, end, windows[i]);
                std::vector<Detection> relative;
                relative.reserve(windows[i].size());
                for (const auto& span : windows[i])
                    relative.push_back({span.start - base, span.end - base, span.redact, span.block, span.group});
                try { window_cache_.store(std::move(key), std::move(relative)); } catch (...) {}
            };
            if (workers_) workers_->run(count, text.size(), true, process);
            else for (std::size_t i = 0; i < count; ++i) process(i);
            for (const auto& window : windows) matches.insert(matches.end(), window.begin(), window.end());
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
                           std::shared_ptr<WorkSharing> workers) {
    if (options.contains("max_tokens") && !options.at("max_tokens").is_number_unsigned())
        throw std::invalid_argument("Expected an integer ner.max_tokens");
    if (options.contains("threshold") && !options.at("threshold").is_number())
        throw std::invalid_argument("Expected ner.threshold number");
    if (options.contains("model") && !options.at("model").is_string())
        throw std::invalid_argument("Expected ner.model path");
    return std::make_shared<BertDetector>(options, directory, std::move(workers));
}

} // namespace
#endif

Detector load_ner(const Json& options, const std::filesystem::path& directory,
                  std::shared_ptr<WorkSharing> workers) {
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
            detectors.push_back(load_single_model(spec, directory, workers));
        }
        if (detectors.size() == 1) return detectors.front();
        return std::make_shared<CompositeDetector>(std::move(detectors));
#else
        throw std::runtime_error("NER requires a build with CAMOAI_ONNXRUNTIME_ROOT");
#endif
    }
    validate_ner_options(options);
#ifdef CAMOAI_WITH_ONNX
    return load_single_model(options, directory, std::move(workers));
#else
    throw std::runtime_error("NER requires a build with CAMOAI_ONNXRUNTIME_ROOT");
#endif
}

} // namespace camo
