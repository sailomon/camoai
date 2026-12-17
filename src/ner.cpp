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
#include <list>
#include <map>
#include <mutex>
#include <set>
#include <thread>
#include <unordered_map>
#include <utility>
#endif

namespace camo {
using Json = nlohmann::json;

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

class WordPiece {
    std::unordered_map<std::string, int64_t> vocabulary_;
    const RE2 words_{R"([!-/:-@\[-`{-~\p{P}\p{Han}]|[^\s\p{Z}\p{P}\p{Han}!-/:-@\[-`{-~]+)"};

public:
    explicit WordPiece(const std::filesystem::path& file) {
        std::ifstream input(file);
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

    int64_t cls() const { return vocabulary_.at("[CLS]"); }
    int64_t sep() const { return vocabulary_.at("[SEP]"); }

    std::vector<Piece> tokenize(std::string_view text) const {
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

struct Label {
    std::string tag;
    Action action;
    double threshold = 0;
    std::set<std::string,std::less<>> exceptions{};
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

class BertDetector final : public EntityDetector {
    Ort::Env env_{ORT_LOGGING_LEVEL_FATAL, "CamoAI"};
    mutable Ort::Session session_{nullptr};
    WordPiece tokenizer_;
    std::vector<Label> labels_;
    std::vector<std::string> input_names_;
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
        std::string_view word, category;
        bool detected = false;
    };
    std::string quality_;

    void infer(const std::vector<Piece>& pieces, std::size_t begin, std::size_t end,
               std::vector<Detection>& matches, Probe* probe) const {
        const auto count = end - begin + 2;
        std::vector<int64_t> ids{tokenizer_.cls()};
        for (auto i = begin; i < end; ++i) ids.push_back(pieces[i].id);
        ids.push_back(tokenizer_.sep());
        std::vector<int64_t> attention(count, 1);
        std::vector<int64_t> segments(count, 0);
        const std::array<int64_t, 2> shape{1, static_cast<int64_t>(count)};
        auto memory = Ort::MemoryInfo::CreateCpu(OrtArenaAllocator, OrtMemTypeDefault);
        std::vector<Ort::Value> tensors;
        std::vector<const char*> names;
        for (const auto& name : input_names_) {
            names.push_back(name.c_str());
            auto& data = name == "input_ids" ? ids : name == "attention_mask" ? attention : segments;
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
                if (pieces[i].word == probe->word && std::string_view(label.tag).substr(2) == probe->category)
                    probe->detected = true;
                continue;
            }
            if (label.action == Action::block) throw PolicyBlocked();
            const auto category = label.tag.substr(2);
            if (label.tag.starts_with("I-") && previous == category) {
                matches.back().end = pieces[i].end;
            } else {
                matches.push_back({pieces[i].start, pieces[i].end, label.action == Action::redact});
            }
            previous = category;
        }
    }

    // Evaluate one reviewed word/category pair per sample, outside live traffic.
    void evaluate(const Json& samples) {
        if (!samples.is_array() || samples.empty() || samples.size() > 128)
            throw std::invalid_argument("Expected 1-128 verified NER samples");
        std::size_t tp = 0, fp = 0, tn = 0, fn = 0;
        std::set<std::array<std::string,3>> seen;
        for (const auto& sample : samples) {
            const auto text = sample.at("text").get<std::string>();
            const auto word = sample.at("word").get<std::string>();
            const auto category = sample.at("category").get<std::string>();
            if (sample.size()!=4 || !sample.at("expected").is_boolean() || text.size()>2048 || word.empty() ||
                !seen.insert({text,word,category}).second ||
                std::none_of(labels_.begin(),labels_.end(),[&](const auto& label) {
                    return label.action != Action::allow && label.tag.substr(2)==category;
                })) throw std::invalid_argument("Invalid or duplicate verified NER sample");
            const auto pieces = tokenizer_.tokenize(text);
            std::set<std::size_t> offsets;
            for (const auto& piece : pieces) if (piece.word==word) offsets.insert(piece.start);
            if (offsets.size()!=1 || pieces.size()>window_-2)
                throw std::invalid_argument("Expected one unique review word in a single NER window");
            Probe probe{word,category};
            std::vector<Detection> unused;
            infer(pieces,0,pieces.size(),unused,&probe);
            if (sample.at("expected").get<bool>()) probe.detected ? ++tp : ++fn;
            else probe.detected ? ++fp : ++tn;
        }
        quality_ = "camoai_ner_verified_samples " + std::to_string(samples.size()) + "\n" +
            "camoai_ner_verified_false_positives " + std::to_string(fp) + "\n" +
            "camoai_ner_verified_true_negatives " + std::to_string(tn) + "\n" +
            "camoai_ner_verified_true_positives " + std::to_string(tp) + "\n" +
            "camoai_ner_verified_false_negatives " + std::to_string(fn) + "\n";
        if (fp+tn) quality_ += "camoai_ner_verified_false_positive_ratio " +
            std::to_string(static_cast<double>(fp)/(fp+tn)) + "\n";
    }

public:
    std::string quality_metrics() const override { return quality_; }

    BertDetector(const Json& options, const std::filesystem::path& directory,
                 std::shared_ptr<WorkSharing> workers)
        : tokenizer_(directory / options.at("vocab").get<std::string>()),
          window_(options.value("max_tokens", std::size_t{512})), threshold_(options.value("threshold", 0.85)),
          workers_(std::move(workers)) {
        const auto actions = options.value("actions", Json::object());
        if (!actions.is_object() || window_ < 8 || window_ > 512 || threshold_ < 0 || threshold_ > 1) {
            throw std::invalid_argument("Invalid NER options");
        }
        const auto fallback = parse_action(options.value("default_action", "mask"));
        std::ifstream metadata(directory / options.at("config").get<std::string>());
        const auto config = Json::parse(metadata);
        const auto& tags = config.at("id2label");
        if (!tags.is_object() || tags.size() < 2 || config.at("model_type") != "bert" ||
            window_ > config.at("max_position_embeddings").get<std::size_t>()) {
            throw std::invalid_argument("Expected BERT token classification metadata");
        }
        auto thresholds = options.value("thresholds", Json::object());
        if (!thresholds.is_object()) throw std::invalid_argument("Expected ner.thresholds object");
        auto exceptions = options.value("exceptions", Json::object());
        if (!exceptions.is_object()) throw std::invalid_argument("Expected ner.exceptions object");
        auto unused = actions;
        for (std::size_t i = 0; i < tags.size(); ++i) {
            const auto tag = tags.at(std::to_string(i)).get<std::string>();
            if (tag == "O") {
                labels_.push_back({tag, Action::allow});
                continue;
            }
            if (!tag.starts_with("B-") && !tag.starts_with("I-")) throw std::invalid_argument("Expected BIO labels");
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
                    const auto pieces = tokenizer_.tokenize(word);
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
        const auto file = directory / options.at("model").get<std::string>();
        session_ = Ort::Session(env_, file.c_str(), settings);
        Ort::AllocatorWithDefaultOptions allocator;
        for (std::size_t i = 0; i < session_.GetInputCount(); ++i) {
            const std::string name = session_.GetInputNameAllocated(i, allocator).get();
            if (name != "input_ids" && name != "attention_mask" && name != "token_type_ids") {
                throw std::invalid_argument("Unsupported NER model input");
            }
            input_names_.push_back(name);
        }
        output_name_ = session_.GetOutputNameAllocated(0, allocator).get();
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
        const auto pieces = tokenizer_.tokenize(text);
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
                const bool aligned = use_cache &&
                    (begin == 0 || pieces[begin - 1].start != pieces[begin].start) &&
                    (end == pieces.size() || pieces[end].start != pieces[end - 1].start);
                if (!aligned) {
                    ++inferences_;
                    classify(pieces, begin, end, windows[i]);
                    return;
                }
                const auto base = pieces[begin].start;
                const auto stop = pieces[end - 1].end;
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

} // namespace
#endif

Detector load_ner(const Json& options, const std::filesystem::path& directory,
                 std::shared_ptr<WorkSharing> workers) {
    if (!options.is_object()) throw std::invalid_argument("Expected a ner object");
    for (const auto& [key, value] : options.items()) {
        if (key != "model" && key != "vocab" && key != "config" && key != "threshold" &&
            key != "verified_samples" && key != "exceptions" && key != "thresholds" && key != "max_tokens" &&
            key != "intra_op_threads" && key != "actions" && key != "default_action") {
            throw std::invalid_argument("Unknown ner option: " + key);
        }
    }
#ifdef CAMOAI_WITH_ONNX
    if (options.contains("max_tokens") && !options.at("max_tokens").is_number_unsigned()) {
        throw std::invalid_argument("Expected an integer ner.max_tokens");
    }
    if (options.contains("intra_op_threads")) {
        const auto& value = options.at("intra_op_threads");
        if (!value.is_number_integer() || value < 1 || value > 64)
            throw std::invalid_argument("Expected an integer ner.intra_op_threads from 1 to 64");
    }
    return std::make_shared<BertDetector>(options, directory, std::move(workers));
#else
    throw std::runtime_error("NER requires a build with CAMOAI_ONNXRUNTIME_ROOT");
#endif
}

} // namespace camo
