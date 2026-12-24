// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

// Aggregate-only NER core latency probe: tokenization, window geometry and
// ONNX Runtime inference without persisting input text or predictions.
#include "ner/detail.hpp"

#include <onnxruntime_cxx_api.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <numeric>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

using Clock = std::chrono::steady_clock;
using Json = nlohmann::json;

struct Options {
    std::filesystem::path model;
    std::filesystem::path tokenizer;
    std::filesystem::path input;
    std::size_t window = 256;
    unsigned threads = 4;
    int warmup = 3;
    int iterations = 20;
    double threshold = 0.5;
};

struct Run {
    std::vector<double> tokenizer_us;
    std::vector<double> model_us;
    std::vector<double> core_us;
    std::vector<double> per_window_run_us;
    std::vector<std::size_t> window_counts;
    std::vector<std::size_t> token_counts;
};

[[noreturn]] void usage() {
    std::cerr << "Usage: camo_ner_window_bench --model PATH --tokenizer PATH --input PATH "
                 "[--window N] [--threads N] [--warmup N] [--iterations N] "
                 "[--threshold F]\n";
    throw std::invalid_argument("Invalid arguments");
}

std::string next_value(int& index, int argc, char** argv) {
    if (index + 1 >= argc) usage();
    return argv[++index];
}

Options parse_args(int argc, char** argv) {
    Options options;
    for (int i = 1; i < argc; ++i) {
        const std::string_view arg(argv[i]);
        if (arg == "--model") options.model = next_value(i, argc, argv);
        else if (arg == "--tokenizer") options.tokenizer = next_value(i, argc, argv);
        else if (arg == "--input") options.input = next_value(i, argc, argv);
        else if (arg == "--window") options.window = std::stoull(next_value(i, argc, argv));
        else if (arg == "--threads") options.threads = static_cast<unsigned>(std::stoul(next_value(i, argc, argv)));
        else if (arg == "--warmup") options.warmup = std::stoi(next_value(i, argc, argv));
        else if (arg == "--iterations") options.iterations = std::stoi(next_value(i, argc, argv));
        else if (arg == "--threshold") options.threshold = std::stod(next_value(i, argc, argv));
        else usage();
    }
    if (options.model.empty() || options.tokenizer.empty() || options.input.empty()) usage();
    if (options.window < 8 || options.window > 512) throw std::invalid_argument("window must be 8-512");
    if (options.threads < 1 || options.threads > 64) throw std::invalid_argument("threads must be 1-64");
    if (options.warmup < 0 || options.iterations < 1) throw std::invalid_argument("Invalid warmup/iterations");
    return options;
}

std::string read_file(const std::filesystem::path& path) {
    std::ifstream input(path, std::ios::binary);
    if (!input) throw std::invalid_argument("Cannot open input");
    return std::string((std::istreambuf_iterator<char>(input)), std::istreambuf_iterator<char>());
}

double percentile(const std::vector<double>& values, double fraction) {
    if (values.empty()) return 0;
    std::vector<double> ordered = values;
    std::sort(ordered.begin(), ordered.end());
    const auto position = static_cast<std::size_t>(
        std::min<double>(ordered.size() - 1, std::max(0.0, std::round(fraction * (ordered.size() - 1)))));
    return ordered[position];
}

Json summarize_us(const std::vector<double>& values) {
    if (values.empty()) return Json::object();
    const double total = std::accumulate(values.begin(), values.end(), 0.0);
    const auto [minimum, maximum] = std::minmax_element(values.begin(), values.end());
    auto round_ms = [](double us) { return std::round((us / 1000.0) * 1000.0) / 1000.0; };
    return {
        {"runs", values.size()},
        {"p50_ms", round_ms(percentile(values, 0.50))},
        {"p95_ms", round_ms(percentile(values, 0.95))},
        {"p99_ms", round_ms(percentile(values, 0.99))},
        {"mean_ms", round_ms(total / static_cast<double>(values.size()))},
        {"min_ms", round_ms(*minimum)},
        {"max_ms", round_ms(*maximum)},
    };
}

std::size_t window_count(std::size_t tokens, std::size_t capacity, std::size_t stride) {
    if (tokens == 0) return 0;
    if (tokens <= capacity) return 1;
    return 1 + (tokens - capacity + stride - 1) / stride;
}

} // namespace

int main(int argc, char** argv) {
    try {
        const Options options = parse_args(argc, argv);
        const std::string text = read_file(options.input);
        const auto setup_start = Clock::now();

        std::unique_ptr<camo::detail::Tokenizer> tokenizer;
        if (options.tokenizer.extension() == ".json")
            tokenizer = std::make_unique<camo::detail::UnigramTokenizer>(options.tokenizer);
        else
            tokenizer = std::make_unique<camo::detail::WordPiece>(options.tokenizer);

        Ort::Env env{ORT_LOGGING_LEVEL_FATAL, "CamoAI-NER-Window-Bench"};
        Ort::SessionOptions session_options;
        session_options.SetIntraOpNumThreads(static_cast<int>(options.threads));
        session_options.SetInterOpNumThreads(1);
        Ort::Session session{env, options.model.c_str(), session_options};

        struct Binding {
            std::string name;
            int role;
        };
        std::vector<Binding> bindings;
        for (std::size_t i = 0; i < session.GetInputCount(); ++i) {
            Ort::AllocatorWithDefaultOptions allocator;
            const std::string name = session.GetInputNameAllocated(i, allocator).get();
            for (const auto& candidate : {"input_ids", "attention_mask", "token_type_ids"}) {
                if (name == candidate) {
                    bindings.push_back({name, name == std::string("input_ids") ? 0 :
                        name == std::string("attention_mask") ? 1 : 2});
                    break;
                }
            }
        }
        if (std::none_of(bindings.begin(), bindings.end(), [](const auto& binding) { return binding.role == 0; }))
            throw std::invalid_argument("Model has no input_ids tensor");
        Ort::AllocatorWithDefaultOptions output_allocator;
        if (session.GetOutputCount() == 0) throw std::invalid_argument("Model has no outputs");
        const std::string output_name_storage = session.GetOutputNameAllocated(0, output_allocator).get();
        const char* output_name = output_name_storage.c_str();
        const auto setup_us = std::chrono::duration<double, std::micro>(Clock::now() - setup_start).count();

        const std::size_t capacity = options.window - 2;
        const std::size_t overlap = std::min(options.window / 4, capacity / 2);
        const std::size_t stride = capacity - overlap;
        if (stride == 0) throw std::invalid_argument("Zero window stride");

        const int64_t cls = tokenizer->cls();
        const int64_t sep = tokenizer->sep();
        const auto memory = Ort::MemoryInfo::CreateCpu(OrtArenaAllocator, OrtMemTypeDefault);
        volatile double sink = 0;

        auto run_once = [&](Run& samples, bool collect) {
            const auto tokenize_start = Clock::now();
            const auto pieces = tokenizer->tokenize(text);
            const auto tokenize_end = Clock::now();
            const auto count = window_count(pieces.size(), capacity, stride);
            const auto model_start = Clock::now();
            std::size_t active_tokens = 0;
            if (count > 0) {
                std::vector<const char*> input_names;
                input_names.reserve(bindings.size());
                for (const auto& binding : bindings) input_names.push_back(binding.name.c_str());
                for (std::size_t w = 0; w < count; ++w) {
                    const auto begin = w * stride;
                    const auto end = std::min(pieces.size(), begin + capacity);
                    const auto length = end - begin + 2;
                    std::vector<int64_t> ids;
                    ids.reserve(length);
                    ids.push_back(cls);
                    for (auto i = begin; i < end; ++i) ids.push_back(pieces[i].id);
                    ids.push_back(sep);
                    std::vector<int64_t> attention(length, 1);
                    std::vector<int64_t> segments(length, 0);
                    const std::array<int64_t, 2> shape{1, static_cast<int64_t>(length)};
                    std::vector<Ort::Value> tensors;
                    tensors.reserve(bindings.size());
                    for (const auto& binding : bindings) {
                        auto& data = binding.role == 0 ? ids : binding.role == 1 ? attention : segments;
                        tensors.push_back(Ort::Value::CreateTensor<int64_t>(
                            memory, data.data(), length, shape.data(), shape.size()));
                    }
                    const auto window_start = Clock::now();
                    auto result = session.Run(Ort::RunOptions{nullptr}, input_names.data(),
                                              tensors.data(), tensors.size(), &output_name, 1);
                    const auto window_end = Clock::now();
                    if (collect)
                        samples.per_window_run_us.push_back(
                            std::chrono::duration<double, std::micro>(window_end - window_start).count());
                    const auto info = result.front().GetTensorTypeAndShapeInfo();
                    const auto dims = info.GetShape();
                    if (dims.size() != 3 || dims[0] != 1 || dims[1] != length || dims[2] < 2)
                        throw std::runtime_error("Unexpected NER output shape");
                    const auto* logits = result.front().GetTensorData<float>();
                    const auto label_count = static_cast<std::size_t>(dims[2]);
                    for (auto i = begin; i < end; ++i) {
                        const auto* scores = logits + (i - begin + 1) * label_count;
                        const auto* best = std::max_element(scores, scores + label_count);
                        double sum = 0;
                        for (std::size_t j = 0; j < label_count; ++j)
                            sum += std::exp(scores[j] - *best);
                        const double probability = 1.0 / sum;
                        sink += probability;
                        if (probability >= options.threshold) ++active_tokens;
                    }
                }
            }
            const auto model_end = Clock::now();
            if (collect) {
                const double tokenize_value =
                    std::chrono::duration<double, std::micro>(tokenize_end - tokenize_start).count();
                const double model_value =
                    std::chrono::duration<double, std::micro>(model_end - model_start).count();
                samples.tokenizer_us.push_back(tokenize_value);
                samples.model_us.push_back(model_value);
                samples.core_us.push_back(tokenize_value + model_value);
                samples.window_counts.push_back(count);
                samples.token_counts.push_back(pieces.size());
            }
            return active_tokens;
        };

        for (int i = 0; i < options.warmup; ++i) {
            Run ignored;
            run_once(ignored, false);
        }
        Run samples;
        samples.tokenizer_us.reserve(static_cast<std::size_t>(options.iterations));
        samples.model_us.reserve(static_cast<std::size_t>(options.iterations));
        samples.core_us.reserve(static_cast<std::size_t>(options.iterations));
        samples.window_counts.reserve(static_cast<std::size_t>(options.iterations));
        samples.token_counts.reserve(static_cast<std::size_t>(options.iterations));
        std::size_t active_tokens = 0;
        for (int i = 0; i < options.iterations; ++i) {
            const bool collect = true;
            active_tokens = run_once(samples, collect);
        }
        (void)sink;

        const Json report = {
            {"schema", "camoai-ner-window-latency-v1"},
            {"aggregate_only", true},
            {"window", options.window},
            {"capacity", capacity},
            {"overlap", overlap},
            {"stride", stride},
            {"intra_op_threads", options.threads},
            {"threshold", options.threshold},
            {"input_bytes", text.size()},
            {"input_tokens", samples.token_counts.back()},
            {"window_count", samples.window_counts.back()},
            {"warmup", options.warmup},
            {"iterations", options.iterations},
            {"setup_ms", std::round((setup_us / 1000.0) * 1000.0) / 1000.0},
            {"tokenizer_ms", summarize_us(samples.tokenizer_us)},
            {"model_ms", summarize_us(samples.model_us)},
            {"core_ms", summarize_us(samples.core_us)},
            {"per_window_inference_ms", summarize_us(samples.per_window_run_us)},
            {"active_tokens_last_iteration", active_tokens},
        };
        std::cout << report.dump() << '\n';
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 2;
    }
}
