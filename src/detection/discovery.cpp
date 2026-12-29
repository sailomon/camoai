// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "detection/discovery.hpp"
#include "core/json.hpp"
#include "core/test_hooks.hpp"
#include <yaml.h>
#include <sys/stat.h>
#include <array>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <map>
#include <memory>
#include <mutex>
#include <sstream>
#include <cctype>

namespace camo {
namespace {
using Json = camo::Json;
using Values = std::set<std::string, std::less<>>;
constexpr size_t max_source_bytes = 1024 * 1024;
constexpr size_t max_sources = 32;
[[noreturn]] void invalid() { throw std::invalid_argument("Invalid secret source or discovery configuration"); }

void yaml_values(const std::string& data, const auto& add) {
    yaml_parser_t parser{};
    if (!yaml_parser_initialize(&parser)) invalid();
    std::unique_ptr<yaml_parser_t, decltype(&yaml_parser_delete)> guard(&parser, yaml_parser_delete);
    yaml_parser_set_input_string(&parser, reinterpret_cast<const unsigned char*>(data.data()), data.size());
    // Each mapping alternates scalar keys and values. Sequences only contain values.
    enum State { key, value, sequence };
    std::vector<State> stack;
    for (;;) {
        yaml_event_t event{};
        if (!yaml_parser_parse(&parser, &event)) invalid();
        std::unique_ptr<yaml_event_t, decltype(&yaml_event_delete)> cleanup(&event, yaml_event_delete);
        auto type = event.type;
        if (type == YAML_STREAM_END_EVENT) return;
        if (type == YAML_ALIAS_EVENT) invalid();
        if (type == YAML_MAPPING_END_EVENT || type == YAML_SEQUENCE_END_EVENT) {
            stack.pop_back();
            continue;
        }
        if (type != YAML_SCALAR_EVENT && type != YAML_MAPPING_START_EVENT && type != YAML_SEQUENCE_START_EVENT) continue;
        if (!stack.empty() && stack.back() == key) {
            if (type != YAML_SCALAR_EVENT) invalid();
            stack.back() = value;
            continue;
        }
        if (!stack.empty() && stack.back() == value) stack.back() = key;
        if (type == YAML_SCALAR_EVENT) {
            auto& scalar = event.data.scalar;
            add(std::string_view(reinterpret_cast<const char*>(scalar.value), scalar.length));
        } else stack.push_back(type == YAML_MAPPING_START_EVENT ? key : sequence);
    }
}

std::string trim(std::string s) {
    s.erase(0, s.find_first_not_of(" \t\r"));
    s.erase(s.find_last_not_of(" \t\r") + 1);
    return s;
}

struct SourceSnapshot {
    std::shared_ptr<const SecretSet> values;
    std::map<std::string, std::string> fingerprints;
    bool valid = false;
    std::chrono::steady_clock::time_point loaded{};
};

std::string file_fingerprint(const std::filesystem::path& path) {
    struct stat st{};
    if (::stat(path.c_str(), &st) != 0) return errno == ENOENT ? "missing" : "error";
#if defined(__APPLE__)
    const auto& modified = st.st_mtimespec;
    const auto& changed = st.st_ctimespec;
#else
    const auto& modified = st.st_mtim;
    const auto& changed = st.st_ctim;
#endif
    return std::to_string(st.st_dev) + ":" + std::to_string(st.st_ino) + ":" +
           std::to_string(st.st_size) + ":" + std::to_string(modified.tv_sec) + ":" +
           std::to_string(modified.tv_nsec) + ":" + std::to_string(changed.tv_sec) + ":" +
           std::to_string(changed.tv_nsec);
}

struct SourceCache {
    std::mutex mutex;
    std::mutex refresh_mutex;
    std::shared_ptr<const SourceSnapshot> snapshot;
};

struct Sources {
    std::vector<std::filesystem::path> files;
    std::vector<std::string> env;
    size_t minimum;
    std::chrono::seconds refresh{};
    std::shared_ptr<SourceCache> cache = std::make_shared<SourceCache>();

    SourceSnapshot read() const {
        Values values;
        SourceSnapshot snapshot;
        bool truncated = false;
        auto add = [&](std::string_view s) {
            if (s.size() < minimum) return;
            if (s.size() > max_source_bytes) invalid();
            if (values.size() < limits::max_distinct_secrets) values.emplace(s);
            else if (!values.contains(s)) truncated = true;
        };
        for (auto& name : env) if (auto* s = std::getenv(name.c_str())) add(std::string_view(s));
        for (auto& path : files) {
            if (!std::filesystem::exists(path)) {
                snapshot.fingerprints[path.string()] = file_fingerprint(path);
                continue;
            }
            if (!std::filesystem::is_regular_file(path)) invalid();
            std::ifstream input(path, std::ios::binary);
            std::string data(max_source_bytes + 1, '\0');
            input.read(data.data(), data.size());
            if (!input.eof() || input.bad() || input.gcount() > max_source_bytes) invalid();
            data.resize(input.gcount());
            auto ext = path.extension();
            if (ext == ".yaml" || ext == ".yml" || ext == ".json") {
                if (ext == ".json" && !Json::accept(data)) invalid();
                yaml_values(data, add);
            } else {
                std::istringstream lines(data);
                for (std::string line; std::getline(lines, line);) {
                    line = trim(line);
                    if (line.empty() || line.starts_with('#')) continue;
                    auto pos = line.find('=');
                    if (!pos || pos == std::string::npos) invalid();
                    auto s = trim(line.substr(pos + 1));
                    if (s.starts_with('"') || s.starts_with('\'')) {
                        auto end = s.find_last_of(s.front());
                        if (!end) invalid();
                        auto suffix = trim(s.substr(end + 1));
                        if (!suffix.empty() && !suffix.starts_with('#')) invalid();
                        s = s.substr(1, end - 1);
                    } else if (auto comment = s.find(" #"); comment != std::string::npos) s.resize(comment);
                    add(std::string_view(trim(s)));
                }
            }
            snapshot.fingerprints[path.string()] = file_fingerprint(path);
        }
        if (truncated)
            std::fprintf(stderr, "CamoAI: secret source truncated to %zu distinct secrets\n",
                         limits::max_distinct_secrets);
        auto secret_set = std::make_shared<SecretSet>();
        secret_set->values.assign(values.begin(), values.end());
        if (!secret_set->values.empty())
            secret_set->matcher = std::make_shared<LiteralMatcher>(secret_set->values);
        snapshot.values = std::move(secret_set);
        return snapshot;
    }

    std::shared_ptr<const SecretSet> load() const {
        if (refresh.count() == 0) return read().values;
        const auto due = [&](const std::shared_ptr<const SourceSnapshot>& snapshot) {
            const auto now = std::chrono::steady_clock::now();
            if (!snapshot || !snapshot->valid || now - snapshot->loaded >= refresh) return true;
            for (const auto& path : files) {
                const auto found = snapshot->fingerprints.find(path.string());
                if (found == snapshot->fingerprints.end() || found->second != file_fingerprint(path)) return true;
            }
            return false;
        };
        auto snapshot = [&] {
            std::lock_guard lock(cache->mutex);
            return cache->snapshot;
        };
        auto current = snapshot();
        if (current && !due(current)) return current->values;
        std::unique_lock refresh_lock(cache->refresh_mutex, std::try_to_lock);
        if (!refresh_lock.owns_lock()) {
            if (current && current->valid) return current->values;
            refresh_lock.lock();
        }
        current = snapshot();
        if (current && !due(current)) return current->values;
        detail::run_test_hook(detail::TestHook::secret_source_refresh);
        try {
            auto next = std::make_shared<SourceSnapshot>(read());
            next->valid = true;
            next->loaded = std::chrono::steady_clock::now();
            {
                std::lock_guard lock(cache->mutex);
                cache->snapshot = next;
            }
            return next->values;
        } catch (const std::exception&) {
            std::lock_guard lock(cache->mutex);
            current = cache->snapshot;
            if (!current || !current->valid) throw;
            // Keep serving the last good snapshot after a failed refresh.
            auto refreshed = std::make_shared<SourceSnapshot>(*current);
            refreshed->loaded = std::chrono::steady_clock::now();
            for (const auto& path : files)
                refreshed->fingerprints[path.string()] = file_fingerprint(path);
            cache->snapshot = refreshed;
            return current->values;
        }
    }
};

size_t length(const Json& j, size_t fallback, size_t maximum = max_source_bytes) {
    if (!j.contains("min_length")) return fallback;
    auto& n = j.at("min_length");
    if (!n.is_number_integer() || n < 1 || n > static_cast<long long>(maximum)) invalid();
    return n.get<size_t>();
}
}

void configure_discovery(Json& settings, const std::filesystem::path& root, DetectionPolicy& policy) {
    auto s = settings.value("secrets", Json::object());
    auto e = settings.value("entropy", Json::object());
    if (!s.is_object() || !e.is_object()) invalid();
    auto refresh = s.value("refresh_seconds", Json(0));
    if (!refresh.is_number_integer() || refresh < 0 || refresh > 86400) invalid();
    Sources sources{{}, s.value("env", std::vector<std::string>{}), length(s, 8),
                    std::chrono::seconds(refresh.get<unsigned>()), std::make_shared<SourceCache>()};
    for (auto& key : sources.env)
        if (key.empty() || key.find_first_not_of(characters::environment_variable) != std::string::npos) invalid();
    for (auto& name : s.value("files", std::vector<std::string>{})) {
        if (name.empty() || name.contains('\0')) invalid();
        sources.files.push_back(root / name);
    }
    if (sources.files.size() + sources.env.size() > max_sources) invalid();
    auto threshold = e.value("min_bits", 4.0);
    if (!(threshold > 0 && threshold <= 6.1)) invalid();
    if (!e.value("enabled", false)) threshold = 0;
    auto minimum = length(e, 24, 256);
    for (auto k : {"env", "files", "min_length", "refresh_seconds"}) s.erase(k);
    for (auto k : {"enabled", "min_bits", "min_length"}) e.erase(k);
    if (!s.empty() || !e.empty()) invalid();
    settings.erase("secrets");
    settings.erase("entropy");
    sources.load();
    if (sources.files.empty() && sources.env.empty()) {
        policy.initialize = [init = policy.initialize, threshold, minimum](Masking& m) {
            if (init) init(m);
            m.entropy_threshold = threshold;
            m.entropy_length = minimum;
        };
    } else {
        policy.initialize = [init = policy.initialize, sources, threshold, minimum](Masking& m) {
            if (init) init(m);
            m.literal_snapshot = sources.load();
            m.entropy_threshold = threshold;
            m.entropy_length = minimum;
        };
    }
}

Detections discover(const Masking& m, std::string_view text, DetectionCounts* counts,
                    std::size_t max_results) {
    Detections hits;
    if (!max_results) return hits;
    auto add = [&](std::size_t start, std::size_t end) {
        if (hits.size() >= max_results) return;
        if (counts) ++counts->types["project_secret"];
        if (!hits.empty() && hits.back().start <= start && hits.back().end >= start && hits.back().end <= end)
            hits.back().end = end;
        else {
            hits.emplace_back(start, end);
            hits.back().label = "project_secret";
        }
    };
    auto linear = [&](const std::vector<std::string>& values) {
        for (auto& value : values) {
            for (size_t i = 0; (i = text.find(value, i)) != text.npos; ++i)
                add(i, i + value.size());
        }
    };
    if (m.literal_snapshot && m.literal_snapshot->matcher)
        m.literal_snapshot->matcher->scan(text, add);
    else if (m.literal_snapshot)
        linear(m.literal_snapshot->values);
    if (!m.literals.empty()) m.cached_literals_matcher()->scan(text, add);
    if (!m.entropy_threshold || hits.size() >= max_results) return hits;
    constexpr std::string_view alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_+-/";
    for (size_t i = 0; hits.size() < max_results &&
        (i = text.find_first_of(alphabet, i)) != text.npos;) {
        const auto start = i;
        i = std::min(text.find_first_not_of(alphabet, i), text.size());
        auto token = text.substr(start, i - start);
        if (token.size() < m.entropy_length || token.size() > 256) continue;
        std::array<unsigned, 128> freq{};
        bool hex = true, digit = false, upper = false, lower = false;
        for (unsigned char c : token) {
            ++freq[c];
            hex &= std::isxdigit(c) || c == '-';
            digit |= std::isdigit(c) != 0;
            upper |= std::isupper(c) != 0;
            lower |= std::islower(c) != 0;
        }
        if (hex || !digit || !upper || !lower) continue;
        std::string prefix(text.substr(start > 40 ? start - 40 : 0, std::min<size_t>(start,40)));
        for (char& c : prefix) c = std::tolower(static_cast<unsigned char>(c));
        bool skip = false;
        for (auto label : {"integrity", "public_id", "generated", "sha256", "sha512"})
            if (prefix.contains(label) || token.starts_with(label)) skip = true;
        if (skip) continue;
        double bits = 0;
        for (auto n : freq) if (n) {
            double p = double(n) / token.size();
            bits -= p * std::log2(p);
        }
        if (bits >= m.entropy_threshold) {
            hits.emplace_back(start, i);
            hits.back().label = "entropy";
            if (counts) ++counts->types["entropy"];
        }
    }
    return hits;
}
}
