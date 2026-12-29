// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "detection/observation.hpp"
#include "detection/discovery.hpp"
#include "core/test_hooks.hpp"
#include "core/json_filter.hpp"
#include "core/query.hpp"
#include <re2/re2.h>
#include <algorithm>
#include <atomic>
#include <charconv>
#include <condition_variable>
#include <deque>
#include <map>
#include <mutex>
#include <random>
#include <thread>
#include <vector>
#if defined(__APPLE__)
#include <pthread/qos.h>
#elif defined(__linux__)
#include <sys/resource.h>
#include <sys/syscall.h>
#include <unistd.h>
#endif

namespace camo {
namespace {
using Json = camo::Json;
using namespace std::chrono;
constexpr size_t queue_bytes = 16 * 1024 * 1024;
constexpr size_t max_hits = 2048;
const std::map<std::string,std::string> expressions{
    {"personal_names", R"(\b[A-Z][a-z]{2,} [A-Z][a-z]{2,}\b)"},
    {"national_ids", R"(\b(?:[0-9]{11}|[0-9]{3}-[0-9]{2}-[0-9]{4})\b)"},
    {"bank_accounts", R"(\b[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}\b)"},
    {"internal_ips", R"(\b(?:10\.[0-9]{1,3}|192\.168|172\.(?:1[6-9]|2[0-9]|3[01]))(?:\.[0-9]{1,3}){2}\b)"},
    {"unknown_credentials", R"((?i)(?:password|api[_-]?key|token|secret)\s*[:=]\s*[a-z0-9_+./-]{8,})"},
    {"email", R"([\w.+-]+@[\w.-]+\.[a-zA-Z]{2,})"}, {"entropy", ""}
};
[[noreturn]] void invalid() { throw std::invalid_argument("Invalid discovery option"); }
long long now() { return duration_cast<seconds>(system_clock::now().time_since_epoch()).count(); }
struct Job { std::string payload; Json context; uint64_t generation; uint64_t sequence; std::size_t bytes = 0; };
struct Hit { std::string id, category, source, tool; };
void background_priority() {
#if defined(__APPLE__)
    pthread_set_qos_class_self_np(QOS_CLASS_BACKGROUND, 0);
#elif defined(__linux__)
    setpriority(PRIO_PROCESS, static_cast<id_t>(::syscall(SYS_gettid)), 19);
#endif
}
}

struct Observation::State {
    PseudonymKey key{};
    Notifications notifications;
    std::map<std::string,std::unique_ptr<RE2>> detectors;
    std::map<std::string,std::unique_ptr<RE2>> combined_detectors;
    Masking entropy{Patterns{}};
    std::mutex regex_mutex;
    std::mutex mutex;
    std::condition_variable cv;
    std::deque<Job> jobs;
    struct Completed { Json context; std::vector<Hit> findings; bool failed = false; bool truncated = false; std::size_t bytes = 0; };
    std::map<uint64_t, Completed> completed;
    std::uint64_t next_sequence = 0, next_commit = 0;
    std::size_t worker_count = 1;
    std::size_t outstanding = 0;
    std::map<std::string,Json> records;
    std::function<Clock::time_point()> clock = Clock::now;
    struct Expiry { std::string id; Clock::time_point deadline; };
    std::map<uint64_t,Expiry> oldest;
    bool view_valid = false;
    Json facet_cache = Json::object();
    std::vector<std::pair<uint64_t,const Json*>> ordered;
    std::map<std::string,uint64_t> totals;
    size_t capacity, max_jobs, bytes = 0;
    long long retention;
    double rate;
    uint64_t generation = 0, sequence = 0, scanned = 0, positive = 0, hits = 0, failures = 0, truncated = 0;
    std::atomic_uint64_t eligible{0}, dropped{0};
    std::vector<std::jthread> workers;

    explicit State(Json j) {
        if (!j.is_object() || j.value("mode", "observe") != "observe" || j.value("store_raw_values",false)) invalid();
        auto number = [&](const char* name, unsigned fallback, unsigned max) {
            auto v = j.value(name, Json(fallback));
            if (!v.is_number_integer() || v < 1 || v > max) invalid();
            return v.get<unsigned>();
        };
        worker_count = std::clamp(std::thread::hardware_concurrency(), 1u, 2u);
        if (j.contains("workers")) {
            const auto& value = j.at("workers");
            if (!value.is_number_integer() || value < 1 || value > 8) invalid();
            worker_count = value.get<unsigned>();
        }
        capacity = number("max_findings",10000,100000);
        max_jobs = number("max_queue_size",64,4096);
        retention = number("retention_seconds",86400,2592000);
        rate = j.value("sampling_rate",1.0);
        entropy.entropy_threshold = j.value("min_bits",4.0);
        entropy.entropy_length = number("min_length",24,256);
        if (!(rate > 0 && rate <= 1 && entropy.entropy_threshold > 0 && entropy.entropy_threshold <= 6.1)) invalid();
        std::vector<std::string> names;
        for (auto& [name, expr] : expressions) names.push_back(name);
        for (auto& name : j.value("detectors",names)) {
            if (!expressions.contains(name) || detectors.contains(name)) invalid();
            detectors[name] = std::make_unique<RE2>(expressions.at(name));
        }
        auto candidates = j.value("candidate_patterns",Json::object());
        if (!candidates.is_object() || candidates.size() > 16) invalid();
        RE2::Options opts;
        opts.set_log_errors(false);
        for (auto& [name,pattern] : candidates.items()) {
            if (name.empty() || name.size() > 32 || name.find_first_not_of(characters::provider_name) != name.npos ||
                !pattern.is_string() || pattern.get_ref<const std::string&>().size() > 2048) invalid();
            auto re = std::make_unique<RE2>(pattern.get<std::string>(),opts);
            if (!re->ok() || RE2::PartialMatch("",*re)) invalid();
            detectors["candidate_"+name] = std::move(re);
        }
        j.erase("candidate_patterns");
        if (detectors.empty()) invalid();
        for (auto k : {"enabled","mode","store_raw_values","max_findings","max_queue_size","retention_seconds","sampling_rate","min_bits","min_length","detectors","workers"}) j.erase(k);
        if (!j.empty()) invalid();
        std::random_device random;
        for (auto& b : key) b = static_cast<unsigned char>(random());
    }
    ~State() {
        if (!workers.empty()) {
            {
                std::lock_guard lock(mutex);
                for (auto& worker : workers) worker.request_stop();
            }
            cv.notify_all();
            for (auto& worker : workers) if (worker.joinable()) worker.join();
        }
    }
    void invalidate_view() { view_valid = false; }
    void expire() {
        const auto instant = clock();
        while (!oldest.empty() && oldest.begin()->second.deadline <= instant) {
            records.erase(oldest.begin()->second.id);
            oldest.erase(oldest.begin());
            view_valid = false;
        }
    }
    void rebuild_view() {
        facet_cache = Json::object();
        ordered.clear();
        ordered.reserve(records.size());
        for (auto& [id, item] : records) {
            if (item.at("dismissed") == true) continue;
            collect_facets(item, facet_cache);
            ordered.emplace_back(item.at("cursor").get<uint64_t>(), &item);
        }
        std::sort(ordered.begin(), ordered.end(), [](const auto& a, const auto& b) { return a.first < b.first; });
        view_valid = true;
    }
    std::vector<Hit> scan(const Job& job, bool& truncated) {
        auto body = Json::parse(job.payload);
        std::vector<Hit> found;
        truncated = false;
        static const RE2 token("CAMO_(?:[a-f0-9]{12}_[0-9a-f]{3}|[a-f0-9]{24})_");
        auto has_match_from = [&](std::string_view text, std::string_view first) {
            if (text.empty()) return false;
            auto [probe, inserted] = combined_detectors.try_emplace(std::string(first));
            if (inserted) {
                std::string pattern;
                bool active = false;
                for (auto& [name, re] : detectors) {
                    if (!active) {
                        if (name != first) continue;
                        active = true;
                    }
                    if (name == "entropy") continue;
                    if (!pattern.empty()) pattern += '|';
                    pattern += "(?:" + re->pattern() + ")";
                }
                RE2::Options options;
                options.set_log_errors(false);
                probe->second = std::make_unique<RE2>(pattern.empty() ? "(?!)" : pattern, options);
            }
            const RE2* combined = probe->second.get();
            if (combined && combined->ok()) {
                std::string_view match;
                if (combined->Match(text, 0, text.size(), RE2::UNANCHORED, &match, 1)) return true;
            } else {
                bool active = false;
                for (auto& [name, re] : detectors) {
                    if (!active) {
                        if (name != first) continue;
                        active = true;
                    }
                    if (name == "entropy") continue;
                    std::string_view match;
                    if (re->Match(text, 0, text.size(), RE2::UNANCHORED, &match, 1)) return true;
                }
            }
            bool active = false, check_entropy = false;
            for (auto& [name, re] : detectors) {
                if (name == first) active = true;
                if (active && name == "entropy") { check_entropy = true; break; }
            }
            return check_entropy && !discover(entropy, text, nullptr, 1).empty();
        };
        auto visit = [&](auto&& self, const Json& node, std::string source, std::string tool, unsigned depth) -> void {
            if (depth > 64) { truncated = true; return; }
            if (truncated) return;
            if (node.is_object()) {
                if (node.value("role",Json()) == "tool" || node.value("type",Json()) == "tool_result" || node.value("type",Json()) == "function_call_output") source = "tool_result";
                if (node.value("method",Json()) == "tools/call" || node.value("type",Json()) == "tool_use") source = "tool_call";
                for (auto known : {"Read","Write","Bash","exec_command"}) if (node.value("name",Json()) == known) tool = known;
            }
            if (node.is_structured()) {
                for (auto& [k,v] : node.items()) {
                    if (truncated) return;
                    self(self,v,k == "tool_calls" ? "tool_call" : source,tool,depth+1);
                }
                return;
            }
            if (!node.is_string()) return;
            auto text = node.get<std::string>();
            RE2::GlobalReplace(&text,token," ");
            if (found.size() >= max_hits) {
                if (has_match_from(text, detectors.begin()->first)) truncated = true;
                return;
            }
            for (auto& [name,re] : detectors) {
                if (truncated) return;
                if (found.size() >= max_hits) {
                    if (has_match_from(text, name)) truncated = true;
                    return;
                }
                auto add = [&](std::string_view value) {
                    if (value.empty()) invalid();
                    if (found.size() >= max_hits) { truncated = true; return; }
                    auto scope = Json::array({job.context,name,source,tool}).dump();
                    found.push_back({stable_token(key,scope,value).substr(5),name,source,tool});
                };
                if (name == "entropy") {
                    const auto allowance = max_hits > found.size() ? max_hits - found.size() + 1 : 1;
                    for (auto& hit : discover(entropy,text,nullptr,allowance)) {
                        add(std::string_view(text).substr(hit.start, hit.end-hit.start));
                        if (truncated) break;
                    }
                } else {
                    std::string_view match;
                    for (size_t i = 0; !truncated &&
                        re->Match(text,i,text.size(),RE2::UNANCHORED,&match,1);) {
                        add(match);
                        i = match.data()-text.data()+match.size();
                        if (found.size() >= max_hits) {
                            const auto suffix = std::string_view(text).substr(i);
                            std::string_view leftover;
                            bool more = re->Match(suffix, 0, suffix.size(), RE2::UNANCHORED, &leftover, 1);
                            if (!more) {
                                const auto next = detectors.upper_bound(name);
                                if (next != detectors.end()) more = has_match_from(text, next->first);
                            }
                            if (more) truncated = true;
                            return;
                        }
                    }
                }
            }
        };
        std::lock_guard regex_lock(regex_mutex);
        visit(visit,body,"prompt","",0);
        return found;
    }
    void commit(std::unique_lock<std::mutex>& lock) {
        for (;;) {
            auto found = completed.find(next_commit);
            if (found == completed.end()) return;
            auto result = std::move(found->second);
            completed.erase(found);
            ++next_commit;
            bytes = result.bytes > bytes ? 0 : bytes - result.bytes;
            if (outstanding) --outstanding;
            if (result.failed) {
                ++failures;
                notifications.emit(Notifications::Kind::detection);
                continue;
            }
            ++scanned;
            if (result.truncated) ++truncated;
            if (!result.findings.empty()) ++positive;
            for (auto& hit : result.findings) {
                ++hits; ++totals[hit.category.starts_with("candidate_") ? "candidate" : hit.category];
                if (!records.contains(hit.id)) {
                    if (records.size() == capacity) {
                        records.erase(oldest.begin()->second.id);
                        oldest.erase(oldest.begin());
                    }
                    Json item = result.context;
                    item.update(Json{{"id",hit.id},{"category",hit.category},{"detector",hit.category},{"source",hit.source},{"tool",hit.tool},
                        {"reason","no_active_match"},{"first_seen",now()},{"occurrences",0},{"dismissed",false}});
                    records.emplace(hit.id,std::move(item));
                }
                auto& item = records.at(hit.id);
                item["occurrences"] = item.at("occurrences").get<uint64_t>() + 1;
                if (item.contains("cursor")) oldest.erase(item.at("cursor").get<uint64_t>());
                item["last_seen"] = now(); item["cursor"] = ++sequence;
                oldest.emplace(sequence,Expiry{hit.id, clock() + seconds(retention)});
                view_valid = false;
            }
        }
    }

    void run(std::stop_token stop) {
        std::unique_lock lock(mutex);
        for (;;) {
            cv.wait_for(lock,seconds(1),[&]{ return stop.stop_requested() || !jobs.empty(); });
            if (stop.stop_requested()) return;
            expire();
            if (jobs.empty()) continue;
            Job job = std::move(jobs.front()); jobs.pop_front();
            const auto payload_bytes = job.bytes;
            const auto job_generation = job.generation;
            const auto sequence = job.sequence;
            lock.unlock();
            std::vector<Hit> findings;
            bool failed = false, truncated = false;
            try {
                findings = scan(job, truncated);
            } catch (...) {
                failed = true;
            }
            job.payload.clear();
            job.payload.shrink_to_fit();
            lock.lock();
            if (generation != job_generation) continue;
            completed.emplace(sequence, Completed{std::move(job.context), std::move(findings), failed, truncated, payload_bytes});
            commit(lock);
        }
    }
};

Observation::Observation(Json j) : state(std::make_unique<State>(std::move(j))) {}
Observation::Observation(Json j, std::function<Clock::time_point()> clock) : Observation(std::move(j)) {
    state->clock = std::move(clock);
}
Observation::~Observation() = default;
void Observation::configure_notifications(Notifications value) {
    std::lock_guard lock(state->mutex);
    state->notifications = value;
}
void Observation::submit(std::string_view payload, const std::string& provider, std::string_view app,
                         const std::string& project, std::string_view outcome,
                         std::string_view model, std::string_view effort) noexcept {
    auto& s = *state;
    ++s.eligible;
    try {
        thread_local std::mt19937 rng(std::random_device{}());
        if (!std::bernoulli_distribution(s.rate)(rng)) return;
        if (payload.size() > queue_bytes || provider.size() > queue_bytes ||
            app.size() > queue_bytes || project.size() > queue_bytes || outcome.size() > queue_bytes ||
            model.size() > queue_bytes || effort.size() > queue_bytes)
            { ++s.dropped; return; }
        const auto context_bytes = provider.size() + app.size() + project.size() + outcome.size() +
                                   model.size() + effort.size() + 256;
        if (context_bytes > queue_bytes || payload.size() > queue_bytes - context_bytes)
            { ++s.dropped; return; }
        const auto accounted = payload.size() + context_bytes;
        {
            std::lock_guard lock(s.mutex);
            if (s.outstanding >= s.max_jobs || accounted > queue_bytes - s.bytes) { ++s.dropped; return; }
        }
        detail::run_test_hook(detail::TestHook::observation_submit_build);
        std::string copy(payload);
        Json context{{"provider",provider},{"application",app},{"project",project},{"outcome",outcome}};
        if (!model.empty()) context["model"] = std::string(model);
        if (!effort.empty()) context["effort"] = std::string(effort);
        std::lock_guard lock(s.mutex);
        if (s.outstanding >= s.max_jobs || accounted > queue_bytes - s.bytes) { ++s.dropped; return; }
        if (s.workers.empty()) {
            for (std::size_t i = 0; i < s.worker_count; ++i)
                s.workers.emplace_back([&s](std::stop_token stop) { background_priority(); s.run(stop); });
        }
        s.jobs.push_back({std::move(copy), std::move(context), s.generation, s.next_sequence++, accounted});
        ++s.outstanding;
        s.bytes += accounted;
        s.cv.notify_one();
    } catch (...) { ++s.dropped; }
}
Json Observation::summary() {
    auto& s = *state;
    std::lock_guard lock(s.mutex);
    s.expire();
    return {{"eligible_total",s.eligible.load()},{"scanned_requests_total",s.scanned},{"requests_with_findings_total",s.positive},
        {"occurrences_total",s.hits},{"unique_findings",s.records.size()},{"queue_size",s.outstanding},{"sampling_rate",s.rate},
        {"dropped_jobs_total",s.dropped.load()},{"failures_total",s.failures},{"truncated_requests_total",s.truncated},{"categories",s.totals}};
}
std::string Observation::metrics() {
    std::string out;
    auto data = summary();
    for (auto& [k,v] : data.items()) {
        if (k == "categories") {
            for (auto& [name,count] : v.items()) out += "camoai_discovery_findings_total{category=\"" + name + "\"} " + count.dump() + "\n";
        } else out += "camoai_discovery_" + k + " " + v.dump() + "\n";
    }
    return out;
}
Json Observation::page(std::string_view query, bool stream) {
    uint64_t after = 0, limit = 100;
    unsigned page = 0;
    bool seen_after = false, seen_limit = false, seen_page = false;
    std::map<std::string,std::vector<std::string>> filters;
    while (!query.empty()) {
        auto pos = query.find('&'); auto field = query.substr(0,pos);
        auto eq = field.find('=');
        if (eq == field.npos) invalid();
        auto k = decode_query(field.substr(0,eq)), v = decode_query(field.substr(eq+1));
        if (v.empty()) invalid();
        if (k == "after" || k == "limit" || k == "page") {
            bool& seen = k == "after" ? seen_after : k == "limit" ? seen_limit : seen_page;
            if (seen) invalid();
            seen = true;
            uint64_t n{};
            auto [end,ec] = std::from_chars(v.data(),v.data()+v.size(),n);
            if (ec != std::errc{} || end != v.data()+v.size()) invalid();
            if (k == "after") after = n;
            else if (k == "limit") {
                if (!n || n > 500) invalid();
                limit = n;
            } else {
                if (!n || n > 1000000) invalid();
                page = static_cast<unsigned>(n);
            }
        } else {
            if (!valid_filter_field(k)) invalid();
            filters[k].push_back(v);
        }
        if (pos == query.npos) break;
        query.remove_prefix(pos+1);
    }
    auto& s = *state;
    std::lock_guard lock(s.mutex);
    s.expire();
    if (!s.view_valid) s.rebuild_view();
    uint64_t total = 0;
    Json items = Json::array();
    bool has_more = false;
    const auto requested = page ? static_cast<uint64_t>(page - 1) * limit : 0;
    for (const auto& [cursor, item] : s.ordered) {
        if (!json_filter::matches(*item, filters)) continue;
        const auto index = total++;
        if (page) {
            if (index < requested) continue;
            if (items.size() == limit) continue;
            items.push_back(*item);
            after = cursor;
        } else {
            if (cursor <= after) continue;
            if (items.size() == limit) { has_more = true; continue; }
            items.push_back(*item);
            after = cursor;
        }
    }
    if (page) has_more = total > requested && total - requested > limit;
    return {{"findings",items},{"cursor",after},{"has_more",has_more},{"total",total},
            {"pages",(total + limit - 1) / limit},{"facets",s.facet_cache}};
}
Json Observation::detail(std::string_view id, bool dismiss) {
    auto& s = *state;
    std::lock_guard lock(s.mutex);
    s.expire();
    auto it = s.records.find(std::string(id));
    if (it == s.records.end()) return nullptr;
    if (dismiss && it->second.at("dismissed") != true) {
        it->second["dismissed"] = true;
        s.invalidate_view();
    }
    return it->second;
}
void Observation::clear() {
    auto& s = *state;
    std::lock_guard lock(s.mutex);
    ++s.generation; s.jobs.clear(); s.completed.clear(); s.bytes = 0; s.outstanding = 0;
    s.records.clear(); s.oldest.clear(); s.ordered.clear(); s.facet_cache = Json::object();
    s.view_valid = false; s.next_sequence = 0; s.next_commit = 0;
}
Json Observation::recommendations() {
    auto& s = *state;
    std::lock_guard lock(s.mutex);
    s.expire();
    std::map<std::string,uint64_t> counts;
    for (auto& [id,item] : s.records) if (item.at("dismissed") == false && item.at("outcome") == "forwarded")
        counts[item.at("category").get<std::string>()] += item.at("occurrences").get<uint64_t>();
    Json list = Json::array();
    for (auto& [name,n] : counts) {
        Json patch;
        if (name == "entropy") patch["entropy"] = {{"enabled",true},{"min_length",s.entropy.entropy_length},{"min_bits",s.entropy.entropy_threshold}};
        else if (name.starts_with("candidate_")) patch["promote_from"] = "discovery.candidate_patterns." + name.substr(10);
        else patch["patterns"]["candidate_"+name] = expressions.at(name);
        list.push_back({{"category",name},{"additional_matches_estimate",n},{"suggestion",patch}});
    }
    return {{"scanned_requests",s.scanned},{"recommendations",list}};
}
}
