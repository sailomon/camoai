// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "detection/discovery.hpp"
#include "detection/observation.hpp"
#include "core/notifications.hpp"
#include <thread>
#include <boost/test/unit_test.hpp>

#include "core/async_log.hpp"
#include "core/errors.hpp"
#include "core/pseudonyms.hpp"
#include "api/jobs.hpp"
#include <chrono>
#include <functional>
#include <future>
#include <fstream>
#include <string_view>

#include <barrier>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>
#include <atomic>
#include <cstdlib>
#include <new>

namespace test_alloc_hook {
std::atomic<bool> armed{false};
std::atomic<std::size_t> minimum{0}, maximum{0};
std::atomic<bool> entered{false}, release{true};

void before(std::size_t size) {
    if (!armed.load(std::memory_order_relaxed)) return;
    if (size < minimum.load(std::memory_order_relaxed) || size > maximum.load(std::memory_order_relaxed)) return;
    bool expected = false;
    if (entered.compare_exchange_strong(expected, true, std::memory_order_acq_rel)) {
        while (!release.load(std::memory_order_acquire)) std::this_thread::yield();
    }
}
void arm(std::size_t low, std::size_t high) {
    minimum = low;
    maximum = high;
    entered = false;
    release = false;
    armed = true;
}
void release_allocation() { release = true; }
void disarm() {
    release = true;
    armed = false;
    entered = false;
}
} // namespace test_alloc_hook

void* operator new(std::size_t size) {
    test_alloc_hook::before(size);
    if (void* memory = std::malloc(size ? size : 1)) return memory;
    throw std::bad_alloc();
}
void* operator new[](std::size_t size) { return ::operator new(size); }
void* operator new(std::size_t size, const std::nothrow_t&) noexcept {
    try { return ::operator new(size); } catch (...) { return nullptr; }
}
void* operator new[](std::size_t size, const std::nothrow_t&) noexcept {
    try { return ::operator new[](size); } catch (...) { return nullptr; }
}
void operator delete(void* memory) noexcept { std::free(memory); }
void operator delete[](void* memory) noexcept { std::free(memory); }
void operator delete(void* memory, std::size_t) noexcept { std::free(memory); }
void operator delete[](void* memory, std::size_t) noexcept { std::free(memory); }
void* operator new(std::size_t size, std::align_val_t alignment) {
    const auto align = static_cast<std::size_t>(alignment);
    if (align <= __STDCPP_DEFAULT_NEW_ALIGNMENT__) return ::operator new(size);
    test_alloc_hook::before(size);
    const auto rounded = (size + align - 1) / align * align;
    void* memory = nullptr;
    if (posix_memalign(&memory, align, rounded ? rounded : align) != 0) throw std::bad_alloc();
    return memory;
}
void* operator new[](std::size_t size, std::align_val_t alignment) {
    return ::operator new(size, alignment);
}
void* operator new(std::size_t size, std::align_val_t alignment, const std::nothrow_t&) noexcept {
    try { return ::operator new(size, alignment); } catch (...) { return nullptr; }
}
void* operator new[](std::size_t size, std::align_val_t alignment, const std::nothrow_t&) noexcept {
    try { return ::operator new(size, alignment); } catch (...) { return nullptr; }
}
void operator delete(void* memory, std::align_val_t) noexcept { std::free(memory); }
void operator delete[](void* memory, std::align_val_t) noexcept { std::free(memory); }
void operator delete(void* memory, std::size_t, std::align_val_t) noexcept { std::free(memory); }
void operator delete[](void* memory, std::size_t, std::align_val_t) noexcept { std::free(memory); }

BOOST_AUTO_TEST_CASE(notification_contention) {
    using Kind = camo::Notifications::Kind;
    camo::Notifications sink(std::make_shared<camo::Notifications::Limiter>());
    sink.enabled = true;
    struct FileCloser {
        void operator()(FILE* file) const { if (file) std::fclose(file); }
    };
    std::unique_ptr<FILE, FileCloser> output(std::tmpfile());
    BOOST_REQUIRE(output);
    std::fflush(stderr);
    int saved = dup(STDERR_FILENO);
    BOOST_REQUIRE(saved >= 0);
    BOOST_REQUIRE(dup2(fileno(output.get()),STDERR_FILENO) >= 0);
    std::barrier start(8);
    std::atomic<int> blocked{}, detected{};
    std::vector<std::jthread> workers;
    for (int i=0;i<8;++i) workers.emplace_back([&] {
        start.arrive_and_wait();
        if (sink.emit(Kind::blocked)) ++blocked;
        if (sink.emit(Kind::detection)) ++detected;
    });
    workers.clear();
    const bool repeated = sink.emit(Kind::blocked);
    const bool detector = sink.emit(Kind::detection);
    std::fflush(stderr);
    const auto restored = dup2(saved,STDERR_FILENO);
    close(saved);
    BOOST_REQUIRE(restored >= 0);
    BOOST_CHECK(!repeated && !detector);
    std::rewind(output.get());
    char text[256]{};
    const std::string lines(text,std::fread(text,1,sizeof text,output.get()));
    const std::string a = "CamoAI: request blocked by policy\n", b = "CamoAI: local detector failed\n";
    BOOST_CHECK(lines == a+b || lines == b+a);
    BOOST_CHECK_EQUAL(blocked.load(),1);
    BOOST_CHECK_EQUAL(detected.load(),1);
}

BOOST_AUTO_TEST_CASE(notification_expiry) {
    using namespace std::chrono_literals;
    using Kind = camo::Notifications::Kind;
    camo::Notifications::Limiter limiter;
    const auto now = std::chrono::steady_clock::now();
    BOOST_REQUIRE(limiter.acquire(Kind::blocked,1,now));
    BOOST_CHECK(!limiter.acquire(Kind::blocked,1,now+999ms));
    BOOST_CHECK(limiter.acquire(Kind::detection,1,now+999ms));
    BOOST_CHECK(limiter.acquire(Kind::blocked,1,now+1s));
    BOOST_CHECK(!limiter.acquire(Kind::detection,1,now+1s));
}

BOOST_AUTO_TEST_CASE(source_references_and_patch_restoration) {
    using Json = camo::Json;
    char root[] = "/tmp/camo-source-XXXXXX";
    BOOST_REQUIRE(mkdtemp(root));
    auto header = std::string(root) + "/api.hpp";
    std::ofstream(header) << "// class IgnoreMe {};\nnamespace Firm::Billing { struct Invoice { Invoice(); void submit(int); void submit(double); void settle(); }; }";
    Json source{{"files",Json::array({header})},{"symbols",Json::array({"ledger"})}};
    std::ofstream(header,std::ios::app) << "\ntemplate<class T, class U = T> struct Envelope { T value; void verify(); };";
    std::ofstream(header,std::ios::app) << "\nusing LedgerId = int; typedef unsigned long InvoiceId; int untouched;";
    std::ofstream(header,std::ios::app) << "\n#define POST(x) x\n// #define IgnoreMacro\n#define COMPANY_CODE 42\n#define FEATURE_ENABLED";
    auto second = std::string(root) + "/batch.hpp";
    std::ofstream(second) << "struct Batch { Invoice item; };";
    source["files"].push_back(second);
    auto rules = camo::extra_patterns({{"internal",{{"source",source}}}});
    camo::Masking m(rules);
    const std::string diff = "--- a/api.hpp\n+++ b/api.hpp\n@@ -0,0 +1 @@\n+Batch build(Invoice);\n"
                             "--- a/batch.hpp\n+++ b/batch.hpp\n@@ -0,0 +1 @@\n+Invoice first(Batch);\n";
    auto hidden = m.mask(diff);
    for (auto name : {"Invoice","Batch"}) {
        BOOST_CHECK(!hidden.contains(name));
        BOOST_CHECK(hidden.find(m.mask(name)) != hidden.rfind(m.mask(name)));
    }
    BOOST_CHECK_EQUAL(m.restore(hidden),diff);
    auto macros = m.mask("POST(COMPANY_CODE) FEATURE_ENABLED IgnoreMacro");
    for (auto name : {"POST","COMPANY_CODE","FEATURE_ENABLED"}) BOOST_CHECK(!macros.contains(name));
    BOOST_CHECK(macros.ends_with(" IgnoreMacro"));
    BOOST_CHECK_EQUAL(m.restore(macros),"POST(COMPANY_CODE) FEATURE_ENABLED IgnoreMacro");
    auto aliases = m.mask("LedgerId InvoiceId untouched");
    BOOST_CHECK(!aliases.contains("LedgerId") && !aliases.contains("InvoiceId") && aliases.ends_with(" untouched"));
    BOOST_CHECK_EQUAL(m.restore(aliases),"LedgerId InvoiceId untouched");
    BOOST_CHECK_EQUAL(m.mask("T and U"),"T and U");
    auto instance = m.mask("Envelope<int> v; v.verify();");
    BOOST_CHECK(!instance.contains("Envelope") && !instance.contains("verify"));
    BOOST_CHECK_EQUAL(m.restore(instance),"Envelope<int> v; v.verify();");
    const std::string calls = "Invoice::Invoice() { submit(1); submit(1.0); }";
    auto overloads = m.mask(calls);
    BOOST_CHECK_EQUAL(overloads,m.mask("Invoice")+"::"+m.mask("Invoice")+"() { "+m.mask("submit")+"(1); "+m.mask("submit")+"(1.0); }");
    BOOST_CHECK(!overloads.contains("Invoice") && !overloads.contains("submit"));
    BOOST_CHECK_EQUAL(m.restore(overloads),calls);
    auto ref = m.mask("Firm::Billing::Invoice");
    for (auto name : {"Firm","Billing","Invoice"}) BOOST_CHECK(!ref.contains(name));
    auto patch = m.mask("+Firm::Billing::Invoice ledger; ledger.settle();");
    BOOST_CHECK(patch.starts_with("+" + ref));
    BOOST_CHECK(!patch.contains("ledger") && !patch.contains("settle"));
    BOOST_CHECK_EQUAL(m.restore(patch),"+Firm::Billing::Invoice ledger; ledger.settle();");
    BOOST_CHECK_EQUAL(m.mask("IgnoreMe InvoiceCount"),"IgnoreMe InvoiceCount");
    BOOST_CHECK_THROW(camo::extra_patterns({{"bad",{{"source",Json::object()}}}}),std::invalid_argument);
    std::filesystem::remove_all(root);
}

BOOST_AUTO_TEST_CASE(log_rotation_retains_newest_archives) {
    using Json = camo::Json;
    char root[] = "/tmp/camo-rotation-XXXXXX";
    BOOST_REQUIRE(mkdtemp(root));
    camo::ManagementSettings settings;
    settings.log_file = std::string(root) + "/events";
    settings.log_bytes = 1024;
    settings.log_retention = 2;
    {
        camo::AsyncLog log(settings);
        for (int i=0; i<5; ++i) log.submit({{"id",i},{"padding",std::string(600,'x')}});
    }
    for (int i=0; i<3; ++i) {
        std::ifstream input(settings.log_file + (i ? "." + std::to_string(i) : ""));
        BOOST_REQUIRE(input.good());
        BOOST_CHECK(Json::parse(input).at("id") == 4-i);
    }
    BOOST_CHECK(!std::filesystem::exists(settings.log_file+".3"));
    std::filesystem::remove_all(root);
}

static void await_write_error(camo::AsyncLog& sink) {
    auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(120);
    while (!sink.errors.load() && std::chrono::steady_clock::now()<deadline) std::this_thread::yield();
    BOOST_REQUIRE_EQUAL(sink.errors.load(),1u);
    BOOST_CHECK_EQUAL(sink.dropped.load(),0u);
}

BOOST_AUTO_TEST_CASE(rotation_failure_preserves_active_file) {
    char dir[]="/tmp/camo-rotate-XXXXXX";
    BOOST_REQUIRE(mkdtemp(dir));
    camo::ManagementSettings settings;
    settings.log_file=std::string(dir)+"/events";
    settings.log_bytes=1024;
    settings.log_retention=1;
    camo::AsyncLog sink(settings);
    BOOST_REQUIRE(std::filesystem::create_directory(settings.log_file+".1"));
    for (int id:{1,2}) sink.submit({{"id",id},{"padding",std::string(600,'x')}});
    await_write_error(sink);
    std::ifstream input(settings.log_file);
    BOOST_CHECK(camo::Json::parse(input).at("id") == 1);
    std::filesystem::remove_all(dir);
}

BOOST_AUTO_TEST_CASE(log_permissions_change_while_running) {
    char path[]="/tmp/camo-mode-XXXXXX";
    int fd = mkstemp(path);
    BOOST_REQUIRE(fd >= 0);
    close(fd);
    camo::ManagementSettings settings;
    settings.log_file=path;
    {
        camo::AsyncLog sink(settings);
        BOOST_REQUIRE_EQUAL(chmod(path,0644),0);
        sink.submit({{"id",1}});
        await_write_error(sink);
        BOOST_CHECK_EQUAL(std::filesystem::file_size(path),0u);
        BOOST_REQUIRE_EQUAL(chmod(path,0600),0);
        sink.submit({{"id",2}});
    }
    std::ifstream input(path);
    std::remove(path);
    BOOST_CHECK(camo::Json::parse(input).at("id") == 2);
}

BOOST_AUTO_TEST_CASE(log_destination_disappears) {
    char dir[]="/tmp/camo-volume-XXXXXX";
    BOOST_REQUIRE(mkdtemp(dir));
    camo::ManagementSettings settings;
    settings.log_file=std::string(dir)+"/events";
    camo::AsyncLog sink(settings);
    BOOST_REQUIRE(std::filesystem::remove(dir));
    sink.submit({{"status",200}});
    await_write_error(sink);
}

BOOST_AUTO_TEST_CASE(full_log_queue_drops_new_events) {
    camo::ManagementSettings settings;
    settings.log_queue = 1;
    settings.log_console = true;
    std::promise<void> entered, resume;
    auto ready = entered.get_future();
    auto gate = resume.get_future();
    std::vector<int> delivered;
    {
        camo::AsyncLog full(settings,[&](std::string_view line){
            if (delivered.empty()) { entered.set_value(); gate.wait(); }
            delivered.push_back(camo::Json::parse(line).at("id").get<int>());
            return true;
        });
        full.submit({{"id",1}});
        auto status = ready.wait_for(std::chrono::seconds(120));
        full.submit({{"id",2}});
        full.submit({{"id",3}});
        resume.set_value();
        BOOST_REQUIRE(status == std::future_status::ready);
        BOOST_CHECK_EQUAL(full.dropped.load(),1u);
    }
    BOOST_CHECK(delivered == std::vector<int>({1,2}));
}

BOOST_AUTO_TEST_CASE(notification_limits) {
    camo::Notifications sink;
    using Kind = camo::Notifications::Kind;
    BOOST_CHECK(!sink.emit(Kind::blocked));
    BOOST_CHECK(!sink.emit(Kind::detection));
}

BOOST_AUTO_TEST_CASE(submit_after_close_is_dropped) {
    camo::ManagementSettings settings;
    settings.log_console = true;
    std::vector<int> delivered;
    camo::AsyncLog log(settings, [&](std::string_view line) {
        delivered.push_back(camo::Json::parse(line).at("id").get<int>());
        return true;
    });
    log.submit({{"id", 1}});
    log.close();
    BOOST_CHECK(!log.enabled());
    BOOST_CHECK(delivered == std::vector<int>({1}));
    log.submit({{"id", 2}});
    BOOST_CHECK_EQUAL(log.dropped.load(), 1u);
    BOOST_CHECK_EQUAL(log.errors.load(), 0u);
    BOOST_CHECK(delivered == std::vector<int>({1}));
}

BOOST_AUTO_TEST_CASE(oversized_log_record_is_rejected_before_queueing) {
    char root[] = "/tmp/camo-oversized-XXXXXX";
    BOOST_REQUIRE(mkdtemp(root));
    camo::ManagementSettings settings;
    settings.log_file = std::string(root) + "/events";
    settings.log_bytes = 1024;
    settings.log_queue = 1;
    {
        camo::AsyncLog log(settings);
        log.submit({{"padding", std::string(2000, 'x')}});
        BOOST_CHECK_EQUAL(log.errors.load(), 1u);
        BOOST_CHECK_EQUAL(log.dropped.load(), 0u);
        BOOST_CHECK(!std::filesystem::exists(settings.log_file));
    }
    std::filesystem::remove_all(root);
}

BOOST_AUTO_TEST_CASE(upstream_http_rejects_non_error_status) {
    using Status = camo::errors::Status;
    for (unsigned code = 400; code <= 599; ++code) {
        const auto status = static_cast<Status>(code);
        BOOST_CHECK(camo::errors::upstream_http(status).status == status);
    }
    BOOST_CHECK(camo::errors::upstream_http(static_cast<Status>(200)).status == Status::bad_gateway);
    BOOST_CHECK(camo::errors::upstream_http(static_cast<Status>(399)).status == Status::bad_gateway);
    BOOST_CHECK(camo::errors::upstream_http(static_cast<Status>(600)).status == Status::bad_gateway);
}

BOOST_AUTO_TEST_CASE(stable_token_domain_separation) {
    const auto key = camo::parse_pseudonym_key(std::string(64, '0'));
    const std::string_view scope_with_nul("a\0b", 3);
    const std::string_view value_with_nul("b\0c", 3);
    BOOST_CHECK(camo::stable_token(key, scope_with_nul, "c") !=
                camo::stable_token(key, "a", value_with_nul));
}

BOOST_AUTO_TEST_CASE(notification_limit_is_process_wide) {
    using Kind = camo::Notifications::Kind;
    camo::Notifications first;
    camo::Notifications second;
    first.enabled = true;
    second.enabled = true;
    first.system_log = true;
    second.system_log = true;
    BOOST_CHECK(first.emit(Kind::blocked));
    BOOST_CHECK(!second.emit(Kind::blocked));
    camo::Notifications copy = first;
    BOOST_CHECK(!copy.emit(Kind::blocked));
    camo::Notifications assigned;
    assigned.enabled = true;
    assigned.system_log = true;
    assigned = first;
    BOOST_CHECK(!assigned.emit(Kind::blocked));
}

BOOST_AUTO_TEST_CASE(encoded_object_keys) {
    using Json = camo::Json;
    camo::Masking m;
    m.decode_budget = 8192;
    m.decode_depth = 3;
    for (auto key : {"person@example.org","person%40example.org","person%2540example.org","cGVyc29uQGV4YW1wbGUub3Jn"}) {
        Json field{{key,"x"}};
        Json nested{{"input",Json::array({field})}};
        BOOST_CHECK_THROW(m.inspect_encoded(field),camo::PolicyBlocked);
        BOOST_CHECK_THROW(m.inspect_encoded(nested),camo::PolicyBlocked);
        BOOST_CHECK_THROW(m.inspect_encoded(nested.dump()),camo::PolicyBlocked);
    }
    BOOST_CHECK_NO_THROW(m.inspect_encoded(Json({{"hello%20world",1}})));
    m.decode_budget = 1;
    BOOST_CHECK_THROW(m.inspect_encoded(Json({{"hello%20world",1}})),camo::PolicyBlocked);
}

BOOST_AUTO_TEST_CASE(encoded_and_split_input) {
    using Json = camo::Json;
    camo::Masking m;
    m.decode_budget = 8192;
    m.decode_depth = 3;
    for (auto v : {"person%40example.org", "person%2540example.org", "cGVyc29uQGV4YW1wbGUub3Jn", R"({"address":"person\u0040example.org"})"})
        BOOST_CHECK_THROW(m.inspect_encoded(v),camo::PolicyBlocked);
    auto blocks = Json::parse(R"([{"text":"person@"},{"text":"example.org"}])");
    BOOST_CHECK_THROW(m.inspect_encoded(blocks),camo::PolicyBlocked);
    BOOST_CHECK_NO_THROW(m.inspect_encoded("hello%20world"));
    BOOST_CHECK_NO_THROW(m.inspect_encoded("="));
    BOOST_CHECK_NO_THROW(m.inspect_encoded("=="));
    BOOST_CHECK_NO_THROW(m.inspect_encoded("a=="));
    const std::string wrapped_padded = "Y29udHJhY3RAZXhhbXBsZS5vcmc=";
    BOOST_CHECK_THROW(m.inspect_encoded(wrapped_padded.substr(0, 24) + "\n" +
                                        wrapped_padded.substr(24) + "\nnotes"),
                      camo::PolicyBlocked);
    m.decode_budget = 1;
    BOOST_CHECK_THROW(m.inspect_encoded("hello%20world"),camo::PolicyBlocked);
}

BOOST_AUTO_TEST_CASE(job_expiry_boundary) {
    std::atomic_int elapsed{0};
    camo::Jobs jobs({{"capacity",1},{"ttl_seconds",2}},[&]{
        return std::chrono::steady_clock::time_point{} + std::chrono::milliseconds(elapsed.load());
    });
    auto job = jobs.reserve("project",camo::Masking{});
    BOOST_REQUIRE(job);
    elapsed = 1999;
    BOOST_CHECK(jobs.lookup(job->ticket,"project") == job);
    auto in_flight = jobs.lookup(job->ticket,"project");
    camo::Json result = {{"id","resp_123"},{"status","completed"}};
    elapsed = 2000;
    BOOST_CHECK_THROW(jobs.protect(result,in_flight),std::invalid_argument);
    BOOST_CHECK(result.at("id")=="resp_123");
    BOOST_CHECK(!jobs.lookup(job->ticket,"project"));
    BOOST_CHECK(jobs.reserve("project",camo::Masking{}));
}

BOOST_AUTO_TEST_CASE(job_shadow_tracking_isolated) {
    std::atomic_int elapsed{0};
    camo::Jobs jobs({{"capacity",1},{"ttl_seconds",2}},[&]{
        return std::chrono::steady_clock::time_point{} + std::chrono::milliseconds(elapsed.load());
    });
    auto normal = jobs.reserve("project",camo::Masking{});
    BOOST_REQUIRE(normal);
    elapsed = 1000;
    auto shadow = jobs.make_shadow("project",camo::Masking{});
    BOOST_REQUIRE(shadow);
    camo::Json pending = {{"id","resp_shadow"},{"status","in_progress"}};
    jobs.track_shadow(pending,shadow);
    BOOST_CHECK(pending.at("id") == "resp_shadow");
    BOOST_CHECK(jobs.lookup_shadow("resp_shadow","project") == shadow);
    BOOST_CHECK(!jobs.lookup_shadow("resp_shadow","other"));
    elapsed = 2000;
    BOOST_CHECK(!jobs.lookup(normal->ticket,"project"));
    auto second = jobs.reserve("project",camo::Masking{});
    BOOST_REQUIRE(second);
    BOOST_CHECK(jobs.lookup_shadow("resp_shadow","project") == shadow);
    camo::Json completed = {{"id","resp_shadow"},{"status","completed"}};
    jobs.track_shadow(completed,shadow);
    BOOST_CHECK(!jobs.lookup_shadow("resp_shadow","project"));
}

struct ObservationView {
    camo::Json summary;
    camo::Json page;
};

static ObservationView await_observation(
    camo::Observation& observer, std::chrono::seconds timeout, const char* description,
    std::string_view query,
    const std::function<bool(const camo::Json&, const camo::Json&)>& ready) {
    const auto start = std::chrono::steady_clock::now();
    const auto deadline = start + timeout;
    for (;;) {
        ObservationView view{observer.summary(), observer.page(query)};
        if (ready(view.summary, view.page)) return view;
        const auto now = std::chrono::steady_clock::now();
        const auto elapsed =
            std::chrono::duration_cast<std::chrono::milliseconds>(now - start).count();
        BOOST_REQUIRE_MESSAGE(now < deadline,
            "timed out after " << elapsed << "ms waiting for " << description
            << "; summary=" << view.summary.dump() << "; findings=" << view.page.dump());
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
}

static camo::Json await_scans(camo::Observation& observer, unsigned count) {
    return await_observation(observer, std::chrono::seconds(240), "scan completion", "limit=1",
        [count](const camo::Json& summary, const camo::Json&) {
            const auto completed = summary.at("scanned_requests_total").get<uint64_t>() +
                                   summary.at("failures_total").get<uint64_t>();
            return summary.at("eligible_total") == count && completed == count &&
                   summary.at("queue_size") == 0;
        }).summary;
}

BOOST_AUTO_TEST_CASE(discovery_clear_during_processing) {
    camo::Observation o({{"detectors",{"internal_ips"}},{"max_queue_size",64}});
    auto submit = [&](const char* project){o.submit(R"({"input":"10.2.3.4"})","test","ide",project,"forwarded");};
    std::jthread producer([&]{for (int i=0;i<500;++i) submit("old");});
    for (int i=0;i<20;++i) o.clear();
    producer.join();
    o.clear();
    submit("new");
    const auto page = await_observation(o, std::chrono::seconds(120),
        "new project finding after clear", "project=new",
        [](const camo::Json& summary, const camo::Json& page) {
            return !page.at("findings").empty() && summary.at("queue_size") == 0;
        }).page;
    BOOST_REQUIRE(!page.at("findings").empty());
    BOOST_CHECK(o.page("project=old").at("findings").empty());
    BOOST_CHECK(o.summary().at("unique_findings") == 1);
}

BOOST_AUTO_TEST_CASE(discovery_findings_record_model_and_effort) {
    camo::Observation o({{"detectors", {"internal_ips"}}});
    o.submit(R"({"input":"10.2.3.4"})", "test", "ide", "repo", "forwarded", "gpt-4o", "high");
    await_scans(o, 1);
    const auto page = await_observation(o, std::chrono::seconds(120),
        "finding with model and effort", "model=gpt-4o&effort=high",
        [](const camo::Json& summary, const camo::Json& page) {
            return summary.at("scanned_requests_total") == 1 &&
                   summary.at("unique_findings") == 1 &&
                   page.at("findings").size() == 1 &&
                   page.at("findings").at(0).at("model") == "gpt-4o" &&
                   page.at("findings").at(0).at("effort") == "high";
        }).page;
    BOOST_REQUIRE_EQUAL(page.at("findings").size(), 1u);
    BOOST_CHECK_EQUAL(page.at("findings").at(0).at("model"), "gpt-4o");
    BOOST_CHECK_EQUAL(page.at("findings").at(0).at("effort"), "high");
    BOOST_CHECK(page.at("facets").at("model") == camo::Json::array({"gpt-4o"}));
    BOOST_CHECK(page.at("facets").at("effort") == camo::Json::array({"high"}));
    BOOST_CHECK(o.page("model=claude-3").at("findings").empty());
}

BOOST_AUTO_TEST_CASE(discovery_expiration_between_pages) {
    std::atomic_int ms{0};
    camo::Observation o({{"retention_seconds",1},{"detectors",{"internal_ips"}}},[&]{
        return camo::Observation::Clock::time_point{} + std::chrono::milliseconds(ms.load());
    });
    auto submit=[&](auto project){o.submit(R"({"input":"10.2.3.4"})","test","ide",project,"forwarded");};
    submit("first"); submit("expires"); await_scans(o,2);
    ms=500; submit("last"); await_scans(o,3);
    auto page=o.page("limit=1");
    BOOST_CHECK(page.at("has_more") == true);
    auto first=page.at("findings").at(0);
    BOOST_REQUIRE(first.at("project")=="first");
    ms=1000;
    auto next=o.page("after="+page.at("cursor").dump());
    BOOST_REQUIRE_EQUAL(next.at("findings").size(),1u);
    BOOST_CHECK(next.at("findings")[0].at("project")=="last");
    BOOST_CHECK(!next.at("has_more"));
    BOOST_CHECK(o.detail(first.at("id").get<std::string>(),false).is_null());
}

BOOST_AUTO_TEST_CASE(discovery_worker_options_and_order) {
    BOOST_CHECK_THROW(camo::Observation(camo::Json{{"workers", 0}}), std::invalid_argument);
    BOOST_CHECK_THROW(camo::Observation(camo::Json{{"workers", 9}}), std::invalid_argument);
    camo::Observation o(camo::Json{{"workers", 2}, {"detectors", {"internal_ips"}}});
    std::string large(1024 * 1024, 'a');
    large += " 10.2.3.4";
    o.submit(camo::Json{{"input", large}}.dump(), "test", "ide", "slow", "forwarded");
    for (int i = 0; i < 20; ++i)
        o.submit(R"({"input":"10.2.3.4"})", "test", "ide", "order-" + std::to_string(i), "forwarded");
    await_scans(o, 21);
    const auto page = o.page("limit=21");
    BOOST_REQUIRE_EQUAL(page.at("findings").size(), 21u);
    BOOST_CHECK(!page.at("has_more"));
    BOOST_CHECK(page.at("findings").at(0).at("project") == "slow");
    for (int i = 0; i < 20; ++i)
        BOOST_CHECK(page.at("findings").at(i + 1).at("project") == "order-" + std::to_string(i));
    const auto truncated = o.page("limit=20");
    BOOST_REQUIRE_EQUAL(truncated.at("findings").size(), 20u);
    BOOST_CHECK(truncated.at("has_more"));
}

BOOST_AUTO_TEST_CASE(observation_truncates_deep_and_excess_matches) {
    auto settle = [](camo::Observation& o) {
        return await_observation(o, std::chrono::seconds(30), "truncation scan completion",
            "limit=1",
            [](const camo::Json& summary, const camo::Json&) {
                const auto completed = summary.at("scanned_requests_total").get<uint64_t>() +
                                       summary.at("failures_total").get<uint64_t>();
                return summary.at("eligible_total") == 1 && completed == 1 &&
                       summary.at("queue_size") == 0;
            }).summary;
    };
    camo::Observation deep({{"detectors", {"internal_ips"}}});
    camo::Json nested = "10.2.3.4";
    for (int i = 0; i < 100; ++i) nested = camo::Json::array({nested});
    deep.submit(nested.dump(), "test", "ide", "deep", "forwarded");
    settle(deep);
    BOOST_CHECK_EQUAL(deep.summary().at("failures_total"), 0);
    BOOST_CHECK_EQUAL(deep.summary().at("scanned_requests_total"), 1);
    BOOST_CHECK_EQUAL(deep.summary().at("truncated_requests_total"), 1);

    camo::Observation many({{"detectors", {"internal_ips"}}});
    std::string payload = R"({"input":")";
    for (int i = 0; i < 2100; ++i)
        payload += "10.0." + std::to_string((i / 256) % 256) + "." + std::to_string(i % 256) + " ";
    payload += R"("})";
    many.submit(payload, "test", "ide", "many", "forwarded");
    settle(many);
    BOOST_CHECK_EQUAL(many.summary().at("failures_total"), 0);
    BOOST_CHECK_EQUAL(many.summary().at("scanned_requests_total"), 1);
    BOOST_CHECK_EQUAL(many.summary().at("unique_findings"), 2048);
    BOOST_CHECK_EQUAL(many.summary().at("truncated_requests_total"), 1);

    camo::Observation exact({{"detectors", {"unknown_credentials"}}});
    std::string exact_payload = R"({"input":")";
    for (int i = 0; i < 2048; ++i) {
        if (i) exact_payload += ' ';
        exact_payload += "token=abcdefgh";
    }
    exact_payload += R"("})";
    exact.submit(exact_payload, "test", "ide", "exact", "forwarded");
    settle(exact);
    BOOST_CHECK_EQUAL(exact.summary().at("failures_total"), 0);
    BOOST_CHECK_EQUAL(exact.summary().at("scanned_requests_total"), 1);
    BOOST_CHECK_EQUAL(exact.summary().at("truncated_requests_total"), 0);

    camo::Observation exact_tail({{"detectors", {"unknown_credentials"}}});
    std::string tail_payload = R"({"input":")";
    for (int i = 0; i < 2048; ++i) {
        if (i) tail_payload += ' ';
        tail_payload += "token=abcdefgh";
    }
    tail_payload += " " + std::string(5000, 'z');
    tail_payload += R"("})";
    exact_tail.submit(tail_payload, "test", "ide", "exact-tail", "forwarded");
    settle(exact_tail);
    BOOST_CHECK_EQUAL(exact_tail.summary().at("failures_total"), 0);
    BOOST_CHECK_EQUAL(exact_tail.summary().at("scanned_requests_total"), 1);
    BOOST_CHECK_EQUAL(exact_tail.summary().at("truncated_requests_total"), 0);

    camo::Observation exact_multi({{"detectors", {"bank_accounts", "unknown_credentials"}}});
    std::string multi_payload = R"({"input":")";
    for (int i = 0; i < 2048; ++i) {
        if (i) multi_payload += ' ';
        multi_payload += "AB12AAAAAAAAAAA";
    }
    multi_payload += R"(.\n"})";
    exact_multi.submit(multi_payload, "test", "ide", "exact-multi", "forwarded");
    settle(exact_multi);
    BOOST_CHECK_EQUAL(exact_multi.summary().at("failures_total"), 0);
    BOOST_CHECK_EQUAL(exact_multi.summary().at("scanned_requests_total"), 1);
    BOOST_CHECK_EQUAL(exact_multi.summary().at("truncated_requests_total"), 0);

    camo::Observation early_other({{"detectors", {"bank_accounts", "unknown_credentials"}}});
    std::string early_payload = R"({"input":")";
    early_payload += "token=abcdefgh ";
    for (int i = 0; i < 2048; ++i) {
        if (i) early_payload += ' ';
        early_payload += "AB12AAAAAAAAAAA";
    }
    early_payload += R"("})";
    early_other.submit(early_payload, "test", "ide", "early-other", "forwarded");
    settle(early_other);
    BOOST_CHECK_EQUAL(early_other.summary().at("failures_total"), 0);
    BOOST_CHECK_EQUAL(early_other.summary().at("scanned_requests_total"), 1);
    BOOST_CHECK_EQUAL(early_other.summary().at("truncated_requests_total"), 1);
}

BOOST_AUTO_TEST_CASE(public_literals_matcher_is_cached) {
    camo::Masking masking;
    for (int i = 0; i < 4096; ++i)
        masking.literals.push_back("PUBLIC" + std::to_string(i) + "_" + std::string(64, 'a'));
    const std::string text = masking.literals.back();
    auto measure = [&] {
        const auto begin = std::chrono::steady_clock::now();
        const auto found = camo::discover(masking, text, nullptr);
        const auto elapsed = std::chrono::steady_clock::now() - begin;
        BOOST_CHECK_EQUAL(found.size(), 1u);
        return elapsed;
    };
    const auto first = measure();
    const auto repeated = measure();
    BOOST_CHECK_LT(repeated * 4, first);
    masking.literals = {"CHANGED_LITERAL"};
    BOOST_CHECK_EQUAL(camo::discover(masking, "CHANGED_LITERAL", nullptr).size(), 1u);
}

BOOST_AUTO_TEST_CASE(observation_stops_scanning_after_hit_limit) {
    const std::string tail = "10.0.0.1 ";
    std::string hits;
    for (int i = 0; i < 2048; ++i) hits += "AB12AAAAAAAAAAA ";
    auto scan = [](const std::string& content) {
        camo::Observation o({{"detectors", {"bank_accounts", "email", "entropy", "internal_ips",
            "national_ids", "personal_names", "unknown_credentials"}}, {"workers", 1}, {"min_length", 24}});
        o.submit(R"({"input":")" + content + R"("})", "test", "ide", "timing", "forwarded");
        await_scans(o, 1);
        BOOST_CHECK_EQUAL(o.summary().at("failures_total"), 0);
        return o.summary();
    };
    const auto full = scan(tail);
    BOOST_CHECK_EQUAL(full.at("scanned_requests_total"), 1);
    BOOST_CHECK_EQUAL(full.at("truncated_requests_total"), 0);
    const auto capped = scan(hits + tail);
    BOOST_CHECK_EQUAL(capped.at("scanned_requests_total"), 1);
    BOOST_CHECK_EQUAL(capped.at("occurrences_total"), 2048);
    BOOST_CHECK_EQUAL(capped.at("truncated_requests_total"), 1);
}

BOOST_AUTO_TEST_CASE(observation_preserves_secrets_resembling_mapping_tokens) {
    camo::Observation o({{"detectors", {"unknown_credentials"}}});
    o.submit(R"({"input":"token=CAMO_0123456789abcdef_beef CAMO_0123456789ab_000_ CAMO_0123456789abcdef01234567_"})",
             "test", "ide", "tokens", "forwarded");
    await_scans(o, 1);
    BOOST_CHECK_EQUAL(o.summary().at("failures_total"), 0);
    BOOST_CHECK_EQUAL(o.summary().at("truncated_requests_total"), 0);
    BOOST_CHECK_EQUAL(o.summary().at("unique_findings"), 1);
}

BOOST_AUTO_TEST_CASE(observation_oversized_submit_does_not_copy_payload) {
    const pid_t child = fork();
    BOOST_REQUIRE(child >= 0);
    if (child == 0) {
        constexpr std::size_t size = 64 * 1024 * 1024;
        std::string payload(size, 'x');
        camo::Observation o({{"detectors", {"internal_ips"}}});
        rusage before{}, after{};
        getrusage(RUSAGE_SELF, &before);
        o.submit(payload, "test", "ide", "oversized", "forwarded");
        getrusage(RUSAGE_SELF, &after);
        auto summary = o.summary();
        long diff = after.ru_maxrss > before.ru_maxrss ? after.ru_maxrss - before.ru_maxrss : 0;
#if !defined(__APPLE__)
        diff *= 1024;
#endif
        const bool rejected = summary.at("dropped_jobs_total") == 1 && summary.at("queue_size") == 0;
        _exit(rejected && diff < static_cast<long>(size / 2) ? 0 : 1);
    }
    int status = 0;
    BOOST_REQUIRE_EQUAL(waitpid(child, &status, 0), child);
    BOOST_CHECK(WIFEXITED(status));
    BOOST_CHECK_EQUAL(WEXITSTATUS(status), 0);
}

BOOST_AUTO_TEST_CASE(observation_submit_does_not_hold_lock_while_building_job) {
    camo::Observation o({{"detectors", {"internal_ips"}}});
    std::string provider(8 * 1024 * 1024, 'p');
    test_alloc_hook::arm(4 * 1024 * 1024, 16 * 1024 * 1024);
    struct Disarm { ~Disarm() { test_alloc_hook::disarm(); } } disarm;
    std::jthread submitter([&] {
        o.submit(R"({"input":"10.2.3.4"})", provider, "ide", "slow-context", "forwarded");
    });
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(900);
    while (!test_alloc_hook::entered.load()) {
        BOOST_REQUIRE(std::chrono::steady_clock::now() < deadline);
        std::this_thread::yield();
    }
    auto summary = std::async(std::launch::async, [&] { return o.summary(); });
    const bool ready = summary.wait_for(std::chrono::milliseconds(500)) == std::future_status::ready;
    if (!ready) test_alloc_hook::release_allocation();
    const auto result = summary.get();
    test_alloc_hook::release_allocation();
    submitter.join();
    BOOST_CHECK(ready);
    BOOST_CHECK_EQUAL(result.at("eligible_total"), 1);
}

BOOST_AUTO_TEST_CASE(discovery_lifecycle) {
    std::atomic_int elapsed{0};
    camo::Observation o({{"retention_seconds",1},{"detectors",{"internal_ips"}}}, [&]{
        return camo::Observation::Clock::time_point{} + std::chrono::milliseconds(elapsed.load());
    });
    auto submit = [&](auto project,auto outcome){o.submit(R"({"input":"10.2.3.4"})","test","ide",project,outcome);};
    submit("a","failed"); submit("b","partial"); submit("a","failed"); submit("b","failed");
    await_scans(o,4);
    BOOST_CHECK(o.summary().at("unique_findings") == 3);
    BOOST_CHECK(o.page("project=a").at("findings").at(0).at("occurrences") == 2);
    BOOST_CHECK(o.recommendations().at("recommendations").empty());
    BOOST_CHECK(!o.metrics().contains("10.2.3.4"));
    BOOST_CHECK_THROW(o.page("limit=0"),std::invalid_argument);
    elapsed = 999;
    BOOST_REQUIRE_EQUAL(o.page("").at("findings").size(),3u);
    elapsed = 1000;
    BOOST_CHECK(o.page("").at("findings").empty());
}
BOOST_AUTO_TEST_CASE(candidate_preview_and_instance_isolation) {
    auto sample = [] {
        camo::Observation o(camo::Json::parse(R"({"detectors":[],"candidate_patterns":{"order":"ORD-[0-9]{6}"}})"));
        o.submit(R"({"input":"ORD-123456"})","test","ide","a","forwarded");
        await_scans(o,1);
        auto item = o.page("").at("findings").at(0);
        BOOST_CHECK(item.at("category") == "candidate_order");
        BOOST_CHECK(!item.dump().contains("123456"));
        BOOST_CHECK(!o.metrics().contains("candidate_order"));
        BOOST_CHECK(o.recommendations().at("recommendations").at(0).at("additional_matches_estimate") == 1);
        return item.at("id").get<std::string>();
    };
    auto id = sample();
    BOOST_CHECK(id != sample());
}

#include <fstream>
#include "core/json.hpp"
#include <unistd.h>

BOOST_AUTO_TEST_CASE(project_secret_rotation) {
    namespace fs = std::filesystem;
    auto dir = fs::temp_directory_path() / ("camo-discovery-" + std::to_string(getpid()));
    BOOST_REQUIRE(fs::create_directory(dir));
    struct Cleanup { fs::path dir; ~Cleanup() { std::error_code ec; fs::remove_all(dir, ec); } } cleanup{dir};
    std::ofstream(dir / ".env") << "SHORT=short\nTOKEN='first_value'\n";
    std::ofstream(dir / "settings.json") << R"({"nested":[{"password":"json_value"}]})";
    std::ofstream(dir / "app.yaml") << "service:\n  password: yaml_value\n";
    setenv("CAMO_DISCOVERY_TEST", "variable_value", 1);
    auto options = camo::Json::parse(R"({"secrets":{"files":[".env","settings.json","app.yaml"],"env":["CAMO_DISCOVERY_TEST"]}})");
    camo::DetectionPolicy policy{camo::default_patterns()};
    policy.cache = std::make_shared<camo::DetectionCache>(camo::Json::object());
    camo::configure_discovery(options, dir, policy);
    camo::Masking before(policy);
    std::string input = "short first_value json_value yaml_value variable_value other_value";
    auto first = before.mask(input);
    BOOST_TEST(before.counts.masked == 4u);
    BOOST_TEST(first.starts_with("short "));
    BOOST_TEST(before.restore(first) == input);
    std::ofstream(dir / ".env") << "TOKEN=other_value";
    fs::remove(dir / "app.yaml");
    unsetenv("CAMO_DISCOVERY_TEST");
    camo::Masking after(policy);
    auto second = after.mask(input);
    BOOST_TEST(after.counts.masked == 2u);
    BOOST_TEST(second.contains("first_value"));
    BOOST_TEST(!second.contains("other_value"));
    BOOST_TEST(!after.contains_secret("yaml_value"));
    std::ofstream(dir / "settings.json") << "{";
    BOOST_CHECK_THROW((void)camo::Masking(policy), std::invalid_argument);
}

BOOST_AUTO_TEST_CASE(literal_matcher_matches_many_overlapping_secrets) {
    auto secret = [](int i) {
        return std::string("SEC") + char('0' + i / 10) + char('0' + i % 10) + "RET";
    };
    std::vector<std::string> patterns;
    for (int i = 0; i < 24; ++i) patterns.push_back(secret(i));
    patterns.emplace_back("aaaa");
    patterns.emplace_back("aaa");
    patterns.emplace_back("aa");
    camo::LiteralMatcher matcher(patterns);
    std::vector<std::pair<std::size_t, std::size_t>> spans;
    const std::string text = "x " + secret(23) + " y aaaaa z " + secret(0);
    matcher.scan(text, [&](std::size_t start, std::size_t end) { spans.emplace_back(start, end); });
    BOOST_TEST(spans.size() == 11u);
    std::size_t longest = 0;
    for (const auto& [start, end] : spans) longest = std::max(longest, end - start);
    BOOST_TEST(longest == 8u);
    std::string env;
    for (int i = 0; i < 24; ++i) env += "V" + std::to_string(i) + "=" + secret(i) + "\n";
    env += "OVERLAP=aa\n";
    char path[] = "/tmp/camo-matcher-XXXXXX";
    BOOST_REQUIRE(mkdtemp(path));
    const auto file = std::string(path) + "/secrets.env";
    {
        std::ofstream output(file);
        output << env;
    }
    auto options = camo::Json::parse(R"({"secrets":{"files":[],"min_length":2}})");
    options["secrets"]["files"].push_back(file);
    camo::DetectionPolicy policy{camo::default_patterns()};
    camo::configure_discovery(options, {}, policy);
    camo::Masking masking(policy);
    const std::string input = secret(12) + " aaaaa " + secret(23);
    const auto hidden = masking.mask(input);
    BOOST_CHECK(hidden.find("SEC") == std::string::npos);
    BOOST_CHECK(hidden.find("aaaaa") == std::string::npos);
    BOOST_CHECK(masking.restore(hidden) == input);
    BOOST_TEST(masking.counts.masked == 3u);
    BOOST_TEST(masking.counts.types["project_secret"] == 6u);
    std::error_code ignored;
    std::filesystem::remove(file, ignored);
    std::filesystem::remove(path, ignored);
}

BOOST_AUTO_TEST_CASE(secret_source_cache_rotation_failure_and_deletion) {
    namespace fs = std::filesystem;
    auto dir = fs::temp_directory_path() / ("camo-source-cache-" + std::to_string(getpid()));
    BOOST_REQUIRE(fs::create_directory(dir));
    struct Cleanup { fs::path dir; ~Cleanup() { std::error_code ec; fs::remove_all(dir, ec); } } cleanup{dir};
    const auto file = dir / "secrets.json";
    std::ofstream(file) << R"({"password":"old_value"})";
    auto options = camo::Json::parse(R"({"secrets":{"files":["secrets.json"],"refresh_seconds":60}})");
    camo::DetectionPolicy policy{camo::default_patterns()};
    camo::configure_discovery(options, dir, policy);
    {
        camo::Masking initial(policy);
        BOOST_TEST(initial.contains_secret("old_value"));
    }
    std::ofstream(file) << R"({"password":"rotated_value"})";
    {
        camo::Masking rotated(policy);
        BOOST_TEST(rotated.contains_secret("rotated_value"));
        BOOST_TEST(!rotated.contains_secret("old_value"));
    }
    std::ofstream(file) << "{";
    {
        camo::Masking failed(policy);
        BOOST_TEST(failed.contains_secret("rotated_value"));
    }
    std::ofstream(file) << R"({"password":"recovered_value"})";
    {
        camo::Masking recovered(policy);
        BOOST_TEST(recovered.contains_secret("recovered_value"));
        BOOST_TEST(!recovered.contains_secret("rotated_value"));
    }
    fs::remove(file);
    {
        camo::Masking deleted(policy);
        BOOST_TEST(!deleted.contains_secret("recovered_value"));
    }
}

BOOST_AUTO_TEST_CASE(secret_source_refresh_does_not_block_existing_snapshot) {
    namespace fs = std::filesystem;
    auto dir = fs::temp_directory_path() / ("camo-source-refresh-" + std::to_string(getpid()));
    BOOST_REQUIRE(fs::create_directory(dir));
    struct Cleanup { fs::path dir; ~Cleanup() { std::error_code ec; fs::remove_all(dir, ec); } } cleanup{dir};
    camo::Json files = camo::Json::array({"a.yaml", "b.yaml", "c.yaml", "d.yaml"});
    for (const auto& name : files) std::ofstream(dir / name.get<std::string>()) << "password: old_value\n";
    auto options = camo::Json{{"secrets", {{"files", files}, {"refresh_seconds", 60}}}};
    camo::DetectionPolicy policy{camo::default_patterns()};
    camo::configure_discovery(options, dir, policy);
    {
        camo::Masking initial(policy);
        BOOST_TEST(initial.contains_secret("old_value"));
    }
    for (const auto& name : files) {
        std::string big;
        for (int i = 0; i < 700; ++i) {
            big += "k" + std::to_string(i) + ": v" + name.get<std::string>() + "_" + std::to_string(i) +
                   std::string(1000, 'x') + "\n";
        }
        fs::resize_file(dir / name.get<std::string>(), 0);
        std::ofstream(dir / name.get<std::string>()) << big;
    }
    test_alloc_hook::arm(8 * 1024 * 1024, 9 * 1024 * 1024);
    struct Disarm { ~Disarm() { test_alloc_hook::disarm(); } } disarm;
    std::jthread refreshing([&] {
        camo::Masking refreshed(policy);
    });
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(900);
    while (!test_alloc_hook::entered.load()) {
        BOOST_REQUIRE(std::chrono::steady_clock::now() < deadline);
        std::this_thread::yield();
    }
    auto existing = std::async(std::launch::async, [&] {
        camo::Masking snapshot(policy);
        return snapshot.contains_secret("old_value");
    });
    const bool ready = existing.wait_for(std::chrono::milliseconds(500)) == std::future_status::ready;
    if (!ready) test_alloc_hook::release_allocation();
    const bool retained = existing.get();
    test_alloc_hook::release_allocation();
    refreshing.join();
    BOOST_CHECK(ready);
    BOOST_CHECK(retained);
}

BOOST_AUTO_TEST_CASE(secret_source_rejects_oversized_env_value) {
    std::string huge(1024 * 1024 + 1, 'x');
    setenv("CAMO_DISCOVERY_HUGE", huge.c_str(), 1);
    auto options = camo::Json::parse(R"({"secrets":{"env":["CAMO_DISCOVERY_HUGE"]}})");
    camo::DetectionPolicy policy{camo::default_patterns()};
    BOOST_CHECK_THROW(camo::configure_discovery(options, {}, policy), std::invalid_argument);
    unsetenv("CAMO_DISCOVERY_HUGE");
}

BOOST_AUTO_TEST_CASE(secret_source_truncates_at_distinct_secret_limit) {
    namespace fs = std::filesystem;
    auto dir = fs::temp_directory_path() / ("camo-source-limit-" + std::to_string(getpid()));
    BOOST_REQUIRE(fs::create_directory(dir));
    struct Cleanup { fs::path dir; ~Cleanup() { std::error_code ec; fs::remove_all(dir, ec); } } cleanup{dir};
    const auto file = dir / "secrets.env";
    auto write = [&](int count) {
        std::ofstream output(file);
        for (int i = 0; i < count; ++i)
            output << "K" << i << "=SEC" << std::to_string(100000 + i).substr(1) << "\n";
    };
    write(camo::limits::max_distinct_secrets);
    auto options = camo::Json{{"secrets", {{"files", {"secrets.env"}}, {"refresh_seconds", 0}}}};
    camo::DetectionPolicy policy{camo::default_patterns()};
    camo::configure_discovery(options, dir, policy);
    {
        camo::Masking initial(policy);
        BOOST_TEST(initial.contains_secret("SEC00000"));
    }
    write(camo::limits::max_distinct_secrets + 1);
    struct FileCloser { void operator()(FILE* file) const { if (file) std::fclose(file); } };
    std::unique_ptr<FILE, FileCloser> captured(std::tmpfile());
    BOOST_REQUIRE(captured);
    std::fflush(stderr);
    int saved = dup(STDERR_FILENO);
    BOOST_REQUIRE(saved >= 0);
    BOOST_REQUIRE(dup2(fileno(captured.get()), STDERR_FILENO) >= 0);
    camo::Masking grown(policy);
    std::fflush(stderr);
    const auto restored = dup2(saved, STDERR_FILENO);
    close(saved);
    BOOST_REQUIRE(restored >= 0);
    std::rewind(captured.get());
    char warning[256]{};
    const std::string message(warning, std::fread(warning, 1, sizeof warning, captured.get()));
    BOOST_TEST(grown.contains_secret("SEC00000"));
    BOOST_TEST(!grown.contains_secret("SEC04096"));
    BOOST_TEST(message.find("secret source truncated") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(secret_source_env_refresh_and_immediate_mode) {
    using namespace std::chrono_literals;
    setenv("CAMO_SOURCE_CACHE_ENV", "first_env_value", 1);
    {
        auto options = camo::Json::parse(R"({"secrets":{"env":["CAMO_SOURCE_CACHE_ENV"],"refresh_seconds":1}})");
        camo::DetectionPolicy policy{camo::default_patterns()};
        camo::configure_discovery(options, {}, policy);
        BOOST_TEST(camo::Masking(policy).contains_secret("first_env_value"));
        setenv("CAMO_SOURCE_CACHE_ENV", "second_env_value", 1);
        camo::Masking stale(policy);
        BOOST_TEST(stale.contains_secret("first_env_value"));
        BOOST_TEST(!stale.contains_secret("second_env_value"));
        std::this_thread::sleep_for(1100ms);
        camo::Masking refreshed(policy);
        BOOST_TEST(refreshed.contains_secret("second_env_value"));
        BOOST_TEST(!refreshed.contains_secret("first_env_value"));
    }
    setenv("CAMO_SOURCE_CACHE_ENV", "third_env_value", 1);
    {
        auto options = camo::Json::parse(R"({"secrets":{"env":["CAMO_SOURCE_CACHE_ENV"],"refresh_seconds":0}})");
        camo::DetectionPolicy policy{camo::default_patterns()};
        camo::configure_discovery(options, {}, policy);
        BOOST_TEST(camo::Masking(policy).contains_secret("third_env_value"));
        setenv("CAMO_SOURCE_CACHE_ENV", "fourth_env_value", 1);
        camo::Masking immediate(policy);
        BOOST_TEST(immediate.contains_secret("fourth_env_value"));
        BOOST_TEST(!immediate.contains_secret("third_env_value"));
    }
    unsetenv("CAMO_SOURCE_CACHE_ENV");
}

BOOST_AUTO_TEST_CASE(source_file_read_reaches_eof_without_reported_size) {
    int descriptors[2];
    BOOST_REQUIRE(pipe(descriptors) == 0);
    const std::string content = "namespace PipeScope { struct VisibleSymbol {}; }";
    BOOST_REQUIRE_EQUAL(write(descriptors[1], content.data(), content.size()),
                        static_cast<ssize_t>(content.size()));
    close(descriptors[1]);
    const auto path = "/dev/fd/" + std::to_string(descriptors[0]);
    auto rules = camo::extra_patterns({{"internal", {{"source", {{"files", camo::Json::array({path})}}}}}});
    close(descriptors[0]);
    camo::Masking masking(rules);
    BOOST_CHECK(!masking.mask("VisibleSymbol").contains("VisibleSymbol"));
}

BOOST_AUTO_TEST_CASE(source_macro_at_end_of_file) {
    using Json = camo::Json;
    char root[] = "/tmp/camo-source-eof-XXXXXX";
    BOOST_REQUIRE(mkdtemp(root));
    auto header = std::string(root) + "/macro.hpp";
    std::ofstream(header) << "#define TRAILING_MACRO";
    Json source{{"files", Json::array({header})}};
    auto rules = camo::extra_patterns({{"internal", {{"source", source}}}});
    camo::Masking m(rules);
    BOOST_CHECK(!m.mask("TRAILING_MACRO").contains("TRAILING_MACRO"));
    auto namespaced = std::string(root) + "/namespace.hpp";
    std::ofstream(namespaced) << "namespace Outer::TrailingScope";
    Json namespace_source{{"files", Json::array({namespaced})}};
    auto namespace_rules = camo::extra_patterns({{"internal", {{"source", namespace_source}}}});
    camo::Masking namespace_masking(namespace_rules);
    BOOST_CHECK(!namespace_masking.mask("Outer::TrailingScope").contains("TrailingScope"));
    std::filesystem::remove_all(root);
}

BOOST_AUTO_TEST_CASE(source_trailing_qualified_namespace_terminator) {
    using Json = camo::Json;
    char root[] = "/tmp/camo-source-trailing-scope-XXXXXX";
    BOOST_REQUIRE(mkdtemp(root));
    auto header = std::string(root) + "/trailing.hpp";
    std::ofstream(header) << "namespace Ignored::";
    Json source{{"files", Json::array({header})}, {"symbols", Json::array({"KnownSymbol"})}};
    auto rules = camo::extra_patterns({{"internal", {{"source", source}}}});
    camo::Masking masking(rules);
    BOOST_CHECK(!masking.mask("KnownSymbol").contains("KnownSymbol"));
    std::filesystem::remove_all(root);
}
