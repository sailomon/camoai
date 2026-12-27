// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "core/async_log.hpp"

#include <boost/test/unit_test.hpp>
#include <nlohmann/json.hpp>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

namespace {

using Json = nlohmann::json;

struct TempDir {
    std::filesystem::path path;
    TempDir() {
        static std::atomic<unsigned> counter{0};
        path = std::filesystem::temp_directory_path() /
               ("camoai_log_test_" + std::to_string(::getpid()) + "_" + std::to_string(++counter));
        std::filesystem::create_directories(path);
    }
    ~TempDir() {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
    }
};

void write_private_file(const std::string& path, std::string_view content) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out << content;
    out.close();
    ::chmod(path.c_str(), 0600);
}

std::string read_file(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

} // namespace

BOOST_AUTO_TEST_CASE(async_log_disabled_console_queue_and_errors) {
    {
        camo::ManagementSettings settings;
        camo::AsyncLog log(settings);
        BOOST_CHECK(!log.enabled());
        log.submit({{"id", 1}});
        log.submit({{"bad", std::string("\xff", 1)}});
        BOOST_CHECK_EQUAL(log.errors.load(), 0u);
        BOOST_CHECK_GE(log.dropped.load(), 1u);
    }

    {
        camo::ManagementSettings settings;
        settings.log_console = true;
        std::vector<std::string> lines;
        camo::AsyncLog log(settings, [&](std::string_view line) {
            lines.emplace_back(line);
            return true;
        });
        BOOST_CHECK(log.enabled());
        log.submit({{"id", 2}});
        log.close();
        BOOST_CHECK_EQUAL(lines.size(), 1u);
        BOOST_CHECK(!log.enabled());
        log.submit({{"id", 3}});
        BOOST_CHECK_EQUAL(log.dropped.load(), 1u);
        BOOST_CHECK_EQUAL(log.errors.load(), 0u);
    }

    {
        camo::ManagementSettings settings;
        settings.log_console = true;
        camo::AsyncLog log(settings, [](std::string_view) { return false; });
        log.submit({{"id", 4}});
        log.close();
        BOOST_CHECK_EQUAL(log.errors.load(), 1u);
    }

    {
        camo::ManagementSettings settings;
        settings.log_console = true;
        camo::AsyncLog log(settings, [](std::string_view) -> bool {
            throw std::runtime_error("sink failure");
        });
        log.submit({{"id", 5}});
        log.close();
        BOOST_CHECK_EQUAL(log.errors.load(), 1u);
    }

    {
        camo::ManagementSettings settings;
        settings.log_console = true;
        settings.log_queue = 1;
        std::mutex mutex;
        std::condition_variable cv;
        bool entered = false;
        bool release = false;
        camo::AsyncLog log(settings, [&](std::string_view) {
            std::unique_lock lock(mutex);
            entered = true;
            cv.notify_all();
            cv.wait(lock, [&] { return release; });
            return true;
        });
        log.submit({{"id", 6}});
        {
            std::unique_lock lock(mutex);
            cv.wait(lock, [&] { return entered; });
        }
        log.submit({{"id", 7}});
        log.submit({{"id", 8}});
        BOOST_CHECK_EQUAL(log.dropped.load(), 1u);
        {
            std::lock_guard lock(mutex);
            release = true;
        }
        cv.notify_all();
        log.close();
    }
}

BOOST_AUTO_TEST_CASE(async_log_file_append_rotation_and_recovery) {
    TempDir temp;
    {
        camo::ManagementSettings settings;
        settings.log_console = true;
        settings.log_file = (temp.path / "events").string();
        bool seen = false;
        camo::AsyncLog log(settings, [&](std::string_view) {
            seen = true;
            return true;
        });
        log.submit({{"id", 1}});
        log.close();
        BOOST_CHECK(seen);
        BOOST_CHECK(!read_file(settings.log_file).empty());
    }

    {
        camo::ManagementSettings settings;
        settings.log_file = (temp.path / "missing_dir" / "events").string();
        camo::AsyncLog log(settings);
        log.submit({{"id", 1}});
        log.close();
        BOOST_CHECK_EQUAL(log.errors.load(), 1u);
    }

    {
        camo::ManagementSettings settings;
        settings.log_console = true;
        settings.log_file = (temp.path / "big").string();
        settings.log_bytes = 1024;
        camo::AsyncLog log(settings, [](std::string_view) { return true; });
        log.submit({{"id", 1}, {"padding", std::string(2048, 'x')}});
        log.close();
        BOOST_CHECK_EQUAL(log.errors.load(), 1u);
        BOOST_CHECK(!std::filesystem::exists(settings.log_file));
    }

    {
        camo::ManagementSettings settings;
        settings.log_file = (temp.path / "truncate").string();
        settings.log_bytes = 1024;
        settings.log_retention = 0;
        write_private_file(settings.log_file, std::string(1020, 'x'));
        camo::AsyncLog log(settings);
        log.submit({{"id", 7}});
        log.close();
        BOOST_CHECK_EQUAL(log.errors.load(), 0u);
        const auto content = read_file(settings.log_file);
        BOOST_CHECK(content.starts_with("{\"id\":7}"));
        BOOST_CHECK_LT(content.size(), 1024u);
    }

    {
        camo::ManagementSettings settings;
        settings.log_file = (temp.path / "bad_mode").string();
        settings.log_bytes = 1024;
        write_private_file(settings.log_file, "existing");
        ::chmod(settings.log_file.c_str(), 0644);
        camo::AsyncLog log(settings);
        log.submit({{"id", 1}});
        log.close();
        BOOST_CHECK_EQUAL(log.errors.load(), 1u);
    }

    {
        const auto path = (temp.path / "recover_new").string();
        write_private_file(path + ".rotating", "old");
        camo::ManagementSettings settings;
        settings.log_file = path;
        settings.log_bytes = 1024;
        settings.log_retention = 2;
        camo::AsyncLog log(settings);
        log.submit({{"id", 1}});
        log.close();
        BOOST_CHECK_EQUAL(log.errors.load(), 0u);
        BOOST_CHECK_EQUAL(read_file(path + ".2"), "old");
        BOOST_CHECK(read_file(path).starts_with("{\"id\":1}"));
    }

    {
        const auto path = (temp.path / "recover_gap").string();
        write_private_file(path, "active");
        write_private_file(path + ".1", "one");
        write_private_file(path + ".3", "three");
        write_private_file(path + ".rotating", "backup");
        write_private_file(path + ".rotating.failed", "failed");
        camo::ManagementSettings settings;
        settings.log_file = path;
        settings.log_bytes = 1024;
        settings.log_retention = 3;
        camo::AsyncLog log(settings);
        log.submit({{"id", 2}});
        log.close();
        BOOST_CHECK_EQUAL(log.errors.load(), 0u);
        BOOST_CHECK_EQUAL(read_file(path + ".1"), "active");
        BOOST_CHECK_EQUAL(read_file(path + ".2"), "one");
        BOOST_CHECK_EQUAL(read_file(path + ".3"), "three");
        BOOST_CHECK(!std::filesystem::exists(path + ".rotating"));
        BOOST_CHECK(!std::filesystem::exists(path + ".rotating.failed"));
        BOOST_CHECK(read_file(path).starts_with("{\"id\":2}"));
    }

    {
        const auto path = (temp.path / "recover_multi").string();
        write_private_file(path + ".3", "three");
        write_private_file(path + ".rotating", "backup");
        camo::ManagementSettings settings;
        settings.log_file = path;
        settings.log_bytes = 1024;
        settings.log_retention = 3;
        camo::AsyncLog log(settings);
        log.submit({{"id", 3}});
        log.close();
        BOOST_CHECK_EQUAL(log.errors.load(), 0u);
        BOOST_CHECK(!std::filesystem::exists(path + ".rotating"));
        BOOST_CHECK(read_file(path).starts_with("{\"id\":3}"));
    }

    {
        camo::ManagementSettings settings;
        settings.log_file = (temp.path / "rotate").string();
        settings.log_bytes = 1024;
        settings.log_retention = 2;
        write_private_file(settings.log_file, std::string(1000, 'a'));
        write_private_file(settings.log_file + ".1", "older");
        camo::AsyncLog log(settings);
        log.submit({{"id", 4}, {"padding", std::string(120, 'b')}});
        log.close();
        BOOST_CHECK_EQUAL(log.errors.load(), 0u);
        BOOST_CHECK_EQUAL(read_file(settings.log_file + ".2"), "older");
        BOOST_CHECK(read_file(settings.log_file + ".1").starts_with(std::string(1000, 'a')));
        BOOST_CHECK(read_file(settings.log_file).starts_with("{\"id\":4"));
    }
}
