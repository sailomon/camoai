// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <boost/test/unit_test.hpp>
#include "core/json.hpp"

#include <cerrno>
#include <poll.h>
#include <sys/socket.h>
#include <condition_variable>
#include <mutex>
#include <thread>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <vector>
#include <filesystem>
#include <fstream>
#include <spawn.h>
#include <string>
#include <sys/wait.h>
#include <unistd.h>

namespace test {

template<class Listener> auto accept(Listener& listener) {
    pollfd pending{listener.native_handle(),POLLIN,0};
    BOOST_REQUIRE_MESSAGE(::poll(&pending,1,30000) > 0 && (pending.revents & POLLIN), "Mock accept timed out");
    return listener.accept();
}

// A socket timeout alone does not bound a composed Beast read with a partial frame.
class ReadDeadline {
    std::mutex mutex;
    std::condition_variable cv;
    bool done = false;
    std::jthread timer;
public:
    explicit ReadDeadline(int fd) : timer([this,fd] {
        std::unique_lock lock(mutex);
        if (!cv.wait_for(lock,std::chrono::seconds(120),[&]{return done;})) ::shutdown(fd,SHUT_RD);
    }) {}
    ~ReadDeadline() {
        std::lock_guard lock(mutex);
        done = true;
        cv.notify_one();
    }
};

class ProxyProcess {
    std::string path_ = "/tmp/camoai-test-XXXXXX";
    std::string state_ = "/tmp/camoai-state-XXXXXX";
    pid_t pid_ = -1;
    int output_ = -1;
    int errors_ = -1;

public:
    ProxyProcess() {
        const int file = mkstemp(path_.data());
        BOOST_REQUIRE(file >= 0);
        close(file);
        BOOST_REQUIRE(mkdtemp(state_.data()) != nullptr);
    }

    ProxyProcess(const ProxyProcess&) = delete;
    ProxyProcess& operator=(const ProxyProcess&) = delete;

    ~ProxyProcess() {
        if (pid_ > 0) {
            kill(pid_, SIGTERM);
            while (waitpid(pid_, nullptr, 0) < 0 && errno == EINTR) {}
        }
        if (output_ >= 0) close(output_);
        if (errors_ >= 0) close(errors_);
        std::remove(path_.c_str());
        std::error_code error;
        std::filesystem::remove_all(state_, error);
    }

    void launch(const camo::Json& config, const std::string& root = {}) {
        std::ofstream file(path_);
        file << config;
        file.close();
        BOOST_REQUIRE(file.good());

        auto& suite = boost::unit_test::framework::master_test_suite();
        BOOST_REQUIRE_MESSAGE(suite.argc == 1 || suite.argc == 2, "Expected optional -- /path/to/camoai");
        std::string executable = suite.argc == 2 ? suite.argv[1] : CAMO_TEST_PROXY;
        char* args[] = {executable.data(), nullptr};
        std::vector<std::string> variables = {
            "CAMOAI_PORT=0", "CAMOAI_ADMIN_KEY=admin-key", std::string("CAMOAI_CONFIG=") + path_,
            std::string("XDG_STATE_HOME=") + state_,
            "CAMOAI_UPSTREAM=" + root + "/v1/",
            "TEST_PSEUDONYM_KEY=" + std::string(64, 'a'),
            "FIRST_KEY=synthetic-upstream-key", "SECOND_KEY=second-key",
            "CAMOAI_INSTALL_KEY=install-key", "CAMOAI_INSTALL_PREVIOUS_KEY=previous-key",
            "CAMOAI_INSTALL_ROTATED_KEY=rotated-key", "CAMOAI_INSTALL_OTHER_KEY=other-key",
            "CAMOAI_INSTALL_LIMITED_KEY=limited-key", "CAMOAI_INSTALL_BUSY_KEY=busy-key",
            config.contains("providers") ? "CAMOAI_API_KEY=ignored-key" :
                                           "CAMOAI_API_KEY=synthetic-upstream-key"
        };
        std::vector<char*> environment;
        if (const char* profile = std::getenv("LLVM_PROFILE_FILE")) {
            variables.push_back(std::string("LLVM_PROFILE_FILE=") + profile);
        }
        for (auto& variable : variables) environment.push_back(variable.data());
        environment.push_back(nullptr);

        int descriptors[2];
        BOOST_REQUIRE_EQUAL(pipe(descriptors), 0);
        output_ = descriptors[0];
        int error_descriptors[2];
        BOOST_REQUIRE_EQUAL(pipe(error_descriptors), 0);
        errors_ = error_descriptors[0];
        posix_spawn_file_actions_t actions;
        BOOST_REQUIRE_EQUAL(posix_spawn_file_actions_init(&actions), 0);
        posix_spawn_file_actions_adddup2(&actions, descriptors[1], STDOUT_FILENO);
        posix_spawn_file_actions_addclose(&actions, descriptors[1]);
        posix_spawn_file_actions_addclose(&actions, output_);
        posix_spawn_file_actions_adddup2(&actions, error_descriptors[1], STDERR_FILENO);
        posix_spawn_file_actions_addclose(&actions, error_descriptors[1]);
        posix_spawn_file_actions_addclose(&actions, errors_);
        pid_t child;
        const int result = posix_spawn(&child, args[0], &actions, nullptr, args, environment.data());
        posix_spawn_file_actions_destroy(&actions);
        close(descriptors[1]);
        close(error_descriptors[1]);
        BOOST_REQUIRE_EQUAL(result, 0);
        pid_ = child;
    }

    void reload(const camo::Json& config) {
        std::ofstream file(path_);
        file << config;
        file.close();
        BOOST_REQUIRE(file.good());
        BOOST_REQUIRE_EQUAL(kill(pid_, SIGHUP), 0);
    }

    std::string read_stderr(std::chrono::milliseconds timeout = std::chrono::seconds(5),
                            std::chrono::milliseconds quiet = std::chrono::milliseconds(100)) {
        std::string message;
        if (errors_ < 0) return message;
        auto wait = timeout;
        for (;;) {
            pollfd pending{errors_, POLLIN, 0};
            const int ready = ::poll(&pending, 1, static_cast<int>(wait.count()));
            if (ready <= 0) break;
            char buffer[4096];
            const ssize_t count = read(errors_, buffer, sizeof buffer);
            if (count > 0) {
                message.append(buffer, static_cast<std::size_t>(count));
                wait = quiet;
                continue;
            }
            if (count == 0) {
                close(errors_);
                errors_ = -1;
            }
            break;
        }
        return message;
    }

    void expect_failure(const std::string& expected = {}) {
        int status = 0;
        BOOST_REQUIRE_EQUAL(waitpid(pid_, &status, 0), pid_);
        pid_ = -1;
        BOOST_REQUIRE(WIFEXITED(status));
        BOOST_CHECK_EQUAL(WEXITSTATUS(status), 1);
        const std::string message = read_stderr();
        BOOST_REQUIRE_MESSAGE(!message.empty(), "Expected error output from failed process");
        BOOST_CHECK_MESSAGE(message.contains("CamoAI: "), message);
        if (!expected.empty()) {
            BOOST_CHECK_MESSAGE(message.contains(expected),
                                "Expected '" << expected << "' in error output: " << message);
        }
    }

    void terminate_cleanly() {
        BOOST_REQUIRE(pid_ > 0);
        BOOST_REQUIRE_EQUAL(kill(pid_, SIGTERM), 0);
        int status = 0;
        for (int attempt = 0; attempt < 6000; ++attempt) {
            if (waitpid(pid_, &status, WNOHANG) == pid_) {
                pid_ = -1;
                BOOST_REQUIRE(WIFEXITED(status));
                BOOST_CHECK_EQUAL(WEXITSTATUS(status), 0);
                return;
            }
            usleep(20000);
        }
        kill(pid_, SIGKILL);
        BOOST_FAIL("Graceful shutdown timed out");
    }

    long resident_kb() const {
        BOOST_REQUIRE(pid_ > 0);
        const auto command = "ps -o rss= -p " + std::to_string(pid_);
        FILE* pipe = popen(command.c_str(), "r");
        BOOST_REQUIRE(pipe);
        char line[64]{};
        const bool read = std::fgets(line, sizeof line, pipe) != nullptr;
        const int closed = pclose(pipe);
        BOOST_REQUIRE(read);
        BOOST_REQUIRE_EQUAL(closed, 0);
        return std::strtol(line, nullptr, 10);
    }

    unsigned short port() const {
        std::string line;
        char byte;
        pollfd pipe{output_,POLLIN,0};
        while (::poll(&pipe,1,60000) > 0 && read(output_, &byte, 1) == 1 && byte != '\n') line += byte;
        BOOST_REQUIRE_MESSAGE(line.starts_with("CamoAI listening on http://127.0.0.1:"), line);
        return static_cast<unsigned short>(std::stoul(line.substr(line.rfind(':') + 1)));
    }
};

} // namespace test
