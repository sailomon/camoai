// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "core/pseudonyms.hpp"
#include "core/constants.hpp"

#include <cerrno>
#include <charconv>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fcntl.h>
#include <stdexcept>
#include <sys/stat.h>
#include <unistd.h>

#ifdef __APPLE__
#include <CommonCrypto/CommonHMAC.h>
#else
#include <openssl/hmac.h>
#endif

namespace camo {

PseudonymKey parse_pseudonym_key(std::string_view hex) {
    PseudonymKey key{};
    if (hex.size() != key.size() * 2) throw std::invalid_argument("Expected a 64-digit hex pseudonym key");
    for (auto& byte : key) {
        const auto end = hex.data() + 2;
        const auto result = std::from_chars(hex.data(), end, byte, 16);
        if (result.ec != std::errc{} || result.ptr != end) throw std::invalid_argument("Invalid hex pseudonym key");
        hex.remove_prefix(2);
    }
    return key;
}

namespace {

constexpr std::size_t max_key_file_bytes = 4096;

std::string hex_key(const PseudonymKey& key) {
    std::string text;
    text.reserve(key.size() * 2);
    for (const auto byte : key) {
        text.push_back(characters::lowercase_hex[byte >> 4]);
        text.push_back(characters::lowercase_hex[byte & 15]);
    }
    return text;
}

std::string_view trim_key_text(std::string_view text) {
    constexpr std::string_view whitespace = " \t\r\n";
    const auto first = text.find_first_not_of(whitespace);
    if (first == std::string_view::npos) return {};
    const auto last = text.find_last_not_of(whitespace);
    return text.substr(first, last - first + 1);
}

PseudonymKey random_key() {
    PseudonymKey key{};
    const int fd = ::open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        throw std::runtime_error("Cannot open /dev/urandom for pseudonym key: " + std::string(std::strerror(errno)));
    }
    std::size_t offset = 0;
    while (offset < key.size()) {
        const auto count = ::read(fd, key.data() + offset, key.size() - offset);
        if (count < 0) {
            if (errno == EINTR) continue;
            const auto error = errno;
            ::close(fd);
            throw std::runtime_error("Cannot read random bytes for pseudonym key: " + std::string(std::strerror(error)));
        }
        if (count == 0) {
            ::close(fd);
            throw std::runtime_error("Unexpected end of /dev/urandom");
        }
        offset += static_cast<std::size_t>(count);
    }
    ::close(fd);
    return key;
}

std::optional<std::string> read_key_file(const std::string& path) {
    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
        if (errno == ENOENT) return std::nullopt;
        throw std::runtime_error("Cannot open pseudonym key file " + path + ": " + std::string(std::strerror(errno)));
    }
    struct stat metadata {};
    if (::fstat(fd, &metadata) != 0) {
        const auto error = errno;
        ::close(fd);
        throw std::runtime_error("Cannot inspect pseudonym key file " + path + ": " + std::string(std::strerror(error)));
    }
    if (!S_ISREG(metadata.st_mode)) {
        ::close(fd);
        throw std::runtime_error("Pseudonym key file is not a regular file: " + path);
    }
    std::string text;
    char buffer[256];
    for (;;) {
        const auto count = ::read(fd, buffer, sizeof(buffer));
        if (count < 0) {
            if (errno == EINTR) continue;
            const auto error = errno;
            ::close(fd);
            throw std::runtime_error("Cannot read pseudonym key file " + path + ": " + std::string(std::strerror(error)));
        }
        if (count == 0) break;
        if (text.size() + static_cast<std::size_t>(count) > max_key_file_bytes) {
            ::close(fd);
            throw std::runtime_error("Pseudonym key file is too large: " + path);
        }
        text.append(buffer, static_cast<std::size_t>(count));
    }
    ::close(fd);
    return text;
}

bool create_key_file(const std::string& path, const std::string& text) {
    const std::filesystem::path target(path);
    auto parent = target.parent_path();
    if (parent.empty()) parent = ".";
    std::error_code error;
    if (!std::filesystem::exists(parent, error)) {
        error.clear();
        std::filesystem::create_directories(parent, error);
        if (error) {
            throw std::runtime_error("Cannot create pseudonym key directory " + parent.string() + ": " + error.message());
        }
        error.clear();
        std::filesystem::permissions(parent, std::filesystem::perms::owner_all,
                                     std::filesystem::perm_options::replace, error);
    } else if (error || !std::filesystem::is_directory(parent, error)) {
        throw std::runtime_error("Pseudonym key path parent is not a directory: " + parent.string());
    }
    std::string temporary;
    int fd = -1;
    for (int attempt = 0; attempt < 64 && fd < 0; ++attempt) {
        const auto suffix = random_key();
        temporary = path + ".tmp." + std::to_string(static_cast<long long>(::getpid())) + "." + hex_key(suffix).substr(0, 16);
        fd = ::open(temporary.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
        if (fd < 0 && errno != EEXIST) {
            throw std::runtime_error("Cannot create pseudonym key file " + path + ": " + std::string(std::strerror(errno)));
        }
    }
    if (fd < 0) throw std::runtime_error("Cannot create temporary pseudonym key file for " + path);
    const std::string content = text + "\n";
    std::size_t offset = 0;
    bool ok = true;
    std::string failure;
    while (offset < content.size()) {
        const auto count = ::write(fd, content.data() + offset, content.size() - offset);
        if (count < 0) {
            if (errno == EINTR) continue;
            failure = std::strerror(errno);
            ok = false;
            break;
        }
        offset += static_cast<std::size_t>(count);
    }
    if (ok && ::fsync(fd) != 0) {
        failure = std::strerror(errno);
        ok = false;
    }
    if (::close(fd) != 0 && ok) {
        failure = std::strerror(errno);
        ok = false;
    }
    if (!ok) {
        ::unlink(temporary.c_str());
        throw std::runtime_error("Cannot write pseudonym key file " + path + ": " + failure);
    }
    const int linked = ::link(temporary.c_str(), path.c_str());
    const auto link_error = errno;
    ::unlink(temporary.c_str());
    if (linked == 0) return true;
    if (link_error == EEXIST) return false;
    throw std::runtime_error("Cannot create pseudonym key file " + path + ": " + std::string(std::strerror(link_error)));
}

} // namespace

std::string default_pseudonym_key_path() {
    const char* state = std::getenv("XDG_STATE_HOME");
    if (state && state[0] == '/' && state[1] != '\0') {
        return (std::filesystem::path(state) / "camoai" / "pseudonym.key").string();
    }
    const char* home = std::getenv("HOME");
    if (home && home[0] == '/' && home[1] != '\0' && std::string_view(home) != "/nonexistent") {
        return (std::filesystem::path(home) / ".local" / "state" / "camoai" / "pseudonym.key").string();
    }
    return "/var/lib/camoai/pseudonym.key";
}

PseudonymKey load_pseudonym_key_file(const std::string& path, bool persist) {
    if (path.empty()) throw std::invalid_argument("Empty pseudonym key file path");
    for (int attempt = 0; attempt < 16; ++attempt) {
        if (auto text = read_key_file(path)) {
            try {
                return parse_pseudonym_key(trim_key_text(*text));
            } catch (const std::invalid_argument& error) {
                throw std::runtime_error("Invalid pseudonym key file " + path + ": " + error.what());
            }
        }
        const auto key = random_key();
        if (!persist) return key;
        if (create_key_file(path, hex_key(key))) return key;
    }
    throw std::runtime_error("Cannot read or create pseudonym key file " + path);
}

PseudonymKey keyed_digest(const PseudonymKey& key, std::string_view data) {
    std::array<unsigned char, 32> digest{};
#ifdef __APPLE__
    CCHmac(kCCHmacAlgSHA256, key.data(), key.size(), data.data(), data.size(), digest.data());
#else
    if (!HMAC(EVP_sha256(), key.data(), key.size(), reinterpret_cast<const unsigned char*>(data.data()),
              data.size(), digest.data(), nullptr)) throw std::runtime_error("HMAC failed");
#endif
    return digest;
}

std::string stable_token(const PseudonymKey& key, std::string_view scope, std::string_view value) {
    // Bump the domain version whenever the derivation format changes.
    std::string data = "CamoAI/v3/";
    data.append(std::to_string(scope.size()));
    data.push_back(':');
    data.append(scope);
    data.append(value);
    const auto digest = keyed_digest(key, data);
    static_assert(token::stable_hex_digits <= sizeof(digest) * 2);
    std::string result = token::prefix;
    for (std::size_t i = 0; i < token::stable_hex_digits / 2; ++i) {
        const auto byte = digest[i];
        result += characters::lowercase_hex[byte >> 4];
        result += characters::lowercase_hex[byte & 15];
    }
    return result + "_";
}

} // namespace camo
