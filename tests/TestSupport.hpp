#pragma once

#include <sodium.h>

#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <string>
#include <system_error>
#include <vector>

namespace vxtest {

/// Unique temporary directory that is removed when the object goes away.
class TempDir {
public:
    TempDir() {
        if (sodium_init() < 0) {
            // Fall back to a fixed name; tests still work.
        }
        std::uint8_t bytes[8] = {};
        randombytes_buf(bytes, sizeof(bytes));
        char hex[17] = {};
        sodium_bin2hex(hex, sizeof(hex), bytes, sizeof(bytes));

        path_ = std::filesystem::temp_directory_path() / (std::string("vaultx-test-") + hex);
        std::filesystem::create_directories(path_);
    }

    ~TempDir() {
        std::error_code ec;
        std::filesystem::remove_all(path_, ec);
    }

    TempDir(const TempDir&) = delete;
    TempDir& operator=(const TempDir&) = delete;

    const std::filesystem::path& path() const noexcept { return path_; }

    std::filesystem::path file(const std::string& name) const { return path_ / name; }

private:
    std::filesystem::path path_;
};

/// Temporarily change a directory's permissions and restore them on scope exit.
class ScopedDirectoryMode {
public:
    ScopedDirectoryMode(const std::filesystem::path& path, std::filesystem::perms mode)
        : path_(path) {
        std::error_code ec;
        original_ = std::filesystem::status(path_, ec).permissions();
        std::filesystem::permissions(path_, mode, std::filesystem::perm_options::replace, ec);
    }

    ~ScopedDirectoryMode() {
        std::error_code ec;
        std::filesystem::permissions(path_, original_, std::filesystem::perm_options::replace, ec);
    }

    ScopedDirectoryMode(const ScopedDirectoryMode&) = delete;
    ScopedDirectoryMode& operator=(const ScopedDirectoryMode&) = delete;

private:
    std::filesystem::path path_;
    std::filesystem::perms original_ = std::filesystem::perms::unknown;
};

/// Raw bytes of a file, for format and plaintext-leak checks.
inline std::vector<std::uint8_t> read_raw(const std::filesystem::path& path) {
    std::ifstream input(path, std::ios::binary);
    return std::vector<std::uint8_t>(std::istreambuf_iterator<char>(input),
                                     std::istreambuf_iterator<char>());
}

inline bool write_raw(const std::filesystem::path& path, const std::vector<std::uint8_t>& bytes) {
    std::ofstream output(path, std::ios::binary | std::ios::trunc);
    if (!output) {
        return false;
    }
    output.write(reinterpret_cast<const char*>(bytes.data()),
                 static_cast<std::streamsize>(bytes.size()));
    return static_cast<bool>(output);
}

inline bool contains_text(const std::vector<std::uint8_t>& bytes, const std::string& text) {
    if (text.empty() || text.size() > bytes.size()) {
        return false;
    }
    const auto begin = reinterpret_cast<const char*>(bytes.data());
    return std::search(begin, begin + bytes.size(), text.begin(), text.end()) !=
           begin + bytes.size();
}

}  // namespace vxtest
