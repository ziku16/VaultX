#include "storage/FileIO.hpp"

#include <sodium.h>

#include <cerrno>
#include <fstream>
#include <string>
#include <system_error>

#include "crypto/SodiumRuntime.hpp"

#if !defined(_WIN32)
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace vaultx::storage {

namespace {

std::string random_suffix() {
    std::uint8_t bytes[8];
    randombytes_buf(bytes, sizeof(bytes));
    char hex[17];
    sodium_bin2hex(hex, sizeof(hex), bytes, sizeof(bytes));
    return std::string(hex);
}

bool fail(StorageError value, StorageError& error) {
    error = value;
    return false;
}

#if defined(_WIN32)

bool write_bytes(const std::filesystem::path& path, const std::uint8_t* data, std::size_t size) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) {
        return false;
    }
    if (size > 0) {
        out.write(reinterpret_cast<const char*>(data), static_cast<std::streamsize>(size));
    }
    out.flush();
    const bool ok = static_cast<bool>(out);
    out.close();
    return ok;
}

#else

bool sync_descriptor(int descriptor) {
    while (::fsync(descriptor) != 0) {
        if (errno != EINTR) {
            return false;
        }
    }
    return true;
}

bool write_bytes(const std::filesystem::path& path, const std::uint8_t* data, std::size_t size) {
    const std::string name = path.string();
    const int descriptor =
        ::open(name.c_str(), O_WRONLY | O_CREAT | O_EXCL, S_IRUSR | S_IWUSR);
    if (descriptor < 0) {
        return false;
    }

    bool ok = true;
    std::size_t offset = 0;
    while (offset < size) {
        const ssize_t written = ::write(descriptor, data + offset, size - offset);
        if (written < 0) {
            if (errno == EINTR) {
                continue;  // interrupted system call: retry the same bytes
            }
            ok = false;
            break;
        }
        if (written == 0) {
            ok = false;
            break;
        }
        offset += static_cast<std::size_t>(written);
    }
    if (ok) {
        ok = sync_descriptor(descriptor);
    }
    if (::close(descriptor) != 0) {
        ok = false;
    }
    if (!ok) {
        ::unlink(name.c_str());
    }
    return ok;
}

bool sync_directory(const std::filesystem::path& directory) {
    const std::string name = directory.string();
    const int descriptor = ::open(name.c_str(), O_RDONLY
#if defined(O_DIRECTORY)
                                                    | O_DIRECTORY
#endif
    );
    if (descriptor < 0) {
        return false;
    }
    const bool ok = sync_descriptor(descriptor);
    ::close(descriptor);
    return ok;
}

#endif

}  // namespace

bool file_exists(const std::filesystem::path& path) noexcept {
    if (path.empty()) {
        return false;
    }
    std::error_code ec;
    return std::filesystem::is_regular_file(path, ec);
}

bool read_whole_file(const std::filesystem::path& path, std::size_t max_bytes,
                     SecureByteBuffer& out, StorageError& error) {
    error = StorageError::None;

    if (path.empty() || !file_exists(path)) {
        return fail(StorageError::NotFound, error);
    }

    std::error_code ec;
    const std::uintmax_t file_size = std::filesystem::file_size(path, ec);
    if (ec) {
        return fail(StorageError::ReadFailed, error);
    }
    if (file_size > static_cast<std::uintmax_t>(max_bytes)) {
        return fail(StorageError::FileTooLarge, error);
    }

    SecureByteBuffer buffer(static_cast<std::size_t>(file_size));
    if (file_size > 0) {
        std::ifstream input(path, std::ios::binary);
        if (!input) {
            return fail(StorageError::ReadFailed, error);
        }
        input.read(reinterpret_cast<char*>(buffer.data()),
                   static_cast<std::streamsize>(buffer.size()));
        if (!input || input.gcount() != static_cast<std::streamsize>(buffer.size())) {
            return fail(StorageError::ReadFailed, error);
        }
    }

    out = std::move(buffer);
    return true;
}

bool write_file_atomic(const std::filesystem::path& path, const std::uint8_t* data,
                       std::size_t size, StorageError& error,
                       ReplaceDurability* durability) {
    error = StorageError::None;

    std::string init_error;
    if (!crypto::initialize_sodium(init_error)) {
        return fail(StorageError::WriteFailed, error);
    }

    if (path.empty() || (size > 0 && data == nullptr)) {
        return fail(StorageError::WriteFailed, error);
    }

    const std::filesystem::path parent =
        path.has_parent_path() ? path.parent_path() : std::filesystem::path(".");
    std::error_code ec;
    if (!std::filesystem::is_directory(parent, ec)) {
        return fail(StorageError::WriteFailed, error);
    }

    std::filesystem::path temporary = path;
    temporary += ".tmp-" + random_suffix();

    if (!write_bytes(temporary, data, size)) {
        std::filesystem::remove(temporary, ec);
        return fail(StorageError::WriteFailed, error);
    }

    std::filesystem::rename(temporary, path, ec);
#if defined(_WIN32)
    if (ec) {
        // Windows rename does not replace an existing target.
        std::error_code ignored;
        std::filesystem::remove(path, ignored);
        ec.clear();
        std::filesystem::rename(temporary, path, ec);
    }
#endif
    if (ec) {
        std::error_code ignored;
        std::filesystem::remove(temporary, ignored);
        return fail(StorageError::ReplaceFailed, error);
    }

#if !defined(_WIN32)
    // The rename has already succeeded: the new file is authoritative. Report
    // whether it is also known to be durable instead of claiming the old file
    // is still intact.
    const bool directory_synced = sync_directory(parent);
    if (durability != nullptr) {
        *durability = directory_synced ? ReplaceDurability::Synced
                                       : ReplaceDurability::DirectorySyncFailed;
    }
#else
    if (durability != nullptr) {
        *durability = ReplaceDurability::NotVerified;
    }
#endif
    return true;
}

}  // namespace vaultx::storage
