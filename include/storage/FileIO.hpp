#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>

#include "crypto/SecureMemory.hpp"
#include "storage/StorageError.hpp"

namespace vaultx::storage {

/// Result of the durability step that follows a successful replace.
/// A successful replace already makes the new file the authoritative state;
/// these values only describe whether the rename is known to be on stable
/// storage.
enum class ReplaceDurability : std::uint8_t {
    NotReported,        ///< caller's initial value; nothing was written
    Synced,             ///< file and directory synced (Linux/POSIX path)
    DirectorySyncFailed,///< rename succeeded, directory sync failed or is unsupported
    NotVerified,        ///< platform path without directory synchronization (Windows)
};

bool file_exists(const std::filesystem::path& path) noexcept;

/// Read a whole file into a zeroing buffer. Rejects files larger than
/// `max_bytes` before allocation and reports truncation or read errors.
bool read_whole_file(const std::filesystem::path& path, std::size_t max_bytes,
                     SecureByteBuffer& out, StorageError& error);

/// Write `size` bytes to a same-directory temporary file with mode 0600, sync
/// it, then replace `path` atomically. On failure before the replace the target
/// file is left unchanged and the temporary file is removed.
///
/// `durability` is written only when the replace succeeded; on any failure it
/// keeps its previous value, so `NotReported` means "no result". If directory
/// syncing fails after the rename, the function still returns true because the
/// new file is already in place; the caller must not treat that as "old file
/// intact".
bool write_file_atomic(const std::filesystem::path& path, const std::uint8_t* data,
                       std::size_t size, StorageError& error,
                       ReplaceDurability* durability = nullptr);

}  // namespace vaultx::storage
