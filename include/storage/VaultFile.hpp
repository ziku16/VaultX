#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>

#include "crypto/SecureMemory.hpp"
#include "storage/FileIO.hpp"
#include "storage/StorageError.hpp"
#include "storage/VaultFormat.hpp"

namespace vaultx::storage {

/// Raw vault content as read from disk: validated header plus ciphertext.
struct LoadedVault {
    VaultHeader header;
    SecureByteBuffer ciphertext;
};

/// Read and validate the file: exact size match, header bounds, ciphertext
/// length. No decryption happens here.
bool load_vault_file(const std::filesystem::path& path, LoadedVault& vault,
                     StorageError& error);

/// Encode the header, append `ciphertext` and replace the target atomically.
/// `header.ciphertext_length` must equal `ciphertext_size`.
/// `durability`, when given, is written only after a successful replace.
bool store_vault_file(const std::filesystem::path& path, const VaultHeader& header,
                      const std::uint8_t* ciphertext, std::size_t ciphertext_size,
                      StorageError& error, ReplaceDurability* durability = nullptr);

}  // namespace vaultx::storage
