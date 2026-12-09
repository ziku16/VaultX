#include "storage/VaultFile.hpp"

#include <cstring>

#include "storage/FileIO.hpp"

namespace vaultx::storage {

namespace {

bool fail(StorageError value, StorageError& error) {
    error = value;
    return false;
}

}  // namespace

bool load_vault_file(const std::filesystem::path& path, LoadedVault& vault,
                     StorageError& error) {
    error = StorageError::None;

    SecureByteBuffer file;
    if (!read_whole_file(path, kMaxVaultFileBytes, file, error)) {
        return false;
    }
    if (file.size() < kVaultHeaderSize) {
        return fail(StorageError::TruncatedFile, error);
    }

    VaultHeader header;
    if (!decode_header(file.data(), file.size(), header, error)) {
        return false;
    }

    const std::uint64_t expected =
        static_cast<std::uint64_t>(kVaultHeaderSize) + header.ciphertext_length;
    if (static_cast<std::uint64_t>(file.size()) < expected) {
        return fail(StorageError::TruncatedFile, error);
    }
    if (static_cast<std::uint64_t>(file.size()) > expected) {
        return fail(StorageError::InvalidLength, error);
    }

    SecureByteBuffer ciphertext(static_cast<std::size_t>(header.ciphertext_length));
    if (!ciphertext.empty()) {
        std::memcpy(ciphertext.data(), file.data() + kVaultHeaderSize, ciphertext.size());
    }

    vault.header = header;
    vault.ciphertext = std::move(ciphertext);
    return true;
}

bool store_vault_file(const std::filesystem::path& path, const VaultHeader& header,
                      const std::uint8_t* ciphertext, std::size_t ciphertext_size,
                      StorageError& error, ReplaceDurability* durability) {
    error = StorageError::None;

    if (ciphertext_size < kTagBytes || ciphertext_size > kMaxCiphertextBytes) {
        return fail(StorageError::InvalidLength, error);
    }
    if (header.ciphertext_length != ciphertext_size || ciphertext == nullptr) {
        return fail(StorageError::InvalidLength, error);
    }

    const auto encoded = encode_header(header);
    SecureByteBuffer file(kVaultHeaderSize + ciphertext_size);
    std::memcpy(file.data(), encoded.data(), encoded.size());
    std::memcpy(file.data() + kVaultHeaderSize, ciphertext, ciphertext_size);

    return write_file_atomic(path, file.data(), file.size(), error, durability);
}

}  // namespace vaultx::storage
