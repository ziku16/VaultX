#pragma once

#include <cstdint>
#include <string_view>

namespace vaultx::storage {

/// Failure class for file and format operations. Names are generic and never
/// contain plaintext, passwords or key material (PRD section 4.2).
enum class StorageError : std::uint8_t {
    None = 0,
    NotFound,
    AccessDenied,
    ReadFailed,
    WriteFailed,
    ReplaceFailed,
    FileTooLarge,
    TruncatedFile,
    BadMagic,
    UnsupportedVersion,
    UnsupportedKdf,
    InvalidHeader,
    InvalidLength,
    InvalidPayload,
};

std::string_view storage_error_name(StorageError error) noexcept;

}  // namespace vaultx::storage
