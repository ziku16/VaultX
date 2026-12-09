#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace vaultx {

/// Stable random credential identifier (PRD section 3.2).
/// A fixed 16-byte value avoids allocated string keys and hashes cheaply.
inline constexpr std::size_t kRecordIdBytes = 16;
using RecordID = std::array<std::uint8_t, kRecordIdBytes>;

/// Lower-case hex form, 32 characters. Used only for storage and display.
std::string record_id_to_hex(const RecordID& id);

/// Parse exactly 32 hex characters, case-insensitive.
/// Returns nullopt for a wrong length or a non-hex character.
std::optional<RecordID> record_id_from_hex(std::string_view text);

/// True when every byte is zero (an unassigned ID).
bool is_null_record_id(const RecordID& id) noexcept;

/// Generate a random non-null 16-byte ID with libsodium's CSPRNG.
/// Requires an initialized libsodium runtime.
RecordID generate_record_id();

}  // namespace vaultx
