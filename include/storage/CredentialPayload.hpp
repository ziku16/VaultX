#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

#include "crypto/SecureMemory.hpp"
#include "models/CredentialRecord.hpp"
#include "storage/StorageError.hpp"

namespace vaultx::storage {

/// Inner payload version. Distinct from the outer vault format version
/// (`kVaultFormatVersion`, currently 2), which describes the header layout.
inline constexpr std::uint16_t kVaultPayloadVersionV2 = 2;

/// Result of parsing a decrypted payload.
/// Version 1 has no records; version 2 carries them. A v1 vault is upgraded to
/// v2 on the next successful save.
struct ParsedPayload {
    std::uint16_t version = 0;
    std::vector<CredentialRecord> records;
};

/// Serialize payload v2 from borrowed record pointers (for example a projected
/// state that includes one pending change). Records are validated first.
/// Layout: u16 version, u16 reserved, u32 record_count, records,
/// u32 vertex_count, u32 edge_count. All integers are little-endian.
bool serialize_payload_v2(const std::vector<const CredentialRecord*>& records,
                          SecureByteBuffer& out, StorageError& error);

/// Parse an authenticated payload of version 1 or 2.
/// Rejects unknown versions, bad counts, duplicate IDs, invalid fields,
/// unsupported graph content and trailing bytes.
bool parse_payload_any(const std::uint8_t* data, std::size_t size, ParsedPayload& out,
                       StorageError& error);

}  // namespace vaultx::storage
