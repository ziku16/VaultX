#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

#include "crypto/SecureMemory.hpp"
#include "storage/StorageError.hpp"

namespace vaultx::storage {

/// Versioned vault format constants (PRD section 6.2).
inline constexpr std::size_t kVaultHeaderSize = 88;
inline constexpr std::uint16_t kVaultFormatVersion = 2;
inline constexpr std::size_t kMagicSize = 8;
inline constexpr char kVaultMagic[kMagicSize] = {'V', 'A', 'U', 'L', 'T', 'X', '1', '0'};

/// Header field offsets. All multi-byte integers are little-endian.
inline constexpr std::size_t kOffsetMagic = 0x00;
inline constexpr std::size_t kOffsetFormatVersion = 0x08;
inline constexpr std::size_t kOffsetHeaderSize = 0x0A;
inline constexpr std::size_t kOffsetKdfAlgorithm = 0x0C;
inline constexpr std::size_t kOffsetKdfProfile = 0x0D;
inline constexpr std::size_t kOffsetReserved = 0x0E;
inline constexpr std::size_t kOffsetOpsLimit = 0x10;
inline constexpr std::size_t kOffsetMemLimit = 0x18;
inline constexpr std::size_t kOffsetSalt = 0x20;
inline constexpr std::size_t kOffsetNonce = 0x30;
inline constexpr std::size_t kOffsetCiphertextLength = 0x48;
inline constexpr std::size_t kOffsetRecordCount = 0x50;
inline constexpr std::size_t kOffsetPayloadFlags = 0x54;

inline constexpr std::size_t kSaltBytes = 16;
inline constexpr std::size_t kNonceBytes = 24;
inline constexpr std::size_t kTagBytes = 16;

/// One payload must fit in memory and in the file bounds below.
inline constexpr std::size_t kMaxPayloadBytes = 16u * 1024u * 1024u;
inline constexpr std::size_t kMaxCiphertextBytes = kMaxPayloadBytes + kTagBytes;
inline constexpr std::size_t kMaxVaultFileBytes = kVaultHeaderSize + kMaxCiphertextBytes;
inline constexpr std::uint32_t kMaxRecordCount = 1'000'000;

/// Payload version 1: version, reserved, then record/vertex/edge counts.
inline constexpr std::uint16_t kVaultPayloadVersion = 1;
inline constexpr std::size_t kVaultPayloadSize = 16;

/// Canonical 88-byte header. `ciphertext_length` includes the 16-byte tag.
/// The encoded header is the AEAD associated data for the payload.
struct VaultHeader {
    std::uint16_t format_version = kVaultFormatVersion;
    std::uint16_t header_size = static_cast<std::uint16_t>(kVaultHeaderSize);
    std::uint8_t kdf_algorithm = 1;  ///< crypto::kKdfAlgorithmArgon2id13
    std::uint8_t kdf_profile = 1;    ///< crypto::kKdfProfileInteractive
    std::uint64_t ops_limit = 0;
    std::uint64_t mem_limit = 0;
    std::array<std::uint8_t, kSaltBytes> salt{};
    std::array<std::uint8_t, kNonceBytes> nonce{};
    std::uint64_t ciphertext_length = 0;
    std::uint32_t record_count = 0;
    std::uint32_t payload_flags = 0;
};

/// Current payload contents. Record and graph bodies arrive in later phases;
/// this version carries the counts so the format stays explicit and bounded.
struct VaultPayload {
    std::uint16_t version = kVaultPayloadVersion;
    std::uint32_t record_count = 0;
    std::uint32_t vertex_count = 0;
    std::uint32_t edge_count = 0;
};

/// Serialize the header to exactly 88 bytes.
std::array<std::uint8_t, kVaultHeaderSize> encode_header(const VaultHeader& header);

/// Validate and parse an 88-byte header. Rejects bad magic, unsupported
/// versions, reserved fields, unsupported KDF identifiers, out-of-range cost
/// parameters and lengths above the format limits.
bool decode_header(const std::uint8_t* data, std::size_t size, VaultHeader& header,
                  StorageError& error);

/// Serialize the payload. Currently always 16 bytes.
bool serialize_payload(const VaultPayload& payload, SecureByteBuffer& out, StorageError& error);

/// Parse a payload. Rejects unsupported versions, invalid counts and trailing
/// bytes.
bool parse_payload(const std::uint8_t* data, std::size_t size, VaultPayload& payload,
                  StorageError& error);

/// True when the header record count matches the payload.
bool header_and_payload_agree(const VaultHeader& header, const VaultPayload& payload) noexcept;

}  // namespace vaultx::storage
