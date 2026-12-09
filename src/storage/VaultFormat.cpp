#include "storage/VaultFormat.hpp"

#include <cstring>

#include "crypto/KeyDerivation.hpp"

namespace vaultx::storage {

namespace {

std::uint16_t read_u16(const std::uint8_t* data) noexcept {
    return static_cast<std::uint16_t>(static_cast<std::uint16_t>(data[0]) |
                                      (static_cast<std::uint16_t>(data[1]) << 8));
}

std::uint32_t read_u32(const std::uint8_t* data) noexcept {
    return static_cast<std::uint32_t>(data[0]) | (static_cast<std::uint32_t>(data[1]) << 8) |
           (static_cast<std::uint32_t>(data[2]) << 16) |
           (static_cast<std::uint32_t>(data[3]) << 24);
}

std::uint64_t read_u64(const std::uint8_t* data) noexcept {
    std::uint64_t value = 0;
    for (std::size_t i = 0; i < 8; ++i) {
        value |= static_cast<std::uint64_t>(data[i]) << (8 * i);
    }
    return value;
}

void write_u16(std::uint8_t* data, std::uint16_t value) noexcept {
    data[0] = static_cast<std::uint8_t>(value & 0xFFU);
    data[1] = static_cast<std::uint8_t>((value >> 8) & 0xFFU);
}

void write_u32(std::uint8_t* data, std::uint32_t value) noexcept {
    data[0] = static_cast<std::uint8_t>(value & 0xFFU);
    data[1] = static_cast<std::uint8_t>((value >> 8) & 0xFFU);
    data[2] = static_cast<std::uint8_t>((value >> 16) & 0xFFU);
    data[3] = static_cast<std::uint8_t>((value >> 24) & 0xFFU);
}

void write_u64(std::uint8_t* data, std::uint64_t value) noexcept {
    for (std::size_t i = 0; i < 8; ++i) {
        data[i] = static_cast<std::uint8_t>((value >> (8 * i)) & 0xFFU);
    }
}

bool fail(StorageError value, StorageError& error) {
    error = value;
    return false;
}

crypto::KdfParameters kdf_parameters_from_header(const VaultHeader& header) {
    crypto::KdfParameters parameters;
    parameters.algorithm = header.kdf_algorithm;
    parameters.profile = header.kdf_profile;
    parameters.ops_limit = header.ops_limit;
    parameters.mem_limit = header.mem_limit;
    parameters.salt = header.salt;
    return parameters;
}

}  // namespace

std::string_view storage_error_name(StorageError error) noexcept {
    switch (error) {
        case StorageError::None:
            return "none";
        case StorageError::NotFound:
            return "file not found";
        case StorageError::AccessDenied:
            return "access denied";
        case StorageError::ReadFailed:
            return "read failed";
        case StorageError::WriteFailed:
            return "write failed";
        case StorageError::ReplaceFailed:
            return "atomic replace failed";
        case StorageError::FileTooLarge:
            return "file too large";
        case StorageError::TruncatedFile:
            return "file truncated";
        case StorageError::BadMagic:
            return "bad vault magic";
        case StorageError::UnsupportedVersion:
            return "unsupported format version";
        case StorageError::UnsupportedKdf:
            return "unsupported KDF parameters";
        case StorageError::InvalidHeader:
            return "invalid header";
        case StorageError::InvalidLength:
            return "invalid length field";
        case StorageError::InvalidPayload:
            return "invalid payload";
    }
    return "unknown storage error";
}

std::array<std::uint8_t, kVaultHeaderSize> encode_header(const VaultHeader& header) {
    std::array<std::uint8_t, kVaultHeaderSize> bytes{};

    std::memcpy(bytes.data() + kOffsetMagic, kVaultMagic, kMagicSize);
    write_u16(bytes.data() + kOffsetFormatVersion, header.format_version);
    write_u16(bytes.data() + kOffsetHeaderSize, header.header_size);
    bytes[kOffsetKdfAlgorithm] = header.kdf_algorithm;
    bytes[kOffsetKdfProfile] = header.kdf_profile;
    write_u16(bytes.data() + kOffsetReserved, 0);
    write_u64(bytes.data() + kOffsetOpsLimit, header.ops_limit);
    write_u64(bytes.data() + kOffsetMemLimit, header.mem_limit);
    std::memcpy(bytes.data() + kOffsetSalt, header.salt.data(), header.salt.size());
    std::memcpy(bytes.data() + kOffsetNonce, header.nonce.data(), header.nonce.size());
    write_u64(bytes.data() + kOffsetCiphertextLength, header.ciphertext_length);
    write_u32(bytes.data() + kOffsetRecordCount, header.record_count);
    write_u32(bytes.data() + kOffsetPayloadFlags, header.payload_flags);
    return bytes;
}

bool decode_header(const std::uint8_t* data, std::size_t size, VaultHeader& header,
                   StorageError& error) {
    error = StorageError::None;

    if (data == nullptr || size < kVaultHeaderSize) {
        return fail(StorageError::TruncatedFile, error);
    }
    if (std::memcmp(data + kOffsetMagic, kVaultMagic, kMagicSize) != 0) {
        return fail(StorageError::BadMagic, error);
    }

    VaultHeader parsed;
    parsed.format_version = read_u16(data + kOffsetFormatVersion);
    parsed.header_size = read_u16(data + kOffsetHeaderSize);
    parsed.kdf_algorithm = data[kOffsetKdfAlgorithm];
    parsed.kdf_profile = data[kOffsetKdfProfile];
    parsed.ops_limit = read_u64(data + kOffsetOpsLimit);
    parsed.mem_limit = read_u64(data + kOffsetMemLimit);
    std::memcpy(parsed.salt.data(), data + kOffsetSalt, parsed.salt.size());
    std::memcpy(parsed.nonce.data(), data + kOffsetNonce, parsed.nonce.size());
    parsed.ciphertext_length = read_u64(data + kOffsetCiphertextLength);
    parsed.record_count = read_u32(data + kOffsetRecordCount);
    parsed.payload_flags = read_u32(data + kOffsetPayloadFlags);

    if (parsed.format_version != kVaultFormatVersion) {
        return fail(StorageError::UnsupportedVersion, error);
    }
    if (parsed.header_size != kVaultHeaderSize) {
        return fail(StorageError::InvalidHeader, error);
    }
    if (read_u16(data + kOffsetReserved) != 0 || parsed.payload_flags != 0) {
        return fail(StorageError::InvalidHeader, error);
    }
    if (!crypto::valid_kdf_parameters(kdf_parameters_from_header(parsed))) {
        return fail(StorageError::UnsupportedKdf, error);
    }
    if (parsed.ciphertext_length < kTagBytes ||
        parsed.ciphertext_length > kMaxCiphertextBytes) {
        return fail(StorageError::InvalidLength, error);
    }
    if (parsed.record_count > kMaxRecordCount) {
        return fail(StorageError::InvalidHeader, error);
    }

    header = parsed;
    return true;
}

bool serialize_payload(const VaultPayload& payload, SecureByteBuffer& out, StorageError& error) {
    error = StorageError::None;
    if (payload.version != kVaultPayloadVersion) {
        return fail(StorageError::UnsupportedVersion, error);
    }
    if (payload.record_count > kMaxRecordCount) {
        return fail(StorageError::InvalidPayload, error);
    }

    SecureByteBuffer buffer(kVaultPayloadSize);
    std::uint8_t* bytes = buffer.data();
    write_u16(bytes, payload.version);
    write_u16(bytes + 2, 0);
    write_u32(bytes + 4, payload.record_count);
    write_u32(bytes + 8, payload.vertex_count);
    write_u32(bytes + 12, payload.edge_count);

    out = std::move(buffer);
    return true;
}

bool parse_payload(const std::uint8_t* data, std::size_t size, VaultPayload& payload,
                   StorageError& error) {
    error = StorageError::None;

    if (data == nullptr || size < kVaultPayloadSize) {
        return fail(StorageError::InvalidPayload, error);
    }
    // Version 1 has a fixed body; trailing bytes mean a different format.
    if (size != kVaultPayloadSize) {
        return fail(StorageError::InvalidPayload, error);
    }
    if (read_u16(data + 2) != 0) {
        return fail(StorageError::InvalidPayload, error);
    }

    VaultPayload parsed;
    parsed.version = read_u16(data);
    parsed.record_count = read_u32(data + 4);
    parsed.vertex_count = read_u32(data + 8);
    parsed.edge_count = read_u32(data + 12);

    if (parsed.version != kVaultPayloadVersion) {
        return fail(StorageError::UnsupportedVersion, error);
    }
    // This build cannot represent record or graph bodies yet.
    if (parsed.record_count != 0 || parsed.vertex_count != 0 || parsed.edge_count != 0) {
        return fail(StorageError::InvalidPayload, error);
    }
    if (parsed.record_count > kMaxRecordCount) {
        return fail(StorageError::InvalidPayload, error);
    }

    payload = parsed;
    return true;
}

bool header_and_payload_agree(const VaultHeader& header, const VaultPayload& payload) noexcept {
    return header.record_count == payload.record_count;
}

}  // namespace vaultx::storage
