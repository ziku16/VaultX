#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <cstring>
#include <vector>

#include "crypto/KeyDerivation.hpp"
#include "crypto/SecureMemory.hpp"
#include "crypto/SodiumRuntime.hpp"
#include "storage/VaultFormat.hpp"

namespace {

using vaultx::SecureByteBuffer;
using vaultx::storage::StorageError;
using vaultx::storage::VaultHeader;
using vaultx::storage::VaultPayload;

VaultHeader make_header() {
    const auto spec = vaultx::crypto::kdf_profile_spec(vaultx::crypto::kKdfProfileInteractive);
    VaultHeader header;
    header.kdf_algorithm = vaultx::crypto::kKdfAlgorithmArgon2id13;
    header.kdf_profile = spec->profile;
    header.ops_limit = spec->ops_limit;
    header.mem_limit = spec->mem_limit;
    for (std::size_t i = 0; i < header.salt.size(); ++i) {
        header.salt[i] = static_cast<std::uint8_t>(i + 1U);
    }
    for (std::size_t i = 0; i < header.nonce.size(); ++i) {
        header.nonce[i] = static_cast<std::uint8_t>(i + 100U);
    }
    header.ciphertext_length = 32;
    header.record_count = 0;
    header.payload_flags = 0;
    return header;
}

class VaultFormatTest : public ::testing::Test {
protected:
    static void SetUpTestSuite() {
        std::string error;
        ASSERT_TRUE(vaultx::crypto::initialize_sodium(error)) << error;
    }
};

}  // namespace

TEST_F(VaultFormatTest, HeaderRoundTrip) {
    const VaultHeader original = make_header();
    const auto encoded = vaultx::storage::encode_header(original);
    ASSERT_EQ(encoded.size(), vaultx::storage::kVaultHeaderSize);

    VaultHeader decoded;
    StorageError error = StorageError::None;
    ASSERT_TRUE(vaultx::storage::decode_header(encoded.data(), encoded.size(), decoded, error))
        << vaultx::storage::storage_error_name(error);

    EXPECT_EQ(decoded.format_version, vaultx::storage::kVaultFormatVersion);
    EXPECT_EQ(decoded.header_size, vaultx::storage::kVaultHeaderSize);
    EXPECT_EQ(decoded.kdf_algorithm, original.kdf_algorithm);
    EXPECT_EQ(decoded.kdf_profile, original.kdf_profile);
    EXPECT_EQ(decoded.ops_limit, original.ops_limit);
    EXPECT_EQ(decoded.mem_limit, original.mem_limit);
    EXPECT_EQ(decoded.salt, original.salt);
    EXPECT_EQ(decoded.nonce, original.nonce);
    EXPECT_EQ(decoded.ciphertext_length, original.ciphertext_length);
    EXPECT_EQ(decoded.record_count, original.record_count);
    EXPECT_EQ(decoded.payload_flags, original.payload_flags);
}

TEST_F(VaultFormatTest, HeaderLayoutMatchesThePrdOffsets) {
    const auto encoded = vaultx::storage::encode_header(make_header());

    EXPECT_EQ(std::memcmp(encoded.data(), "VAULTX10", 8), 0);
    EXPECT_EQ(encoded[0x08], 2);
    EXPECT_EQ(encoded[0x09], 0);
    EXPECT_EQ(encoded[0x0A], 88);
    EXPECT_EQ(encoded[0x0B], 0);
    EXPECT_EQ(encoded[0x0C], 1);
    EXPECT_EQ(encoded[0x0D], 1);
    EXPECT_EQ(encoded[0x0E], 0);
    EXPECT_EQ(encoded[0x0F], 0);
    EXPECT_EQ(encoded[0x10], 2);      // interactive ops limit, little-endian
    EXPECT_EQ(encoded[0x17], 0);
    EXPECT_EQ(encoded[0x18], 0);      // 64 MiB memory limit, little-endian
    EXPECT_EQ(encoded[0x1B], 4);
    EXPECT_EQ(encoded[0x20], 1);      // salt starts at 0x20
    EXPECT_EQ(encoded[0x2F], 16);
    EXPECT_EQ(encoded[0x30], 100);    // nonce starts at 0x30
    EXPECT_EQ(encoded[0x47], 123);
    EXPECT_EQ(encoded[0x48], 32);     // ciphertext length at 0x48
    EXPECT_EQ(encoded[0x50], 0);      // record count at 0x50
    EXPECT_EQ(encoded[0x54], 0);      // payload flags at 0x54
    EXPECT_EQ(encoded[0x57], 0);
}

TEST_F(VaultFormatTest, BadMagicIsRejected) {
    auto encoded = vaultx::storage::encode_header(make_header());
    encoded[0] = 'X';
    VaultHeader header;
    StorageError error = StorageError::None;
    EXPECT_FALSE(vaultx::storage::decode_header(encoded.data(), encoded.size(), header, error));
    EXPECT_EQ(error, StorageError::BadMagic);
}

TEST_F(VaultFormatTest, UnsupportedVersionIsRejected) {
    auto encoded = vaultx::storage::encode_header(make_header());
    encoded[0x08] = 3;
    VaultHeader header;
    StorageError error = StorageError::None;
    EXPECT_FALSE(vaultx::storage::decode_header(encoded.data(), encoded.size(), header, error));
    EXPECT_EQ(error, StorageError::UnsupportedVersion);
}

TEST_F(VaultFormatTest, WrongHeaderSizeIsRejected) {
    auto encoded = vaultx::storage::encode_header(make_header());
    encoded[0x0A] = 80;
    VaultHeader header;
    StorageError error = StorageError::None;
    EXPECT_FALSE(vaultx::storage::decode_header(encoded.data(), encoded.size(), header, error));
    EXPECT_EQ(error, StorageError::InvalidHeader);
}

TEST_F(VaultFormatTest, ReservedFieldsMustBeZero) {
    VaultHeader header;
    StorageError error = StorageError::None;

    auto encoded = vaultx::storage::encode_header(make_header());
    encoded[0x0E] = 1;
    EXPECT_FALSE(vaultx::storage::decode_header(encoded.data(), encoded.size(), header, error));
    EXPECT_EQ(error, StorageError::InvalidHeader);

    encoded = vaultx::storage::encode_header(make_header());
    encoded[0x54] = 1;
    EXPECT_FALSE(vaultx::storage::decode_header(encoded.data(), encoded.size(), header, error));
    EXPECT_EQ(error, StorageError::InvalidHeader);
}

TEST_F(VaultFormatTest, UnsupportedKdfIsRejected) {
    VaultHeader header;
    StorageError error = StorageError::None;

    auto encoded = vaultx::storage::encode_header(make_header());
    encoded[0x0C] = 9;
    EXPECT_FALSE(vaultx::storage::decode_header(encoded.data(), encoded.size(), header, error));
    EXPECT_EQ(error, StorageError::UnsupportedKdf);

    encoded = vaultx::storage::encode_header(make_header());
    encoded[0x0D] = 3;
    EXPECT_FALSE(vaultx::storage::decode_header(encoded.data(), encoded.size(), header, error));
    EXPECT_EQ(error, StorageError::UnsupportedKdf);
}

TEST_F(VaultFormatTest, CostValuesMustMatchTheNamedProfile) {
    VaultHeader header;
    StorageError error = StorageError::None;

    // Interactive profile with one extra ops unit.
    auto encoded = vaultx::storage::encode_header(make_header());
    encoded[0x10] = 3;
    EXPECT_FALSE(vaultx::storage::decode_header(encoded.data(), encoded.size(), header, error));
    EXPECT_EQ(error, StorageError::UnsupportedKdf);

    // Moderate profile id with interactive costs.
    encoded = vaultx::storage::encode_header(make_header());
    encoded[0x0D] = 2;
    EXPECT_FALSE(vaultx::storage::decode_header(encoded.data(), encoded.size(), header, error));
    EXPECT_EQ(error, StorageError::UnsupportedKdf);

    // One byte more memory than the approved interactive value.
    encoded = vaultx::storage::encode_header(make_header());
    encoded[0x18] = 1;
    EXPECT_FALSE(vaultx::storage::decode_header(encoded.data(), encoded.size(), header, error));
    EXPECT_EQ(error, StorageError::UnsupportedKdf);
}

TEST_F(VaultFormatTest, OutOfRangeCostParametersAreRejected) {
    VaultHeader header;
    StorageError error = StorageError::None;

    auto encoded = vaultx::storage::encode_header(make_header());
    encoded[0x10] = 0;
    encoded[0x11] = 0;
    encoded[0x12] = 0;
    encoded[0x13] = 0;
    encoded[0x14] = 0;
    encoded[0x15] = 0;
    encoded[0x16] = 0;
    encoded[0x17] = 0;
    EXPECT_FALSE(vaultx::storage::decode_header(encoded.data(), encoded.size(), header, error));
    EXPECT_EQ(error, StorageError::UnsupportedKdf);

    // Memory limit of 1024 bytes is below the format minimum.
    encoded = vaultx::storage::encode_header(make_header());
    encoded[0x18] = 0;
    encoded[0x19] = 4;
    encoded[0x1A] = 0;
    encoded[0x1B] = 0;
    encoded[0x1C] = 0;
    encoded[0x1D] = 0;
    encoded[0x1E] = 0;
    encoded[0x1F] = 0;
    EXPECT_FALSE(vaultx::storage::decode_header(encoded.data(), encoded.size(), header, error));
    EXPECT_EQ(error, StorageError::UnsupportedKdf);
}

TEST_F(VaultFormatTest, InvalidCiphertextLengthIsRejected) {
    VaultHeader header;
    StorageError error = StorageError::None;

    auto encoded = vaultx::storage::encode_header(make_header());
    encoded[0x48] = 15;  // shorter than the tag
    EXPECT_FALSE(vaultx::storage::decode_header(encoded.data(), encoded.size(), header, error));
    EXPECT_EQ(error, StorageError::InvalidLength);

    encoded = vaultx::storage::encode_header(make_header());
    // Ciphertext larger than the format maximum (32 MiB).
    encoded[0x48] = 0x00;
    encoded[0x49] = 0x00;
    encoded[0x4A] = 0x00;
    encoded[0x4B] = 0x02;
    EXPECT_FALSE(vaultx::storage::decode_header(encoded.data(), encoded.size(), header, error));
    EXPECT_EQ(error, StorageError::InvalidLength);
}

TEST_F(VaultFormatTest, TruncatedHeaderIsRejected) {
    const auto encoded = vaultx::storage::encode_header(make_header());
    VaultHeader header;
    StorageError error = StorageError::None;
    EXPECT_FALSE(vaultx::storage::decode_header(encoded.data(), encoded.size() - 1, header, error));
    EXPECT_EQ(error, StorageError::TruncatedFile);

    EXPECT_FALSE(vaultx::storage::decode_header(nullptr, 0, header, error));
    EXPECT_EQ(error, StorageError::TruncatedFile);
}

TEST_F(VaultFormatTest, PayloadRoundTrip) {
    VaultPayload payload;
    SecureByteBuffer buffer;
    StorageError error = StorageError::None;
    ASSERT_TRUE(vaultx::storage::serialize_payload(payload, buffer, error));
    EXPECT_EQ(buffer.size(), vaultx::storage::kVaultPayloadSize);

    VaultPayload parsed;
    ASSERT_TRUE(vaultx::storage::parse_payload(buffer.data(), buffer.size(), parsed, error));
    EXPECT_EQ(parsed.version, vaultx::storage::kVaultPayloadVersion);
    EXPECT_EQ(parsed.record_count, 0u);
    EXPECT_EQ(parsed.vertex_count, 0u);
    EXPECT_EQ(parsed.edge_count, 0u);
}

TEST_F(VaultFormatTest, PayloadRejections) {
    VaultPayload payload;
    SecureByteBuffer buffer;
    StorageError error = StorageError::None;
    ASSERT_TRUE(vaultx::storage::serialize_payload(payload, buffer, error));

    std::vector<std::uint8_t> bytes(buffer.data(), buffer.data() + buffer.size());
    VaultPayload parsed;

    auto variant = bytes;
    variant[0] = 2;  // unsupported payload version
    EXPECT_FALSE(vaultx::storage::parse_payload(variant.data(), variant.size(), parsed, error));
    EXPECT_EQ(error, StorageError::UnsupportedVersion);

    variant = bytes;
    variant[2] = 1;  // reserved byte
    EXPECT_FALSE(vaultx::storage::parse_payload(variant.data(), variant.size(), parsed, error));
    EXPECT_EQ(error, StorageError::InvalidPayload);

    variant = bytes;
    variant[4] = 1;  // record body not supported in this build
    EXPECT_FALSE(vaultx::storage::parse_payload(variant.data(), variant.size(), parsed, error));
    EXPECT_EQ(error, StorageError::InvalidPayload);

    variant = bytes;
    variant.push_back(0);
    EXPECT_FALSE(vaultx::storage::parse_payload(variant.data(), variant.size(), parsed, error));
    EXPECT_EQ(error, StorageError::InvalidPayload);

    EXPECT_FALSE(vaultx::storage::parse_payload(bytes.data(), bytes.size() - 1, parsed, error));
    EXPECT_EQ(error, StorageError::InvalidPayload);

    EXPECT_FALSE(vaultx::storage::parse_payload(nullptr, 0, parsed, error));
    EXPECT_EQ(error, StorageError::InvalidPayload);
}

TEST_F(VaultFormatTest, SerializeRejectsUnknownPayloadVersion) {
    VaultPayload payload;
    payload.version = 7;
    SecureByteBuffer buffer;
    StorageError error = StorageError::None;
    EXPECT_FALSE(vaultx::storage::serialize_payload(payload, buffer, error));
    EXPECT_EQ(error, StorageError::UnsupportedVersion);
}

TEST_F(VaultFormatTest, HeaderAndPayloadAgree) {
    VaultHeader header = make_header();
    VaultPayload payload;

    header.record_count = 0;
    payload.record_count = 0;
    EXPECT_TRUE(vaultx::storage::header_and_payload_agree(header, payload));

    payload.record_count = 1;
    EXPECT_FALSE(vaultx::storage::header_and_payload_agree(header, payload));
}
