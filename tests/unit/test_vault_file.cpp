#include <gtest/gtest.h>

#include <cstdint>
#include <cstring>
#include <vector>

#include "TestSupport.hpp"
#include "crypto/KeyDerivation.hpp"
#include "crypto/SodiumRuntime.hpp"
#include "storage/StorageError.hpp"
#include "storage/VaultFile.hpp"
#include "storage/VaultFormat.hpp"

namespace {

using vaultx::storage::LoadedVault;
using vaultx::storage::StorageError;
using vaultx::storage::VaultHeader;

VaultHeader make_header(std::uint64_t ciphertext_length, std::uint32_t record_count = 0) {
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
        header.nonce[i] = static_cast<std::uint8_t>(i + 50U);
    }
    header.ciphertext_length = ciphertext_length;
    header.record_count = record_count;
    return header;
}

class VaultFileTest : public ::testing::Test {
protected:
    static void SetUpTestSuite() {
        std::string error;
        ASSERT_TRUE(vaultx::crypto::initialize_sodium(error)) << error;
    }

    vxtest::TempDir temp_;
};

}  // namespace

TEST_F(VaultFileTest, StoreAndLoadRoundTrip) {
    const VaultHeader header = make_header(32);
    std::vector<std::uint8_t> ciphertext(32);
    for (std::size_t i = 0; i < ciphertext.size(); ++i) {
        ciphertext[i] = static_cast<std::uint8_t>(i * 3U);
    }

    StorageError error = StorageError::None;
    ASSERT_TRUE(vaultx::storage::store_vault_file(temp_.file("v.vlt"), header, ciphertext.data(),
                                                 ciphertext.size(), error))
        << vaultx::storage::storage_error_name(error);

    LoadedVault loaded;
    ASSERT_TRUE(vaultx::storage::load_vault_file(temp_.file("v.vlt"), loaded, error))
        << vaultx::storage::storage_error_name(error);
    EXPECT_EQ(loaded.header.ops_limit, header.ops_limit);
    EXPECT_EQ(loaded.header.mem_limit, header.mem_limit);
    EXPECT_EQ(loaded.header.salt, header.salt);
    EXPECT_EQ(loaded.header.nonce, header.nonce);
    EXPECT_EQ(loaded.header.ciphertext_length, header.ciphertext_length);
    ASSERT_EQ(loaded.ciphertext.size(), ciphertext.size());
    EXPECT_EQ(std::memcmp(loaded.ciphertext.data(), ciphertext.data(), ciphertext.size()), 0);
}

TEST_F(VaultFileTest, StoreRejectsMismatchedCiphertextLength) {
    const VaultHeader header = make_header(32);
    std::vector<std::uint8_t> ciphertext(16, 0xAA);

    StorageError error = StorageError::None;
    EXPECT_FALSE(vaultx::storage::store_vault_file(temp_.file("v.vlt"), header,
                                                   ciphertext.data(), ciphertext.size(), error));
    EXPECT_EQ(error, StorageError::InvalidLength);
    EXPECT_FALSE(std::filesystem::exists(temp_.file("v.vlt")));
}

TEST_F(VaultFileTest, StoreRejectsShortCiphertext) {
    const VaultHeader header = make_header(8);
    std::vector<std::uint8_t> ciphertext(8, 0xAA);

    StorageError error = StorageError::None;
    EXPECT_FALSE(vaultx::storage::store_vault_file(temp_.file("v.vlt"), header,
                                                   ciphertext.data(), ciphertext.size(), error));
    EXPECT_EQ(error, StorageError::InvalidLength);
}

TEST_F(VaultFileTest, LoadRejectsTruncatedFile) {
    const VaultHeader header = make_header(32);
    const auto encoded = vaultx::storage::encode_header(header);
    std::vector<std::uint8_t> raw(encoded.begin(), encoded.end());
    raw.resize(raw.size() + 16, 0x11);  // fewer ciphertext bytes than declared
    ASSERT_TRUE(vxtest::write_raw(temp_.file("v.vlt"), raw));

    LoadedVault loaded;
    StorageError error = StorageError::None;
    EXPECT_FALSE(vaultx::storage::load_vault_file(temp_.file("v.vlt"), loaded, error));
    EXPECT_EQ(error, StorageError::TruncatedFile);
}

TEST_F(VaultFileTest, LoadRejectsTrailingBytes) {
    const VaultHeader header = make_header(32);
    const auto encoded = vaultx::storage::encode_header(header);
    std::vector<std::uint8_t> raw(encoded.begin(), encoded.end());
    raw.resize(raw.size() + 33, 0x11);  // one byte more than declared
    ASSERT_TRUE(vxtest::write_raw(temp_.file("v.vlt"), raw));

    LoadedVault loaded;
    StorageError error = StorageError::None;
    EXPECT_FALSE(vaultx::storage::load_vault_file(temp_.file("v.vlt"), loaded, error));
    EXPECT_EQ(error, StorageError::InvalidLength);
}

TEST_F(VaultFileTest, LoadRejectsFileShorterThanHeader) {
    const std::vector<std::uint8_t> raw(40, 0x00);
    ASSERT_TRUE(vxtest::write_raw(temp_.file("v.vlt"), raw));

    LoadedVault loaded;
    StorageError error = StorageError::None;
    EXPECT_FALSE(vaultx::storage::load_vault_file(temp_.file("v.vlt"), loaded, error));
    EXPECT_EQ(error, StorageError::TruncatedFile);
}
