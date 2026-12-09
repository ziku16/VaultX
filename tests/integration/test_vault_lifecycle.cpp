#include <gtest/gtest.h>

#include <cstdint>
#include <cstring>
#include <filesystem>
#include <string>
#include <vector>

#include "TestSupport.hpp"
#include "app/VaultManager.hpp"
#include "crypto/Cipher.hpp"
#include "crypto/SodiumRuntime.hpp"
#include "storage/VaultFormat.hpp"

namespace {

using vaultx::SecureText;
using vaultx::app::VaultError;
using vaultx::app::VaultManager;

class VaultLifecycleTest : public ::testing::Test {
protected:
    static void SetUpTestSuite() {
        std::string error;
        ASSERT_TRUE(vaultx::crypto::initialize_sodium(error)) << error;
    }

    std::filesystem::path vault_path() const { return temp_.file("vault.vlt"); }

    vxtest::TempDir temp_;
    const SecureText password_{"test master password 1234"};
};

}  // namespace

TEST_F(VaultLifecycleTest, CreateProducesAnUnlockedEmptyVault) {
    VaultManager vault;
    VaultError error = VaultError::None;

    ASSERT_TRUE(vault.create(vault_path(), password_, error))
        << vaultx::app::vault_error_name(error);

    EXPECT_TRUE(vault.is_unlocked());
    EXPECT_TRUE(std::filesystem::exists(vault_path()));
    EXPECT_EQ(vault.header().format_version, vaultx::storage::kVaultFormatVersion);
    EXPECT_EQ(vault.header().kdf_algorithm, 1);
    EXPECT_EQ(vault.header().kdf_profile, 1);
    EXPECT_EQ(vault.header().ciphertext_length,
              vaultx::storage::kVaultPayloadSize + vaultx::storage::kTagBytes);
    EXPECT_EQ(std::filesystem::file_size(vault_path()),
              vaultx::storage::kVaultHeaderSize + vaultx::storage::kVaultPayloadSize +
                  vaultx::storage::kTagBytes);
    EXPECT_EQ(vault.record_count(), 0u);
    EXPECT_EQ(vault.path(), vault_path());
}

TEST_F(VaultLifecycleTest, VaultFileHoldsNoPlaintextPassword) {
    VaultManager vault;
    VaultError error = VaultError::None;
    ASSERT_TRUE(vault.create(vault_path(), password_, error));

    const std::vector<std::uint8_t> raw = vxtest::read_raw(vault_path());
    ASSERT_GT(raw.size(), vaultx::storage::kVaultHeaderSize);
    EXPECT_EQ(std::memcmp(raw.data(), "VAULTX10", 8), 0);

    // The master password must never appear in the file.
    EXPECT_FALSE(vxtest::contains_text(raw, "test master password 1234"));
    // Nor may the format appear as readable text beyond the header magic.
    EXPECT_FALSE(vxtest::contains_text(raw, "master"));
}

TEST_F(VaultLifecycleTest, LockClearsSessionAndBlocksSave) {
    VaultManager vault;
    VaultError error = VaultError::None;
    ASSERT_TRUE(vault.create(vault_path(), password_, error));

    vault.lock();
    EXPECT_FALSE(vault.is_unlocked());
    EXPECT_TRUE(vault.path().empty());
    EXPECT_EQ(vault.header().ops_limit, 0u);
    EXPECT_EQ(vault.record_count(), 0u);

    EXPECT_FALSE(vault.save(error));
    EXPECT_EQ(error, VaultError::Locked);
}

TEST_F(VaultLifecycleTest, UnlockWithCorrectPassword) {
    VaultManager vault;
    VaultError error = VaultError::None;
    ASSERT_TRUE(vault.create(vault_path(), password_, error));
    const auto salt = vault.header().salt;
    vault.lock();

    ASSERT_TRUE(vault.unlock(vault_path(), password_, error))
        << vaultx::app::vault_error_name(error);
    EXPECT_TRUE(vault.is_unlocked());
    EXPECT_EQ(vault.header().salt, salt);
    EXPECT_EQ(vault.record_count(), 0u);
}

TEST_F(VaultLifecycleTest, WrongPasswordFailsAndStaysLocked) {
    VaultManager vault;
    VaultError error = VaultError::None;
    ASSERT_TRUE(vault.create(vault_path(), password_, error));
    vault.lock();

    const SecureText wrong("wrong master password 1234");
    EXPECT_FALSE(vault.unlock(vault_path(), wrong, error));
    EXPECT_EQ(error, VaultError::AuthenticationFailed);
    EXPECT_FALSE(vault.is_unlocked());
    EXPECT_TRUE(vault.path().empty());

    // A failed unlock must not leave partial state; a later correct unlock works.
    EXPECT_TRUE(vault.unlock(vault_path(), password_, error));
    EXPECT_TRUE(vault.is_unlocked());
}

TEST_F(VaultLifecycleTest, SaveUsesFreshNonceAndKeepsVaultReadable) {
    VaultManager vault;
    VaultError error = VaultError::None;
    ASSERT_TRUE(vault.create(vault_path(), password_, error));

    const auto previous_nonce = vault.header().nonce;
    ASSERT_TRUE(vault.save(error)) << vaultx::app::vault_error_name(error);
    EXPECT_FALSE(vaultx::crypto::nonces_equal(previous_nonce, vault.header().nonce));
    EXPECT_TRUE(vault.is_unlocked());

    const auto saved_nonce = vault.header().nonce;
    vault.lock();
    ASSERT_TRUE(vault.unlock(vault_path(), password_, error));
    EXPECT_EQ(vault.header().nonce, saved_nonce);
}

TEST_F(VaultLifecycleTest, SaveWithoutCreateFails) {
    VaultManager vault;
    VaultError error = VaultError::None;
    EXPECT_FALSE(vault.save(error));
    EXPECT_EQ(error, VaultError::Locked);
}

TEST_F(VaultLifecycleTest, CreateOverExistingVaultFails) {
    VaultManager vault;
    VaultError error = VaultError::None;
    ASSERT_TRUE(vault.create(vault_path(), password_, error));

    VaultManager second;
    EXPECT_FALSE(second.create(vault_path(), password_, error));
    EXPECT_EQ(error, VaultError::VaultExists);
    EXPECT_FALSE(second.is_unlocked());

    vault.lock();
    EXPECT_TRUE(second.unlock(vault_path(), password_, error));
}

TEST_F(VaultLifecycleTest, MissingVaultIsReported) {
    VaultManager vault;
    VaultError error = VaultError::None;
    EXPECT_FALSE(vault.unlock(temp_.file("absent.vlt"), password_, error));
    EXPECT_EQ(error, VaultError::VaultMissing);
    EXPECT_FALSE(vault.is_unlocked());
}

TEST_F(VaultLifecycleTest, EmptyMasterPasswordIsRejectedOnCreate) {
    VaultManager vault;
    VaultError error = VaultError::None;
    const SecureText empty;
    EXPECT_FALSE(vault.create(vault_path(), empty, error));
    EXPECT_EQ(error, VaultError::KdfFailure);
    EXPECT_FALSE(std::filesystem::exists(vault_path()));
}

TEST_F(VaultLifecycleTest, TamperedCiphertextFailsAuthentication) {
    VaultManager vault;
    VaultError error = VaultError::None;
    ASSERT_TRUE(vault.create(vault_path(), password_, error));
    vault.lock();

    std::vector<std::uint8_t> raw = vxtest::read_raw(vault_path());
    raw.back() ^= 0x01U;
    ASSERT_TRUE(vxtest::write_raw(vault_path(), raw));

    EXPECT_FALSE(vault.unlock(vault_path(), password_, error));
    EXPECT_EQ(error, VaultError::AuthenticationFailed);
    EXPECT_FALSE(vault.is_unlocked());
}

TEST_F(VaultLifecycleTest, TamperedAuthenticationTagFails) {
    VaultManager vault;
    VaultError error = VaultError::None;
    ASSERT_TRUE(vault.create(vault_path(), password_, error));
    vault.lock();

    std::vector<std::uint8_t> raw = vxtest::read_raw(vault_path());
    const std::size_t tag_index = raw.size() - 1;
    raw[tag_index] ^= 0x80U;
    ASSERT_TRUE(vxtest::write_raw(vault_path(), raw));

    EXPECT_FALSE(vault.unlock(vault_path(), password_, error));
    EXPECT_EQ(error, VaultError::AuthenticationFailed);
}

TEST_F(VaultLifecycleTest, TamperedHeaderSaltFailsAuthentication) {
    VaultManager vault;
    VaultError error = VaultError::None;
    ASSERT_TRUE(vault.create(vault_path(), password_, error));
    vault.lock();

    std::vector<std::uint8_t> raw = vxtest::read_raw(vault_path());
    raw[vaultx::storage::kOffsetSalt] ^= 0x01U;
    ASSERT_TRUE(vxtest::write_raw(vault_path(), raw));

    EXPECT_FALSE(vault.unlock(vault_path(), password_, error));
    EXPECT_EQ(error, VaultError::AuthenticationFailed);
    EXPECT_FALSE(vault.is_unlocked());
}

TEST_F(VaultLifecycleTest, TamperedRecordCountFailsAuthentication) {
    VaultManager vault;
    VaultError error = VaultError::None;
    ASSERT_TRUE(vault.create(vault_path(), password_, error));
    vault.lock();

    std::vector<std::uint8_t> raw = vxtest::read_raw(vault_path());
    raw[vaultx::storage::kOffsetRecordCount] = 1;  // authenticated header field
    ASSERT_TRUE(vxtest::write_raw(vault_path(), raw));

    EXPECT_FALSE(vault.unlock(vault_path(), password_, error));
    EXPECT_EQ(error, VaultError::AuthenticationFailed);
}

TEST_F(VaultLifecycleTest, TruncatedFileFailsSafely) {
    VaultManager vault;
    VaultError error = VaultError::None;
    ASSERT_TRUE(vault.create(vault_path(), password_, error));
    vault.lock();

    const std::vector<std::uint8_t> raw = vxtest::read_raw(vault_path());

    std::vector<std::uint8_t> header_only(raw.begin(),
                                          raw.begin() + static_cast<std::ptrdiff_t>(50));
    ASSERT_TRUE(vxtest::write_raw(vault_path(), header_only));
    EXPECT_FALSE(vault.unlock(vault_path(), password_, error));
    EXPECT_EQ(error, VaultError::MalformedVault);

    std::vector<std::uint8_t> short_ciphertext(raw.begin(),
                                               raw.end() - static_cast<std::ptrdiff_t>(1));
    ASSERT_TRUE(vxtest::write_raw(vault_path(), short_ciphertext));
    EXPECT_FALSE(vault.unlock(vault_path(), password_, error));
    EXPECT_EQ(error, VaultError::MalformedVault);
    EXPECT_FALSE(vault.is_unlocked());
}

TEST_F(VaultLifecycleTest, UnsupportedFormatVersionIsRejected) {
    VaultManager vault;
    VaultError error = VaultError::None;
    ASSERT_TRUE(vault.create(vault_path(), password_, error));
    vault.lock();

    std::vector<std::uint8_t> raw = vxtest::read_raw(vault_path());
    raw[vaultx::storage::kOffsetFormatVersion] = 3;
    ASSERT_TRUE(vxtest::write_raw(vault_path(), raw));

    EXPECT_FALSE(vault.unlock(vault_path(), password_, error));
    EXPECT_EQ(error, VaultError::UnsupportedFormat);
}

TEST_F(VaultLifecycleTest, BadMagicIsRejected) {
    VaultManager vault;
    VaultError error = VaultError::None;
    ASSERT_TRUE(vault.create(vault_path(), password_, error));
    vault.lock();

    std::vector<std::uint8_t> raw = vxtest::read_raw(vault_path());
    raw[0] = 'X';
    ASSERT_TRUE(vxtest::write_raw(vault_path(), raw));

    EXPECT_FALSE(vault.unlock(vault_path(), password_, error));
    EXPECT_EQ(error, VaultError::MalformedVault);
}

TEST_F(VaultLifecycleTest, SaveFailureKeepsSessionUnlocked) {
    VaultManager vault;
    VaultError error = VaultError::None;
    ASSERT_TRUE(vault.create(vault_path(), password_, error));

    std::error_code ec;
    std::filesystem::remove_all(temp_.path(), ec);
    ASSERT_FALSE(ec);

    EXPECT_FALSE(vault.save(error));
    EXPECT_EQ(error, VaultError::SaveFailed);
    EXPECT_TRUE(vault.is_unlocked());  // memory state survives a failed save
}

TEST_F(VaultLifecycleTest, RepeatedSavesUseDistinctNonces) {
    VaultManager vault;
    VaultError error = VaultError::None;
    ASSERT_TRUE(vault.create(vault_path(), password_, error));

    std::vector<vaultx::crypto::AeadNonce> nonces;
    nonces.push_back(vault.header().nonce);
    for (int round = 0; round < 8; ++round) {
        ASSERT_TRUE(vault.save(error)) << vaultx::app::vault_error_name(error);
        nonces.push_back(vault.header().nonce);
    }

    // Empirical check of generated values, not a proof of collision freedom.
    for (std::size_t i = 0; i < nonces.size(); ++i) {
        for (std::size_t j = i + 1; j < nonces.size(); ++j) {
            EXPECT_FALSE(vaultx::crypto::nonces_equal(nonces[i], nonces[j]))
                << "repeated nonce between save " << i << " and " << j;
        }
    }

    const auto last_nonce = nonces.back();
    vault.lock();
    ASSERT_TRUE(vault.unlock(vault_path(), password_, error));
    EXPECT_EQ(vault.header().nonce, last_nonce);
}

TEST_F(VaultLifecycleTest, ModifiedNonceFailsAuthentication) {
    VaultManager vault;
    VaultError error = VaultError::None;
    ASSERT_TRUE(vault.create(vault_path(), password_, error));
    vault.lock();

    std::vector<std::uint8_t> raw = vxtest::read_raw(vault_path());
    raw[vaultx::storage::kOffsetNonce] ^= 0x01U;
    ASSERT_TRUE(vxtest::write_raw(vault_path(), raw));

    EXPECT_FALSE(vault.unlock(vault_path(), password_, error));
    EXPECT_EQ(error, VaultError::AuthenticationFailed);
    EXPECT_FALSE(vault.is_unlocked());
}

TEST_F(VaultLifecycleTest, SaveFailurePreservesVaultFileAndSession) {
#if !defined(_WIN32)
    VaultManager vault;
    VaultError error = VaultError::None;
    ASSERT_TRUE(vault.create(vault_path(), password_, error));

    const std::vector<std::uint8_t> file_before = vxtest::read_raw(vault_path());
    const auto nonce_before = vault.header().nonce;

    {
        vxtest::ScopedDirectoryMode locked(temp_.path(), std::filesystem::perms::owner_read |
                                                           std::filesystem::perms::owner_exec);
        EXPECT_FALSE(vault.save(error));
        EXPECT_EQ(error, VaultError::SaveFailed);
    }

    // The in-memory session is unchanged and the old file is intact.
    EXPECT_TRUE(vault.is_unlocked());
    EXPECT_EQ(vault.header().nonce, nonce_before);
    const std::vector<std::uint8_t> file_after = vxtest::read_raw(vault_path());
    EXPECT_EQ(file_after, file_before);

    // The session remains usable once the file system allows writing again.
    ASSERT_TRUE(vault.save(error)) << vaultx::app::vault_error_name(error);
    vault.lock();
    ASSERT_TRUE(vault.unlock(vault_path(), password_, error));
    EXPECT_TRUE(vault.is_unlocked());
#endif
}

TEST_F(VaultLifecycleTest, SaveReportsReplacementDurability) {
    VaultManager vault;
    VaultError error = VaultError::None;
    ASSERT_TRUE(vault.create(vault_path(), password_, error));

    vaultx::storage::ReplaceDurability durability =
        vaultx::storage::ReplaceDurability::NotReported;
    ASSERT_TRUE(vault.save(error, &durability)) << vaultx::app::vault_error_name(error);

    // On Linux, a successful replace also syncs the directory.
#if !defined(_WIN32)
    EXPECT_EQ(durability, vaultx::storage::ReplaceDurability::Synced);
#endif
    EXPECT_NE(durability, vaultx::storage::ReplaceDurability::NotReported);
}

TEST_F(VaultLifecycleTest, FailedSaveReportsNoDurability) {
#if !defined(_WIN32)
    VaultManager vault;
    VaultError error = VaultError::None;
    ASSERT_TRUE(vault.create(vault_path(), password_, error));

    vaultx::storage::ReplaceDurability durability =
        vaultx::storage::ReplaceDurability::NotReported;
    {
        vxtest::ScopedDirectoryMode locked(temp_.path(), std::filesystem::perms::owner_read |
                                                           std::filesystem::perms::owner_exec);
        EXPECT_FALSE(vault.save(error, &durability));
        EXPECT_EQ(error, VaultError::SaveFailed);
    }

    // No replacement happened: no durability result is reported.
    EXPECT_EQ(durability, vaultx::storage::ReplaceDurability::NotReported);
#endif
}

TEST_F(VaultLifecycleTest, ReopenAfterSaveRetainsKdfParameters) {
    VaultManager vault;
    VaultError error = VaultError::None;
    ASSERT_TRUE(vault.create(vault_path(), password_, error));
    ASSERT_TRUE(vault.save(error));
    const auto salt = vault.header().salt;
    const auto ops = vault.header().ops_limit;
    const auto mem = vault.header().mem_limit;
    vault.lock();

    ASSERT_TRUE(vault.unlock(vault_path(), password_, error));
    EXPECT_EQ(vault.header().salt, salt);
    EXPECT_EQ(vault.header().ops_limit, ops);
    EXPECT_EQ(vault.header().mem_limit, mem);
}
