#include <gtest/gtest.h>

#include <string>

#include "crypto/SodiumRuntime.hpp"

namespace {

class SodiumRuntimeTest : public ::testing::Test {
protected:
    static void SetUpTestSuite() {
        std::string error;
        ASSERT_TRUE(vaultx::crypto::initialize_sodium(error)) << error;
    }
};

}  // namespace

// Verifies that the required cryptographic library is linked and usable.
TEST_F(SodiumRuntimeTest, InitializationSucceeds) {
    std::string error;
    EXPECT_TRUE(vaultx::crypto::initialize_sodium(error));
    EXPECT_TRUE(error.empty());
}

TEST_F(SodiumRuntimeTest, RequiredSizesMatchTheVaultFormat) {
    const auto info = vaultx::crypto::crypto_runtime_info();
    EXPECT_EQ(info.aead_key_bytes, 32u);
    EXPECT_EQ(info.aead_nonce_bytes, 24u);
    EXPECT_EQ(info.aead_tag_bytes, 16u);
    EXPECT_EQ(info.pwhash_salt_bytes, 16u);
    EXPECT_EQ(info.pwhash_key_bytes, 32u);
    EXPECT_TRUE(info.argon2id_available);
    EXPECT_TRUE(vaultx::crypto::runtime_supports_vaultx_format(info));
}

TEST_F(SodiumRuntimeTest, VersionStringIsAvailable) {
    const auto info = vaultx::crypto::crypto_runtime_info();
    EXPECT_FALSE(info.libsodium_version.empty());
}
