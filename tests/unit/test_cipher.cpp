#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <cstring>
#include <string>

#include "crypto/Cipher.hpp"
#include "crypto/SecureMemory.hpp"
#include "crypto/SodiumRuntime.hpp"

namespace {

using vaultx::SecretKey;
using vaultx::SecureByteBuffer;
using vaultx::crypto::AeadNonce;
using vaultx::crypto::CipherError;

constexpr std::uint8_t kAad[] = {0x01, 0x02, 0x03, 0x04};

void fill_key(SecretKey& key, std::uint8_t seed) {
    ASSERT_TRUE(key.valid());
    for (std::size_t i = 0; i < SecretKey::kSize; ++i) {
        key.data()[i] = static_cast<std::uint8_t>(seed + i);
    }
}

AeadNonce make_nonce(std::uint8_t seed = 0x11) {
    AeadNonce nonce{};
    for (std::size_t i = 0; i < nonce.size(); ++i) {
        nonce[i] = static_cast<std::uint8_t>(seed + i);
    }
    return nonce;
}

class CipherTest : public ::testing::Test {
protected:
    static void SetUpTestSuite() {
        std::string error;
        ASSERT_TRUE(vaultx::crypto::initialize_sodium(error)) << error;
    }

    void SetUp() override {
        fill_key(key_, 0x01);
        nonce_ = make_nonce();
    }

    SecretKey key_;
    AeadNonce nonce_{};
};

}  // namespace

TEST(Nonce, HasTwentyFourBytes) {
    EXPECT_EQ(vaultx::crypto::kAeadNonceBytes, 24u);
    EXPECT_EQ(sizeof(AeadNonce), 24u);
}

TEST_F(CipherTest, RandomNonceIsNonZeroAndVaries) {
    AeadNonce first{};
    AeadNonce second{};
    std::string error;
    ASSERT_TRUE(vaultx::crypto::random_nonce(first, error)) << error;
    ASSERT_TRUE(vaultx::crypto::random_nonce(second, error)) << error;
    EXPECT_FALSE(vaultx::crypto::is_zero_nonce(first));
    EXPECT_FALSE(vaultx::crypto::is_zero_nonce(second));
    EXPECT_FALSE(vaultx::crypto::nonces_equal(first, second));
}

TEST_F(CipherTest, RoundTrip) {
    const std::string message = "correct horse battery staple";
    SecureByteBuffer ciphertext;
    CipherError error = CipherError::None;

    ASSERT_TRUE(vaultx::crypto::encrypt_authenticated(
        key_, nonce_, reinterpret_cast<const std::uint8_t*>(message.data()), message.size(),
        kAad, sizeof(kAad), ciphertext, error))
        << vaultx::crypto::cipher_error_name(error);
    EXPECT_EQ(ciphertext.size(), message.size() + vaultx::crypto::kAeadTagBytes);

    SecureByteBuffer plaintext;
    ASSERT_TRUE(vaultx::crypto::decrypt_authenticated(
        key_, nonce_, ciphertext.data(), ciphertext.size(), kAad, sizeof(kAad), plaintext, error))
        << vaultx::crypto::cipher_error_name(error);
    ASSERT_EQ(plaintext.size(), message.size());
    EXPECT_EQ(std::memcmp(plaintext.data(), message.data(), message.size()), 0);
}

TEST_F(CipherTest, EmptyPlaintextRoundTrip) {
    SecureByteBuffer ciphertext;
    CipherError error = CipherError::None;
    ASSERT_TRUE(vaultx::crypto::encrypt_authenticated(key_, nonce_, nullptr, 0, kAad,
                                                     sizeof(kAad), ciphertext, error));
    EXPECT_EQ(ciphertext.size(), vaultx::crypto::kAeadTagBytes);

    SecureByteBuffer plaintext;
    ASSERT_TRUE(vaultx::crypto::decrypt_authenticated(key_, nonce_, ciphertext.data(),
                                                     ciphertext.size(), kAad, sizeof(kAad),
                                                     plaintext, error));
    EXPECT_TRUE(plaintext.empty());
}

TEST_F(CipherTest, LargePlaintextRoundTrip) {
    constexpr std::size_t kSize = 1024u * 1024u;
    SecureByteBuffer message(kSize);
    for (std::size_t i = 0; i < message.size(); ++i) {
        message.data()[i] = static_cast<std::uint8_t>(i & 0xFFU);
    }

    SecureByteBuffer ciphertext;
    CipherError error = CipherError::None;
    ASSERT_TRUE(vaultx::crypto::encrypt_authenticated(key_, nonce_, message.data(), message.size(),
                                                     kAad, sizeof(kAad), ciphertext, error));
    EXPECT_EQ(ciphertext.size(), kSize + vaultx::crypto::kAeadTagBytes);

    SecureByteBuffer plaintext;
    ASSERT_TRUE(vaultx::crypto::decrypt_authenticated(key_, nonce_, ciphertext.data(),
                                                     ciphertext.size(), kAad, sizeof(kAad),
                                                     plaintext, error));
    EXPECT_TRUE(plaintext.equals(message));
}

TEST_F(CipherTest, OversizedInputIsRejectedBeforeAllocation) {
    SecureByteBuffer output;
    CipherError error = CipherError::None;
    EXPECT_FALSE(vaultx::crypto::encrypt_authenticated(
        key_, nonce_, nullptr, vaultx::crypto::kMaxCryptInputBytes + 1, kAad, sizeof(kAad),
        output, error));
    EXPECT_EQ(error, CipherError::InvalidSize);

    EXPECT_FALSE(vaultx::crypto::decrypt_authenticated(
        key_, nonce_, kAad, vaultx::crypto::kMaxCryptInputBytes + 17, kAad, sizeof(kAad),
        output, error));
    EXPECT_EQ(error, CipherError::InvalidSize);
}

TEST_F(CipherTest, WrongKeyIsRejected) {
    const std::uint8_t message[] = {1, 2, 3, 4, 5};
    SecureByteBuffer ciphertext;
    CipherError error = CipherError::None;
    ASSERT_TRUE(vaultx::crypto::encrypt_authenticated(key_, nonce_, message, sizeof(message),
                                                     kAad, sizeof(kAad), ciphertext, error));

    SecretKey other;
    fill_key(other, 0x80);
    SecureByteBuffer plaintext;
    EXPECT_FALSE(vaultx::crypto::decrypt_authenticated(other, nonce_, ciphertext.data(),
                                                      ciphertext.size(), kAad, sizeof(kAad),
                                                      plaintext, error));
    EXPECT_EQ(error, CipherError::AuthenticationFailed);
    EXPECT_TRUE(plaintext.empty());
}

TEST_F(CipherTest, ModifiedCiphertextIsRejected) {
    const std::uint8_t message[] = {9, 8, 7, 6};
    SecureByteBuffer ciphertext;
    CipherError error = CipherError::None;
    ASSERT_TRUE(vaultx::crypto::encrypt_authenticated(key_, nonce_, message, sizeof(message),
                                                     kAad, sizeof(kAad), ciphertext, error));

    ciphertext.data()[0] ^= 0x01U;
    SecureByteBuffer plaintext;
    EXPECT_FALSE(vaultx::crypto::decrypt_authenticated(key_, nonce_, ciphertext.data(),
                                                      ciphertext.size(), kAad, sizeof(kAad),
                                                      plaintext, error));
    EXPECT_EQ(error, CipherError::AuthenticationFailed);
    EXPECT_TRUE(plaintext.empty());
}

TEST_F(CipherTest, ModifiedTagIsRejected) {
    const std::uint8_t message[] = {1, 2, 3};
    SecureByteBuffer ciphertext;
    CipherError error = CipherError::None;
    ASSERT_TRUE(vaultx::crypto::encrypt_authenticated(key_, nonce_, message, sizeof(message),
                                                     kAad, sizeof(kAad), ciphertext, error));

    ciphertext.data()[ciphertext.size() - 1] ^= 0x80U;
    SecureByteBuffer plaintext;
    EXPECT_FALSE(vaultx::crypto::decrypt_authenticated(key_, nonce_, ciphertext.data(),
                                                      ciphertext.size(), kAad, sizeof(kAad),
                                                      plaintext, error));
    EXPECT_EQ(error, CipherError::AuthenticationFailed);
}

TEST_F(CipherTest, ModifiedAssociatedDataIsRejected) {
    const std::uint8_t message[] = {4, 5, 6};
    SecureByteBuffer ciphertext;
    CipherError error = CipherError::None;
    ASSERT_TRUE(vaultx::crypto::encrypt_authenticated(key_, nonce_, message, sizeof(message),
                                                     kAad, sizeof(kAad), ciphertext, error));

    std::uint8_t tweaked_aad[sizeof(kAad)] = {0x01, 0x02, 0x03, 0x05};
    SecureByteBuffer plaintext;
    EXPECT_FALSE(vaultx::crypto::decrypt_authenticated(key_, nonce_, ciphertext.data(),
                                                      ciphertext.size(), tweaked_aad,
                                                      sizeof(tweaked_aad), plaintext, error));
    EXPECT_EQ(error, CipherError::AuthenticationFailed);
}

TEST_F(CipherTest, ModifiedNonceIsRejected) {
    const std::uint8_t message[] = {1, 1, 1};
    SecureByteBuffer ciphertext;
    CipherError error = CipherError::None;
    ASSERT_TRUE(vaultx::crypto::encrypt_authenticated(key_, nonce_, message, sizeof(message),
                                                     kAad, sizeof(kAad), ciphertext, error));

    AeadNonce other = nonce_;
    other[0] ^= 0xFFU;
    SecureByteBuffer plaintext;
    EXPECT_FALSE(vaultx::crypto::decrypt_authenticated(key_, other, ciphertext.data(),
                                                      ciphertext.size(), kAad, sizeof(kAad),
                                                      plaintext, error));
    EXPECT_EQ(error, CipherError::AuthenticationFailed);
}

TEST_F(CipherTest, TruncatedCiphertextIsRejected) {
    SecureByteBuffer plaintext;
    CipherError error = CipherError::None;
    EXPECT_FALSE(vaultx::crypto::decrypt_authenticated(key_, nonce_, kAad,
                                                      vaultx::crypto::kAeadTagBytes - 1, kAad,
                                                      sizeof(kAad), plaintext, error));
    EXPECT_EQ(error, CipherError::InvalidSize);
}

TEST_F(CipherTest, ZeroNonceIsRejected) {
    AeadNonce zero{};
    const std::uint8_t message[] = {1, 2};
    SecureByteBuffer output;
    CipherError error = CipherError::None;

    EXPECT_FALSE(vaultx::crypto::encrypt_authenticated(key_, zero, message, sizeof(message), kAad,
                                                      sizeof(kAad), output, error));
    EXPECT_EQ(error, CipherError::InvalidNonce);

    EXPECT_FALSE(vaultx::crypto::decrypt_authenticated(key_, zero, message, sizeof(message), kAad,
                                                      sizeof(kAad), output, error));
    EXPECT_EQ(error, CipherError::InvalidNonce);
}

TEST_F(CipherTest, OutputIsClearedAfterFailedDecrypt) {
    const std::uint8_t message[] = {1, 2, 3, 4};
    SecureByteBuffer ciphertext;
    CipherError error = CipherError::None;
    ASSERT_TRUE(vaultx::crypto::encrypt_authenticated(key_, nonce_, message, sizeof(message),
                                                     kAad, sizeof(kAad), ciphertext, error));

    SecureByteBuffer plaintext;
    ASSERT_TRUE(vaultx::crypto::decrypt_authenticated(key_, nonce_, ciphertext.data(),
                                                     ciphertext.size(), kAad, sizeof(kAad),
                                                     plaintext, error));
    ASSERT_FALSE(plaintext.empty());

    ciphertext.data()[0] ^= 0x01U;
    EXPECT_FALSE(vaultx::crypto::decrypt_authenticated(key_, nonce_, ciphertext.data(),
                                                      ciphertext.size(), kAad, sizeof(kAad),
                                                      plaintext, error));
    EXPECT_TRUE(plaintext.empty());
}

TEST_F(CipherTest, DistinctNonceAvoidsPreviousValue) {
    AeadNonce fresh{};
    std::string error;
    ASSERT_TRUE(vaultx::crypto::random_nonce_distinct(nonce_, fresh, error)) << error;
    EXPECT_FALSE(vaultx::crypto::nonces_equal(nonce_, fresh));
    EXPECT_FALSE(vaultx::crypto::is_zero_nonce(fresh));
}

TEST_F(CipherTest, RepeatedRandomNoncesAreDifferentInPractice) {
    // Sanity check only: this does not prove that a collision is impossible.
    std::array<AeadNonce, 64> nonces{};
    std::string error;
    for (AeadNonce& nonce : nonces) {
        ASSERT_TRUE(vaultx::crypto::random_nonce(nonce, error)) << error;
    }
    for (std::size_t i = 0; i < nonces.size(); ++i) {
        for (std::size_t j = i + 1; j < nonces.size(); ++j) {
            EXPECT_FALSE(vaultx::crypto::nonces_equal(nonces[i], nonces[j]))
                << "nonce collision at " << i << " and " << j;
        }
    }
}

TEST_F(CipherTest, FailedEncryptionClearsOutput) {
    SecureByteBuffer output(8);
    for (std::size_t i = 0; i < output.size(); ++i) {
        output.data()[i] = 0xAA;
    }

    AeadNonce zero{};
    CipherError error = CipherError::None;
    EXPECT_FALSE(vaultx::crypto::encrypt_authenticated(key_, zero, nullptr, 0, kAad, sizeof(kAad),
                                                      output, error));
    EXPECT_EQ(error, CipherError::InvalidNonce);
    EXPECT_TRUE(output.empty());
}

TEST_F(CipherTest, InvalidKeyIsRejected) {
    SecretKey invalid;
    invalid.clear();
    SecureByteBuffer output;
    CipherError error = CipherError::None;
    EXPECT_FALSE(vaultx::crypto::encrypt_authenticated(invalid, nonce_, nullptr, 0, kAad,
                                                      sizeof(kAad), output, error));
    EXPECT_EQ(error, CipherError::InvalidKey);
}
