#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

#include "crypto/SecureMemory.hpp"

namespace vaultx::crypto {

/// XChaCha20-Poly1305 IETF AEAD constants (PRD section 5).
inline constexpr std::size_t kAeadKeyBytes = 32;
inline constexpr std::size_t kAeadNonceBytes = 24;
inline constexpr std::size_t kAeadTagBytes = 16;

/// Hard limit on one AEAD operation. Larger input is rejected before any
/// allocation, so a corrupted length field cannot request huge memory.
inline constexpr std::size_t kMaxCryptInputBytes = 16u * 1024u * 1024u;

using AeadNonce = std::array<std::uint8_t, kAeadNonceBytes>;

enum class CipherError : std::uint8_t {
    None = 0,
    InvalidKey,
    InvalidNonce,
    InvalidSize,
    AuthenticationFailed,
    CryptoFailure,
};

std::string_view cipher_error_name(CipherError error) noexcept;

/// Fill a nonce with cryptographically random bytes.
[[nodiscard]] bool random_nonce(AeadNonce& nonce, std::string& error);

/// Generate a random nonce that is not equal to `avoid`.
///
/// Uniqueness comes from the 192-bit random nonce, not from this comparison.
/// The comparison is a defensive check against an immediately repeated value
/// (for example a broken CSPRNG). Failure to find a different value in a few
/// attempts is reported instead of reusing the old nonce.
[[nodiscard]] bool random_nonce_distinct(const AeadNonce& avoid, AeadNonce& nonce,
                                         std::string& error);

bool nonces_equal(const AeadNonce& left, const AeadNonce& right) noexcept;

/// An all-zero nonce is never produced on purpose and is rejected explicitly.
bool is_zero_nonce(const AeadNonce& nonce) noexcept;

/// Encrypt `plaintext` with XChaCha20-Poly1305 IETF.
///
/// The output is `ciphertext || 16-byte tag` and its length is
/// `plaintext_size + kAeadTagBytes`. `aad` is authenticated but not encrypted;
/// VaultX passes the canonical header here so metadata tampering is detected.
[[nodiscard]] bool encrypt_authenticated(const SecretKey& key, const AeadNonce& nonce,
                                         const std::uint8_t* plaintext,
                                         std::size_t plaintext_size, const std::uint8_t* aad,
                                         std::size_t aad_size, SecureByteBuffer& ciphertext,
                                         CipherError& error);

/// Decrypt and verify. On any failure the output buffer is cleared and must not
/// be parsed. `plaintext` is only filled after authentication succeeds.
[[nodiscard]] bool decrypt_authenticated(const SecretKey& key, const AeadNonce& nonce,
                                         const std::uint8_t* ciphertext,
                                         std::size_t ciphertext_size, const std::uint8_t* aad,
                                         std::size_t aad_size, SecureByteBuffer& plaintext,
                                         CipherError& error);

}  // namespace vaultx::crypto
