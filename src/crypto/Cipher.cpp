#include "crypto/Cipher.hpp"

#include <sodium.h>

#include "crypto/SodiumRuntime.hpp"

namespace vaultx::crypto {

namespace {

bool input_size_allowed(std::size_t size) noexcept {
    return size <= kMaxCryptInputBytes;
}

}  // namespace

std::string_view cipher_error_name(CipherError error) noexcept {
    switch (error) {
        case CipherError::None:
            return "none";
        case CipherError::InvalidKey:
            return "invalid key";
        case CipherError::InvalidNonce:
            return "invalid nonce";
        case CipherError::InvalidSize:
            return "invalid input size";
        case CipherError::AuthenticationFailed:
            return "authentication failed";
        case CipherError::CryptoFailure:
            return "cryptographic operation failed";
    }
    return "unknown";
}

bool random_nonce(AeadNonce& nonce, std::string& error) {
    std::string init_error;
    if (!initialize_sodium(init_error)) {
        error = init_error;
        return false;
    }
    nonce.fill(0);
    randombytes_buf(nonce.data(), nonce.size());
    if (is_zero_nonce(nonce)) {
        error = "random nonce generation produced a zero nonce";
        return false;
    }
    return true;
}

bool random_nonce_distinct(const AeadNonce& avoid, AeadNonce& nonce, std::string& error) {
    for (int attempt = 0; attempt < 8; ++attempt) {
        if (!random_nonce(nonce, error)) {
            return false;
        }
        if (!nonces_equal(nonce, avoid)) {
            return true;
        }
    }
    error = "could not generate a nonce distinct from the previous one";
    return false;
}

bool nonces_equal(const AeadNonce& left, const AeadNonce& right) noexcept {
    return sodium_memcmp(left.data(), right.data(), left.size()) == 0;
}

bool is_zero_nonce(const AeadNonce& nonce) noexcept {
    for (const std::uint8_t byte : nonce) {
        if (byte != 0) {
            return false;
        }
    }
    return true;
}

bool encrypt_authenticated(const SecretKey& key, const AeadNonce& nonce,
                           const std::uint8_t* plaintext, std::size_t plaintext_size,
                           const std::uint8_t* aad, std::size_t aad_size,
                           SecureByteBuffer& ciphertext, CipherError& error) {
    error = CipherError::None;
    // Drop any stale ciphertext so a failed call never leaves old bytes behind.
    ciphertext.clear();

    if (!key.valid()) {
        error = CipherError::InvalidKey;
        return false;
    }
    if (is_zero_nonce(nonce)) {
        error = CipherError::InvalidNonce;
        return false;
    }
    // Size checks come first, so an oversized length never causes an allocation
    // and a null pointer with a non-zero size is rejected cleanly.
    if (!input_size_allowed(plaintext_size) || !input_size_allowed(aad_size)) {
        error = CipherError::InvalidSize;
        return false;
    }
    if ((plaintext_size > 0 && plaintext == nullptr) || (aad_size > 0 && aad == nullptr)) {
        error = CipherError::InvalidSize;
        return false;
    }

    std::string init_error;
    if (!initialize_sodium(init_error)) {
        error = CipherError::CryptoFailure;
        return false;
    }

    const std::size_t output_size = plaintext_size + kAeadTagBytes;
    SecureByteBuffer output(output_size);

    unsigned long long written = 0;
    const std::uint8_t* message = plaintext_size > 0 ? plaintext : nullptr;
    const std::uint8_t* associated = aad_size > 0 ? aad : nullptr;

    const int status = crypto_aead_xchacha20poly1305_ietf_encrypt(
        output.data(), &written, message, static_cast<unsigned long long>(plaintext_size),
        associated, static_cast<unsigned long long>(aad_size), nullptr, nonce.data(), key.data());

    if (status != 0 || written != static_cast<unsigned long long>(output_size)) {
        error = CipherError::CryptoFailure;
        return false;
    }

    ciphertext = std::move(output);
    return true;
}

bool decrypt_authenticated(const SecretKey& key, const AeadNonce& nonce,
                           const std::uint8_t* ciphertext, std::size_t ciphertext_size,
                           const std::uint8_t* aad, std::size_t aad_size,
                           SecureByteBuffer& plaintext, CipherError& error) {
    error = CipherError::None;
    plaintext.clear();

    if (!key.valid()) {
        error = CipherError::InvalidKey;
        return false;
    }
    if (is_zero_nonce(nonce)) {
        error = CipherError::InvalidNonce;
        return false;
    }
    if (!input_size_allowed(aad_size) || ciphertext_size > kMaxCryptInputBytes + kAeadTagBytes) {
        error = CipherError::InvalidSize;
        return false;
    }
    if (ciphertext_size < kAeadTagBytes) {
        error = CipherError::InvalidSize;
        return false;
    }
    if ((ciphertext_size > 0 && ciphertext == nullptr) || (aad_size > 0 && aad == nullptr)) {
        error = CipherError::InvalidSize;
        return false;
    }

    std::string init_error;
    if (!initialize_sodium(init_error)) {
        error = CipherError::CryptoFailure;
        return false;
    }

    SecureByteBuffer output(ciphertext_size - kAeadTagBytes);

    unsigned long long written = 0;
    const std::uint8_t* associated = aad_size > 0 ? aad : nullptr;

    const int status = crypto_aead_xchacha20poly1305_ietf_decrypt(
        output.size() > 0 ? output.data() : nullptr, &written, nullptr, ciphertext,
        static_cast<unsigned long long>(ciphertext_size), associated,
        static_cast<unsigned long long>(aad_size), nonce.data(), key.data());

    if (status != 0) {
        // Authentication failed: discard and zero the output buffer.
        plaintext.clear();
        error = CipherError::AuthenticationFailed;
        return false;
    }
    if (written != static_cast<unsigned long long>(output.size())) {
        plaintext.clear();
        error = CipherError::CryptoFailure;
        return false;
    }

    plaintext = std::move(output);
    return true;
}

}  // namespace vaultx::crypto
