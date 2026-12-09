#pragma once

#include <cstddef>
#include <string>
#include <string_view>

namespace vaultx::crypto {

/// Non-secret facts about the linked libsodium build.
/// Used for diagnostics and to verify that the required AEAD and KDF APIs
/// are available with the sizes the PRD specifies.
struct CryptoRuntimeInfo {
    std::string libsodium_version;
    std::size_t aead_key_bytes = 0;   ///< Expected: 32
    std::size_t aead_nonce_bytes = 0; ///< Expected: 24 (XChaCha20)
    std::size_t aead_tag_bytes = 0;   ///< Expected: 16 (Poly1305)
    std::size_t pwhash_salt_bytes = 0;  ///< Expected: 16
    std::size_t pwhash_key_bytes = 0;   ///< Expected: 32
    bool argon2id_available = false;
};

/// Initialize the libsodium runtime. Safe to call more than once.
/// Returns false and fills `error` when initialization fails.
[[nodiscard]] bool initialize_sodium(std::string& error);

/// Runtime constants of the linked libsodium. Call after initialize_sodium().
[[nodiscard]] CryptoRuntimeInfo crypto_runtime_info();

/// True when the linked libsodium provides the AEAD and KDF sizes that the
/// VaultX file format depends on.
[[nodiscard]] bool runtime_supports_vaultx_format(const CryptoRuntimeInfo& info) noexcept;

}  // namespace vaultx::crypto
