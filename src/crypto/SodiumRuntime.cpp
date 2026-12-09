#include "crypto/SodiumRuntime.hpp"

#include <sodium.h>

namespace vaultx::crypto {

namespace {
bool g_initialized = false;
std::string g_init_error;
}  // namespace

bool initialize_sodium(std::string& error) {
    if (g_initialized) {
        return true;
    }

    // sodium_init() returns 0 on success, 1 if already initialized, -1 on failure.
    if (sodium_init() < 0) {
        g_init_error = "libsodium initialization failed";
        error = g_init_error;
        return false;
    }

    g_initialized = true;
    return true;
}

CryptoRuntimeInfo crypto_runtime_info() {
    CryptoRuntimeInfo info;
    info.libsodium_version = sodium_version_string();
    info.aead_key_bytes = crypto_aead_xchacha20poly1305_ietf_KEYBYTES;
    info.aead_nonce_bytes = crypto_aead_xchacha20poly1305_ietf_NPUBBYTES;
    info.aead_tag_bytes = crypto_aead_xchacha20poly1305_ietf_ABYTES;
    info.pwhash_salt_bytes = crypto_pwhash_SALTBYTES;
    info.pwhash_key_bytes = crypto_aead_xchacha20poly1305_ietf_KEYBYTES;
    info.argon2id_available = crypto_pwhash_ALG_ARGON2ID13 != 0;
    return info;
}

bool runtime_supports_vaultx_format(const CryptoRuntimeInfo& info) noexcept {
    return info.aead_key_bytes == 32 && info.aead_nonce_bytes == 24 &&
           info.aead_tag_bytes == 16 && info.pwhash_salt_bytes == 16 &&
           info.pwhash_key_bytes == 32 && info.argon2id_available;
}

}  // namespace vaultx::crypto
