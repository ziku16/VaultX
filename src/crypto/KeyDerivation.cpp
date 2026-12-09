#include "crypto/KeyDerivation.hpp"

#include <sodium.h>

#include <limits>

#include "crypto/Cipher.hpp"
#include "crypto/SodiumRuntime.hpp"

namespace vaultx::crypto {

namespace {

bool salt_is_zero(const std::array<std::uint8_t, kKdfSaltBytes>& salt) noexcept {
    for (const std::uint8_t byte : salt) {
        if (byte != 0) {
            return false;
        }
    }
    return true;
}

}  // namespace

std::optional<KdfProfileSpec> kdf_profile_spec(std::uint8_t profile) noexcept {
    KdfProfileSpec spec;
    switch (profile) {
        case kKdfProfileInteractive:
            spec = KdfProfileSpec{profile, crypto_pwhash_OPSLIMIT_INTERACTIVE,
                                  crypto_pwhash_MEMLIMIT_INTERACTIVE};
            break;
        case kKdfProfileModerate:
            spec = KdfProfileSpec{profile, crypto_pwhash_OPSLIMIT_MODERATE,
                                  crypto_pwhash_MEMLIMIT_MODERATE};
            break;
        default:
            return std::nullopt;
    }

    // The approved table must also fit the documented format bounds. A future
    // libsodium change that breaks them makes the profile unavailable instead
    // of producing a vault this build cannot describe safely.
    if (spec.ops_limit < kMinOpsLimit || spec.ops_limit > kMaxOpsLimit) {
        return std::nullopt;
    }
    if (spec.mem_limit < kMinMemLimit || spec.mem_limit > kMaxMemLimit) {
        return std::nullopt;
    }
    if (spec.mem_limit >
        static_cast<std::uint64_t>(std::numeric_limits<std::size_t>::max())) {
        return std::nullopt;
    }
    return spec;
}

std::optional<KdfParameters> make_kdf_parameters(std::uint8_t profile) {
    std::string init_error;
    if (!initialize_sodium(init_error)) {
        return std::nullopt;
    }

    const std::optional<KdfProfileSpec> spec = kdf_profile_spec(profile);
    if (!spec.has_value()) {
        return std::nullopt;
    }

    KdfParameters parameters;
    parameters.algorithm = kKdfAlgorithmArgon2id13;
    parameters.profile = spec->profile;
    parameters.ops_limit = spec->ops_limit;
    parameters.mem_limit = spec->mem_limit;

    parameters.salt.fill(0);
    randombytes_buf(parameters.salt.data(), parameters.salt.size());
    if (salt_is_zero(parameters.salt)) {
        return std::nullopt;
    }
    return parameters;
}

bool valid_kdf_parameters(const KdfParameters& parameters) noexcept {
    if (parameters.algorithm != kKdfAlgorithmArgon2id13) {
        return false;
    }

    const std::optional<KdfProfileSpec> spec = kdf_profile_spec(parameters.profile);
    if (!spec.has_value()) {
        return false;
    }

    // Exact match: no range tolerance and no silent substitution.
    if (parameters.ops_limit != spec->ops_limit || parameters.mem_limit != spec->mem_limit) {
        return false;
    }
    return !salt_is_zero(parameters.salt);
}

bool derive_key(const SecureText& password, const KdfParameters& parameters, SecretKey& out,
                std::string& error) {
    error.clear();

    if (password.empty()) {
        error = "master password is empty";
        return false;
    }
    if (!valid_kdf_parameters(parameters)) {
        error = "KDF parameters are invalid";
        return false;
    }

    std::string init_error;
    if (!initialize_sodium(init_error)) {
        error = init_error;
        return false;
    }

    SecretKey derived;
    if (!derived.valid()) {
        error = "key allocation failed";
        return false;
    }

    const int status = crypto_pwhash(derived.data(),
                                     static_cast<unsigned long long>(derived.size()),
                                     password.view().data(),
                                     static_cast<unsigned long long>(password.size()),
                                     parameters.salt.data(),
                                     static_cast<unsigned long long>(parameters.ops_limit),
                                     static_cast<std::size_t>(parameters.mem_limit),
                                     crypto_pwhash_ALG_ARGON2ID13);
    if (status != 0) {
        error = "key derivation failed";
        return false;
    }

    out = std::move(derived);
    return true;
}

}  // namespace vaultx::crypto
