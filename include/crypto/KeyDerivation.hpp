#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>

#include "crypto/SecureMemory.hpp"

namespace vaultx::crypto {

/// On-disk KDF identifier for Argon2id v1.3. The numeric value is part of the
/// vault format, not a libsodium constant.
inline constexpr std::uint8_t kKdfAlgorithmArgon2id13 = 1;

/// Named KDF parameter profiles (PRD section 5.2).
inline constexpr std::uint8_t kKdfProfileInteractive = 1;
inline constexpr std::uint8_t kKdfProfileModerate = 2;

inline constexpr std::size_t kKdfSaltBytes = 16;
inline constexpr std::size_t kDerivedKeyBytes = 32;

/// Format-level bounds on stored parameters. They reject absurd values before
/// Argon2id is called with attacker-controlled limits.
inline constexpr std::uint64_t kMinOpsLimit = 1;
inline constexpr std::uint64_t kMaxOpsLimit = 10;
inline constexpr std::uint64_t kMinMemLimit = 8u * 1024u;
inline constexpr std::uint64_t kMaxMemLimit = 512u * 1024u * 1024u;

/// Approved cost values for one named profile.
///
/// Phase 2.1 policy: a vault file may name a profile only with the exact cost
/// values approved for that profile. Arbitrary values inside a numeric range are
/// not accepted, so a hostile file cannot pick a weaker or more expensive
/// combination under a trusted profile name.
struct KdfProfileSpec {
    std::uint8_t profile = 0;
    std::uint64_t ops_limit = 0;
    std::uint64_t mem_limit = 0;
};

/// Look up the approved cost values for a profile id.
/// Returns nullopt for an unknown profile or a library constant outside the
/// format bounds.
std::optional<KdfProfileSpec> kdf_profile_spec(std::uint8_t profile) noexcept;

/// Salt, algorithm identifier and Argon2id cost parameters needed to derive the
/// vault key again. Never contains the password or the key.
struct KdfParameters {
    std::uint8_t algorithm = kKdfAlgorithmArgon2id13;
    std::uint8_t profile = kKdfProfileInteractive;
    std::uint64_t ops_limit = 0;
    std::uint64_t mem_limit = 0;
    std::array<std::uint8_t, kKdfSaltBytes> salt{};
};

/// Build parameters for a named profile with a fresh random salt.
/// Returns nullopt for an unknown profile id.
std::optional<KdfParameters> make_kdf_parameters(std::uint8_t profile);

/// Validate the algorithm, the profile id, the exact approved cost values for
/// that profile, and a non-zero salt. Called before Argon2id runs.
bool valid_kdf_parameters(const KdfParameters& parameters) noexcept;

/// Derive a 32-byte key with Argon2id (`crypto_pwhash`,
/// `crypto_pwhash_ALG_ARGON2ID13`). `out` is replaced only on success.
/// `error` receives a generic message that never contains the password.
[[nodiscard]] bool derive_key(const SecureText& password, const KdfParameters& parameters,
                             SecretKey& out, std::string& error);

}  // namespace vaultx::crypto
