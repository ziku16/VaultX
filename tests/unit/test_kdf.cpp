#include <gtest/gtest.h>

#include <sodium.h>

#include <array>
#include <cstdint>
#include <cstring>
#include <string>

#include "crypto/KeyDerivation.hpp"
#include "crypto/SecureMemory.hpp"
#include "crypto/SodiumRuntime.hpp"

namespace {

using vaultx::SecretKey;
using vaultx::SecureText;
using vaultx::crypto::KdfParameters;

/// Build parameters from the approved table for `profile`.
/// Returns default (invalid) parameters for an unknown profile.
KdfParameters approved_parameters(std::uint8_t profile, std::uint8_t salt_seed) {
    KdfParameters parameters;
    const auto spec = vaultx::crypto::kdf_profile_spec(profile);
    if (!spec.has_value()) {
        return parameters;
    }
    parameters.algorithm = vaultx::crypto::kKdfAlgorithmArgon2id13;
    parameters.profile = spec->profile;
    parameters.ops_limit = spec->ops_limit;
    parameters.mem_limit = spec->mem_limit;
    for (std::size_t i = 0; i < parameters.salt.size(); ++i) {
        parameters.salt[i] = static_cast<std::uint8_t>(salt_seed + i + 1U);
    }
    return parameters;
}

bool keys_equal(const SecretKey& left, const SecretKey& right) {
    return std::memcmp(left.data(), right.data(), SecretKey::kSize) == 0;
}

class KdfTest : public ::testing::Test {
protected:
    static void SetUpTestSuite() {
        std::string error;
        ASSERT_TRUE(vaultx::crypto::initialize_sodium(error)) << error;
    }
};

}  // namespace

TEST_F(KdfTest, InteractiveProfileUsesLibsodiumBaseline) {
    const auto spec = vaultx::crypto::kdf_profile_spec(
        vaultx::crypto::kKdfProfileInteractive);
    ASSERT_TRUE(spec.has_value());
    EXPECT_EQ(spec->ops_limit, crypto_pwhash_OPSLIMIT_INTERACTIVE);
    EXPECT_EQ(spec->mem_limit, crypto_pwhash_MEMLIMIT_INTERACTIVE);

    const auto parameters = vaultx::crypto::make_kdf_parameters(
        vaultx::crypto::kKdfProfileInteractive);
    ASSERT_TRUE(parameters.has_value());
    EXPECT_EQ(parameters->algorithm, vaultx::crypto::kKdfAlgorithmArgon2id13);
    EXPECT_EQ(parameters->profile, vaultx::crypto::kKdfProfileInteractive);
    EXPECT_EQ(parameters->ops_limit, spec->ops_limit);
    EXPECT_EQ(parameters->mem_limit, spec->mem_limit);
    EXPECT_TRUE(vaultx::crypto::valid_kdf_parameters(*parameters));

    bool any_non_zero = false;
    for (const std::uint8_t byte : parameters->salt) {
        any_non_zero = any_non_zero || byte != 0;
    }
    EXPECT_TRUE(any_non_zero);
}

TEST_F(KdfTest, ModerateProfileIsSupported) {
    const auto spec = vaultx::crypto::kdf_profile_spec(vaultx::crypto::kKdfProfileModerate);
    ASSERT_TRUE(spec.has_value());
    EXPECT_EQ(spec->ops_limit, crypto_pwhash_OPSLIMIT_MODERATE);
    EXPECT_EQ(spec->mem_limit, crypto_pwhash_MEMLIMIT_MODERATE);

    const auto parameters = vaultx::crypto::make_kdf_parameters(
        vaultx::crypto::kKdfProfileModerate);
    ASSERT_TRUE(parameters.has_value());
    EXPECT_TRUE(vaultx::crypto::valid_kdf_parameters(*parameters));
}

TEST_F(KdfTest, UnknownProfileIsRejected) {
    EXPECT_FALSE(vaultx::crypto::kdf_profile_spec(0).has_value());
    EXPECT_FALSE(vaultx::crypto::kdf_profile_spec(3).has_value());
    EXPECT_FALSE(vaultx::crypto::make_kdf_parameters(0).has_value());
    EXPECT_FALSE(vaultx::crypto::make_kdf_parameters(3).has_value());

    KdfParameters parameters = approved_parameters(1, 1);
    parameters.profile = 3;
    EXPECT_FALSE(vaultx::crypto::valid_kdf_parameters(parameters));
}

TEST_F(KdfTest, GeneratedSaltsDiffer) {
    const auto first = vaultx::crypto::make_kdf_parameters(vaultx::crypto::kKdfProfileInteractive);
    const auto second = vaultx::crypto::make_kdf_parameters(vaultx::crypto::kKdfProfileInteractive);
    ASSERT_TRUE(first.has_value());
    ASSERT_TRUE(second.has_value());
    EXPECT_NE(first->salt, second->salt);
}

TEST_F(KdfTest, SamePasswordAndSaltProduceTheSameKey) {
    const KdfParameters parameters = approved_parameters(1, 7);
    const SecureText password("correct horse battery staple");

    SecretKey first;
    SecretKey second;
    std::string error;
    ASSERT_TRUE(vaultx::crypto::derive_key(password, parameters, first, error)) << error;
    ASSERT_TRUE(vaultx::crypto::derive_key(password, parameters, second, error)) << error;

    EXPECT_TRUE(keys_equal(first, second));
}

TEST_F(KdfTest, DifferentSaltProducesDifferentKey) {
    const SecureText password("correct horse battery staple");
    SecretKey first;
    SecretKey second;
    std::string error;

    ASSERT_TRUE(vaultx::crypto::derive_key(password, approved_parameters(1, 1), first, error));
    ASSERT_TRUE(vaultx::crypto::derive_key(password, approved_parameters(1, 2), second, error));

    EXPECT_FALSE(keys_equal(first, second));
}

TEST_F(KdfTest, DifferentPasswordProducesDifferentKey) {
    const KdfParameters parameters = approved_parameters(1, 3);
    SecretKey first;
    SecretKey second;
    std::string error;

    ASSERT_TRUE(vaultx::crypto::derive_key(SecureText("password one"), parameters, first, error));
    ASSERT_TRUE(vaultx::crypto::derive_key(SecureText("password two"), parameters, second, error));

    EXPECT_FALSE(keys_equal(first, second));
}

TEST_F(KdfTest, DerivedKeyIsThirtyTwoBytes) {
    SecretKey key;
    std::string error;
    ASSERT_TRUE(vaultx::crypto::derive_key(SecureText("a long enough master password"),
                                           approved_parameters(1, 4), key, error));
    EXPECT_EQ(SecretKey::kSize, 32u);
    EXPECT_TRUE(key.valid());
}

TEST_F(KdfTest, EmptyPasswordIsRejected) {
    SecretKey key;
    std::string error;
    EXPECT_FALSE(vaultx::crypto::derive_key(SecureText(), approved_parameters(1, 5), key, error));
    EXPECT_FALSE(error.empty());
}

TEST_F(KdfTest, OperationsLimitMustMatchTheProfileExactly) {
    KdfParameters parameters = approved_parameters(1, 1);

    parameters.ops_limit -= 1;
    EXPECT_FALSE(vaultx::crypto::valid_kdf_parameters(parameters));

    parameters = approved_parameters(1, 1);
    parameters.ops_limit += 1;
    EXPECT_FALSE(vaultx::crypto::valid_kdf_parameters(parameters));
}

TEST_F(KdfTest, MemoryLimitMustMatchTheProfileExactly) {
    KdfParameters parameters = approved_parameters(1, 1);

    parameters.mem_limit -= 1;
    EXPECT_FALSE(vaultx::crypto::valid_kdf_parameters(parameters));

    parameters = approved_parameters(1, 1);
    parameters.mem_limit += 1;
    EXPECT_FALSE(vaultx::crypto::valid_kdf_parameters(parameters));
}

TEST_F(KdfTest, ProfileAndCostCombinationMustBeConsistent) {
    // Profile 2 claims interactive costs.
    KdfParameters parameters = approved_parameters(1, 1);
    parameters.profile = vaultx::crypto::kKdfProfileModerate;
    EXPECT_FALSE(vaultx::crypto::valid_kdf_parameters(parameters));

    // Profile 1 claims moderate costs.
    parameters = approved_parameters(2, 1);
    parameters.profile = vaultx::crypto::kKdfProfileInteractive;
    EXPECT_FALSE(vaultx::crypto::valid_kdf_parameters(parameters));
}

TEST_F(KdfTest, UnapprovedCostInsideTheNumericRangeIsRejected) {
    KdfParameters parameters = approved_parameters(1, 1);
    parameters.ops_limit = vaultx::crypto::kMaxOpsLimit;
    parameters.mem_limit = vaultx::crypto::kMaxMemLimit;
    EXPECT_FALSE(vaultx::crypto::valid_kdf_parameters(parameters));

    SecretKey key;
    key.data()[0] = 0x33;
    std::string error;
    EXPECT_FALSE(vaultx::crypto::derive_key(SecureText("a long enough master password"),
                                            parameters, key, error));
    EXPECT_FALSE(error.empty());
    EXPECT_EQ(key.data()[0], 0x33);  // no key material written
}

TEST_F(KdfTest, InvalidParametersAreRejected) {
    const SecureText password("a long enough master password");
    SecretKey key;
    std::string error;

    KdfParameters parameters = approved_parameters(1, 1);
    parameters.algorithm = 9;
    EXPECT_FALSE(vaultx::crypto::derive_key(password, parameters, key, error));

    parameters = approved_parameters(1, 1);
    parameters.ops_limit = 0;
    EXPECT_FALSE(vaultx::crypto::derive_key(password, parameters, key, error));

    parameters = approved_parameters(1, 1);
    parameters.mem_limit = 1024;
    EXPECT_FALSE(vaultx::crypto::derive_key(password, parameters, key, error));

    parameters = approved_parameters(1, 1);
    parameters.salt.fill(0);
    EXPECT_FALSE(vaultx::crypto::derive_key(password, parameters, key, error));
    EXPECT_FALSE(vaultx::crypto::valid_kdf_parameters(parameters));
    EXPECT_FALSE(error.empty());
}

TEST_F(KdfTest, FailedDerivationLeavesOutputUnchanged) {
    SecretKey key;
    key.data()[0] = 0x42;
    std::string error;
    EXPECT_FALSE(vaultx::crypto::derive_key(SecureText(), approved_parameters(1, 1), key, error));
    EXPECT_EQ(key.data()[0], 0x42);
}

TEST_F(KdfTest, ProductionProfileDerivesAKey) {
    const auto parameters = vaultx::crypto::make_kdf_parameters(
        vaultx::crypto::kKdfProfileInteractive);
    ASSERT_TRUE(parameters.has_value());

    SecretKey key;
    std::string error;
    ASSERT_TRUE(vaultx::crypto::derive_key(SecureText("a strong example master password"),
                                           *parameters, key, error))
        << error;
    EXPECT_TRUE(key.valid());
}
