#include <gtest/gtest.h>

#include <cstdint>
#include <string>

#include "crypto/SodiumRuntime.hpp"
#include "models/CredentialRecord.hpp"
#include "models/Ids.hpp"

namespace {

using vaultx::CredentialError;
using vaultx::CredentialRecord;
using vaultx::CredentialRecordValidation;

class CredentialRecordTest : public ::testing::Test {
protected:
    static void SetUpTestSuite() {
        std::string error;
        ASSERT_TRUE(vaultx::crypto::initialize_sodium(error)) << error;
    }
};

CredentialRecord valid_record(std::string key = "github.com") {
    CredentialRecord record;
    record.id[0] = 1;
    record.id[15] = 2;
    record.service_name = "GitHub";
    record.service_key = std::move(key);
    record.url = "https://github.com/login";
    record.username = "alice@example.com";
    record.password.assign("s3cret-pw");
    record.category = "Work";
    record.notes = "two-factor enabled";
    record.created_at = 1700000000;
    record.modified_at = 1700000100;
    return record;
}

TEST_F(CredentialRecordTest, ValidRecordPassesValidation) {
    const CredentialRecord record = valid_record();
    const CredentialRecordValidation validation = vaultx::validate_credential_record(record);
    EXPECT_TRUE(validation.ok);
    EXPECT_EQ(validation.error, CredentialError::None);
    EXPECT_EQ(record.password.view(), "s3cret-pw");
}

TEST_F(CredentialRecordTest, NullIdIsRejected) {
    CredentialRecord record = valid_record();
    record.id = vaultx::RecordID{};
    EXPECT_EQ(vaultx::validate_credential_record(record).error, CredentialError::InvalidId);
}

TEST_F(CredentialRecordTest, EmptyFieldsAreRejected) {
    {
        CredentialRecord record = valid_record();
        record.service_name.clear();
        EXPECT_EQ(vaultx::validate_credential_record(record).error,
                  CredentialError::EmptyServiceName);
    }
    {
        CredentialRecord record = valid_record();
        record.password.assign("");
        EXPECT_EQ(vaultx::validate_credential_record(record).error, CredentialError::EmptyPassword);
    }
    {
        CredentialRecord record = valid_record();
        record.service_key.clear();
        EXPECT_EQ(vaultx::validate_credential_record(record).error,
                  CredentialError::InvalidServiceKey);
    }
}

TEST_F(CredentialRecordTest, FieldLimitsAreEnforced) {
    {
        CredentialRecord record = valid_record();
        record.service_name = std::string(vaultx::kMaxServiceNameBytes + 1, 'a');
        EXPECT_EQ(vaultx::validate_credential_record(record).error,
                  CredentialError::ServiceNameTooLong);
    }
    {
        CredentialRecord record = valid_record();
        record.url = std::string(vaultx::kMaxUrlBytes + 1, 'a');
        EXPECT_EQ(vaultx::validate_credential_record(record).error, CredentialError::UrlTooLong);
    }
    {
        CredentialRecord record = valid_record();
        record.username = std::string(vaultx::kMaxUsernameBytes + 1, 'a');
        EXPECT_EQ(vaultx::validate_credential_record(record).error,
                  CredentialError::UsernameTooLong);
    }
    {
        CredentialRecord record = valid_record();
        record.password.assign(std::string(vaultx::kMaxPasswordBytes + 1, 'p'));
        EXPECT_EQ(vaultx::validate_credential_record(record).error,
                  CredentialError::PasswordTooLong);
    }
    {
        CredentialRecord record = valid_record();
        record.category = std::string(vaultx::kMaxCategoryBytes + 1, 'c');
        EXPECT_EQ(vaultx::validate_credential_record(record).error, CredentialError::CategoryTooLong);
    }
    {
        CredentialRecord record = valid_record();
        record.notes = std::string(vaultx::kMaxNotesBytes + 1, 'n');
        EXPECT_EQ(vaultx::validate_credential_record(record).error, CredentialError::NotesTooLong);
    }
}

TEST_F(CredentialRecordTest, MaximumLengthsAreAccepted) {
    CredentialRecord record = valid_record();
    record.service_name = std::string(vaultx::kMaxServiceNameBytes, 'a');
    record.url = std::string(vaultx::kMaxUrlBytes, 'u');
    record.username = std::string(vaultx::kMaxUsernameBytes, 'u');
    record.password.assign(std::string(vaultx::kMaxPasswordBytes, 'p'));
    record.category = std::string(vaultx::kMaxCategoryBytes, 'c');
    record.notes = std::string(vaultx::kMaxNotesBytes, 'n');
    EXPECT_TRUE(vaultx::validate_credential_record(record).ok);
}

TEST_F(CredentialRecordTest, ServiceKeyMustBeNormalized) {
    {
        CredentialRecord record = valid_record("GitHub.com");
        EXPECT_EQ(vaultx::validate_credential_record(record).error,
                  CredentialError::InvalidServiceKey);
    }
    {
        CredentialRecord record = valid_record("github .com");
        EXPECT_EQ(vaultx::validate_credential_record(record).error,
                  CredentialError::InvalidServiceKey);
    }
    {
        CredentialRecord record = valid_record("github.com");
        EXPECT_TRUE(vaultx::validate_credential_record(record).ok);
    }
}

TEST_F(CredentialRecordTest, ControlCharactersAreRejected) {
    {
        CredentialRecord record = valid_record();
        record.service_name = "Git\nHub";
        EXPECT_EQ(vaultx::validate_credential_record(record).error,
                  CredentialError::ControlCharacter);
    }
    {
        CredentialRecord record = valid_record();
        record.notes = std::string("note\0with nul", 13);
        EXPECT_EQ(vaultx::validate_credential_record(record).error,
                  CredentialError::ControlCharacter);
    }
}

TEST_F(CredentialRecordTest, TimestampsAreValidated) {
    {
        CredentialRecord record = valid_record();
        record.created_at = 0;
        EXPECT_EQ(vaultx::validate_credential_record(record).error,
                  CredentialError::InvalidTimestamp);
    }
    {
        CredentialRecord record = valid_record();
        record.modified_at = record.created_at - 1;
        EXPECT_EQ(vaultx::validate_credential_record(record).error,
                  CredentialError::InvalidTimestamp);
    }
    {
        CredentialRecord record = valid_record();
        record.modified_at = vaultx::kMaxTimestamp + 1;
        EXPECT_EQ(vaultx::validate_credential_record(record).error,
                  CredentialError::InvalidTimestamp);
    }
}

TEST_F(CredentialRecordTest, PasswordIsSensitiveButMoveWorks) {
    CredentialRecord record = valid_record();
    const vaultx::RecordID id = record.id;

    CredentialRecord moved = std::move(record);
    EXPECT_EQ(moved.id, id);
    EXPECT_EQ(moved.password.view(), "s3cret-pw");
    // The moved-from password buffer is empty, so no second live copy exists.
    EXPECT_TRUE(record.password.empty());
}

TEST_F(CredentialRecordTest, GeneratedIdsAreNonNullAndDistinct) {
    const vaultx::RecordID first = vaultx::generate_record_id();
    const vaultx::RecordID second = vaultx::generate_record_id();
    EXPECT_FALSE(vaultx::is_null_record_id(first));
    EXPECT_FALSE(vaultx::is_null_record_id(second));
    EXPECT_NE(first, second);
}

TEST_F(CredentialRecordTest, TimestampHelperReturnsPlausibleSeconds) {
    const std::uint64_t now = vaultx::current_timestamp_seconds();
    EXPECT_GT(now, 1600000000ULL);
    EXPECT_LE(now, vaultx::kMaxTimestamp);
}

}  // namespace
