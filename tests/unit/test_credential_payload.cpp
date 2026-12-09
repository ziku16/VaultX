#include <gtest/gtest.h>

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#include "crypto/SodiumRuntime.hpp"
#include "storage/CredentialPayload.hpp"
#include "storage/VaultFormat.hpp"

namespace {

using vaultx::CredentialRecord;
using vaultx::SecureByteBuffer;
using vaultx::storage::ParsedPayload;
using vaultx::storage::StorageError;

class CredentialPayloadTest : public ::testing::Test {
protected:
    static void SetUpTestSuite() {
        std::string error;
        ASSERT_TRUE(vaultx::crypto::initialize_sodium(error)) << error;
    }
};

CredentialRecord make_record(std::uint8_t seed, std::string key = "github.com") {
    CredentialRecord record;
    record.id[0] = seed;
    record.id[15] = static_cast<std::uint8_t>(seed ^ 0xA5U);
    record.service_name = "Service " + std::to_string(seed);
    record.service_key = std::move(key);
    record.url = "https://example.com/login/" + std::to_string(seed);
    record.username = "user-" + std::to_string(seed);
    record.password.assign("password-" + std::to_string(seed));
    record.category = "Work";
    record.notes = "note " + std::to_string(seed);
    record.created_at = 1700000000 + seed;
    record.modified_at = 1700000100 + seed;
    return record;
}

std::vector<const CredentialRecord*> pointers(const std::vector<CredentialRecord>& records) {
    std::vector<const CredentialRecord*> out;
    out.reserve(records.size());
    for (const CredentialRecord& record : records) {
        out.push_back(&record);
    }
    return out;
}

std::vector<std::uint8_t> to_vector(const SecureByteBuffer& buffer) {
    std::vector<std::uint8_t> bytes(buffer.size());
    if (!bytes.empty()) {
        std::memcpy(bytes.data(), buffer.data(), bytes.size());
    }
    return bytes;
}

bool parse(const std::vector<std::uint8_t>& bytes, ParsedPayload& out, StorageError& error) {
    return vaultx::storage::parse_payload_any(bytes.data(), bytes.size(), out, error);
}

TEST_F(CredentialPayloadTest, EmptyPayloadRoundTrips) {
    SecureByteBuffer encoded;
    StorageError error = StorageError::None;
    const std::vector<const CredentialRecord*> none;
    ASSERT_TRUE(vaultx::storage::serialize_payload_v2(none, encoded, error));
    EXPECT_EQ(encoded.size(), 16u);
    EXPECT_EQ(encoded.data()[0], 2);

    ParsedPayload parsed;
    ASSERT_TRUE(vaultx::storage::parse_payload_any(encoded.data(), encoded.size(), parsed, error));
    EXPECT_EQ(parsed.version, 2u);
    EXPECT_TRUE(parsed.records.empty());
}

TEST_F(CredentialPayloadTest, OneRecordRoundTripsEveryField) {
    std::vector<CredentialRecord> records;
    records.push_back(make_record(1));
    SecureByteBuffer encoded;
    StorageError error = StorageError::None;
    ASSERT_TRUE(vaultx::storage::serialize_payload_v2(pointers(records), encoded, error));

    ParsedPayload parsed;
    ASSERT_TRUE(vaultx::storage::parse_payload_any(encoded.data(), encoded.size(), parsed, error));
    ASSERT_EQ(parsed.records.size(), 1u);
    const CredentialRecord& record = parsed.records.front();
    EXPECT_EQ(record.id, records.front().id);
    EXPECT_EQ(record.service_name, records.front().service_name);
    EXPECT_EQ(record.service_key, records.front().service_key);
    EXPECT_EQ(record.url, records.front().url);
    EXPECT_EQ(record.username, records.front().username);
    EXPECT_EQ(record.password.view(), records.front().password.view());
    EXPECT_EQ(record.category, records.front().category);
    EXPECT_EQ(record.notes, records.front().notes);
    EXPECT_EQ(record.created_at, records.front().created_at);
    EXPECT_EQ(record.modified_at, records.front().modified_at);
}

TEST_F(CredentialPayloadTest, ManyRecordsRoundTrip) {
    std::vector<CredentialRecord> records;
    records.reserve(64);
    for (std::uint8_t i = 1; i <= 64; ++i) {
        records.push_back(make_record(i, i % 2 == 0 ? "github.com" : "gitlab.com"));
    }
    SecureByteBuffer encoded;
    StorageError error = StorageError::None;
    ASSERT_TRUE(vaultx::storage::serialize_payload_v2(pointers(records), encoded, error));

    ParsedPayload parsed;
    ASSERT_TRUE(vaultx::storage::parse_payload_any(encoded.data(), encoded.size(), parsed, error));
    ASSERT_EQ(parsed.records.size(), 64u);
    for (std::size_t i = 0; i < parsed.records.size(); ++i) {
        EXPECT_EQ(parsed.records[i].id, records[i].id);
        EXPECT_EQ(parsed.records[i].password.view(), records[i].password.view());
    }
}

TEST_F(CredentialPayloadTest, UnicodeDataRoundTrips) {
    CredentialRecord record = make_record(9);
    record.service_name = "München Mail";
    record.username = "żakł";
    record.notes = "naïve café — 日本語";
    record.password.assign("pässwörd-π");
    std::vector<CredentialRecord> records;
    records.push_back(std::move(record));

    SecureByteBuffer encoded;
    StorageError error = StorageError::None;
    ASSERT_TRUE(vaultx::storage::serialize_payload_v2(pointers(records), encoded, error));

    ParsedPayload parsed;
    ASSERT_TRUE(vaultx::storage::parse_payload_any(encoded.data(), encoded.size(), parsed, error));
    ASSERT_EQ(parsed.records.size(), 1u);
    EXPECT_EQ(parsed.records.front().service_name, "München Mail");
    EXPECT_EQ(parsed.records.front().username, "żakł");
    EXPECT_EQ(parsed.records.front().notes, "naïve café — 日本語");
    EXPECT_EQ(parsed.records.front().password.view(), "pässwörd-π");
}

TEST_F(CredentialPayloadTest, MaximumLengthsRoundTrip) {
    CredentialRecord record = make_record(7);
    record.service_name = std::string(vaultx::kMaxServiceNameBytes, 'a');
    record.url = std::string(vaultx::kMaxUrlBytes, 'u');
    record.username = std::string(vaultx::kMaxUsernameBytes, 'n');
    record.password.assign(std::string(vaultx::kMaxPasswordBytes, 'p'));
    record.category = std::string(vaultx::kMaxCategoryBytes, 'c');
    record.notes = std::string(vaultx::kMaxNotesBytes, 'z');
    std::vector<CredentialRecord> records;
    records.push_back(std::move(record));

    SecureByteBuffer encoded;
    StorageError error = StorageError::None;
    ASSERT_TRUE(vaultx::storage::serialize_payload_v2(pointers(records), encoded, error));
    ParsedPayload parsed;
    ASSERT_TRUE(vaultx::storage::parse_payload_any(encoded.data(), encoded.size(), parsed, error));
    ASSERT_EQ(parsed.records.size(), 1u);
    EXPECT_EQ(parsed.records.front().notes.size(), vaultx::kMaxNotesBytes);
    EXPECT_EQ(parsed.records.front().password.size(), vaultx::kMaxPasswordBytes);
}

TEST_F(CredentialPayloadTest, InvalidRecordIsNotSerialized) {
    std::vector<CredentialRecord> records;
    records.push_back(make_record(1));
    records.front().password.assign("");
    SecureByteBuffer encoded;
    StorageError error = StorageError::None;
    EXPECT_FALSE(vaultx::storage::serialize_payload_v2(pointers(records), encoded, error));
    EXPECT_EQ(error, StorageError::InvalidPayload);
}

TEST_F(CredentialPayloadTest, TruncatedPayloadIsRejected) {
    std::vector<CredentialRecord> records;
    records.push_back(make_record(3));
    SecureByteBuffer encoded;
    StorageError error = StorageError::None;
    ASSERT_TRUE(vaultx::storage::serialize_payload_v2(pointers(records), encoded, error));
    const std::vector<std::uint8_t> bytes = to_vector(encoded);

    for (std::size_t size = 0; size < bytes.size(); ++size) {
        std::vector<std::uint8_t> cut(bytes.begin(), bytes.begin() + static_cast<long>(size));
        ParsedPayload parsed;
        EXPECT_FALSE(parse(cut, parsed, error)) << "accepted truncated size " << size;
    }
}

TEST_F(CredentialPayloadTest, UnknownVersionIsRejected) {
    std::vector<CredentialRecord> records;
    records.push_back(make_record(1));
    SecureByteBuffer encoded;
    StorageError error = StorageError::None;
    ASSERT_TRUE(vaultx::storage::serialize_payload_v2(pointers(records), encoded, error));
    std::vector<std::uint8_t> bytes = to_vector(encoded);
    bytes[0] = 3;
    bytes[1] = 0;

    ParsedPayload parsed;
    EXPECT_FALSE(parse(bytes, parsed, error));
    EXPECT_EQ(error, StorageError::UnsupportedVersion);
}

TEST_F(CredentialPayloadTest, BadRecordCountIsRejected) {
    std::vector<CredentialRecord> records;
    records.push_back(make_record(1));
    SecureByteBuffer encoded;
    StorageError error = StorageError::None;
    ASSERT_TRUE(vaultx::storage::serialize_payload_v2(pointers(records), encoded, error));
    std::vector<std::uint8_t> bytes = to_vector(encoded);
    bytes[4] = 5;  // claims five records, one is present
    ParsedPayload parsed;
    EXPECT_FALSE(parse(bytes, parsed, error));
    EXPECT_EQ(error, StorageError::InvalidPayload);
}

TEST_F(CredentialPayloadTest, DuplicateRecordIdsAreRejected) {
    std::vector<CredentialRecord> records;
    records.push_back(make_record(1));
    records.push_back(make_record(1));
    SecureByteBuffer encoded;
    StorageError error = StorageError::None;
    ASSERT_TRUE(vaultx::storage::serialize_payload_v2(pointers(records), encoded, error));

    ParsedPayload parsed;
    EXPECT_FALSE(vaultx::storage::parse_payload_any(encoded.data(), encoded.size(), parsed, error));
    EXPECT_EQ(error, StorageError::InvalidPayload);
}

TEST_F(CredentialPayloadTest, InvalidTimestampIsRejected) {
    std::vector<CredentialRecord> records;
    records.push_back(make_record(1));
    SecureByteBuffer encoded;
    StorageError error = StorageError::None;
    ASSERT_TRUE(vaultx::storage::serialize_payload_v2(pointers(records), encoded, error));
    std::vector<std::uint8_t> bytes = to_vector(encoded);

    // created_at starts after the 8-byte prefix and the 16-byte id.
    for (std::size_t i = 24; i < 32; ++i) {
        bytes[i] = 0;
    }
    ParsedPayload parsed;
    EXPECT_FALSE(parse(bytes, parsed, error));
    EXPECT_EQ(error, StorageError::InvalidPayload);
}

TEST_F(CredentialPayloadTest, OversizedFieldLengthIsRejected) {
    std::vector<CredentialRecord> records;
    records.push_back(make_record(1));
    SecureByteBuffer encoded;
    StorageError error = StorageError::None;
    ASSERT_TRUE(vaultx::storage::serialize_payload_v2(pointers(records), encoded, error));
    std::vector<std::uint8_t> bytes = to_vector(encoded);

    // service_name length: 8 + 16 + 16 = 40.
    bytes[40] = 0xFF;
    bytes[41] = 0xFF;
    ParsedPayload parsed;
    EXPECT_FALSE(parse(bytes, parsed, error));
    EXPECT_EQ(error, StorageError::InvalidPayload);
}

TEST_F(CredentialPayloadTest, EmptyRequiredFieldIsRejected) {
    std::vector<CredentialRecord> records;
    records.push_back(make_record(1));
    SecureByteBuffer encoded;
    StorageError error = StorageError::None;
    ASSERT_TRUE(vaultx::storage::serialize_payload_v2(pointers(records), encoded, error));
    std::vector<std::uint8_t> bytes = to_vector(encoded);

    // Set the service_name length to zero; the parser then misreads later
    // fields and must reject the record.
    bytes[40] = 0;
    bytes[41] = 0;
    ParsedPayload parsed;
    EXPECT_FALSE(parse(bytes, parsed, error));
}

TEST_F(CredentialPayloadTest, TrailingBytesAreRejected) {
    std::vector<CredentialRecord> records;
    records.push_back(make_record(1));
    SecureByteBuffer encoded;
    StorageError error = StorageError::None;
    ASSERT_TRUE(vaultx::storage::serialize_payload_v2(pointers(records), encoded, error));
    std::vector<std::uint8_t> bytes = to_vector(encoded);
    bytes.push_back(0);

    ParsedPayload parsed;
    EXPECT_FALSE(parse(bytes, parsed, error));
    EXPECT_EQ(error, StorageError::InvalidPayload);
}

TEST_F(CredentialPayloadTest, GraphCountsMustBeZero) {
    std::vector<CredentialRecord> records;
    records.push_back(make_record(1));
    SecureByteBuffer encoded;
    StorageError error = StorageError::None;
    ASSERT_TRUE(vaultx::storage::serialize_payload_v2(pointers(records), encoded, error));
    std::vector<std::uint8_t> bytes = to_vector(encoded);
    bytes[bytes.size() - 8] = 1;  // vertex_count

    ParsedPayload parsed;
    EXPECT_FALSE(parse(bytes, parsed, error));
    EXPECT_EQ(error, StorageError::InvalidPayload);
}

TEST_F(CredentialPayloadTest, EmptyPayloadV1RemainsReadable) {
    vaultx::storage::VaultPayload legacy;
    SecureByteBuffer encoded;
    StorageError error = StorageError::None;
    ASSERT_TRUE(vaultx::storage::serialize_payload(legacy, encoded, error));

    ParsedPayload parsed;
    ASSERT_TRUE(vaultx::storage::parse_payload_any(encoded.data(), encoded.size(), parsed, error));
    EXPECT_EQ(parsed.version, 1u);
    EXPECT_TRUE(parsed.records.empty());
}

TEST_F(CredentialPayloadTest, PayloadV1WithCountsIsRejected) {
    vaultx::storage::VaultPayload legacy;
    legacy.record_count = 1;
    SecureByteBuffer encoded;
    StorageError error = StorageError::None;
    ASSERT_TRUE(vaultx::storage::serialize_payload(legacy, encoded, error));

    ParsedPayload parsed;
    EXPECT_FALSE(vaultx::storage::parse_payload_any(encoded.data(), encoded.size(), parsed, error));
    EXPECT_EQ(error, StorageError::InvalidPayload);
}

TEST_F(CredentialPayloadTest, ZeroSizeAndNullDataAreRejected) {
    ParsedPayload parsed;
    StorageError error = StorageError::None;
    const std::uint8_t byte = 2;
    EXPECT_FALSE(vaultx::storage::parse_payload_any(nullptr, 0, parsed, error));
    EXPECT_FALSE(vaultx::storage::parse_payload_any(&byte, 1, parsed, error));
}

}  // namespace
