#include <gtest/gtest.h>

#include <cstdint>
#include <string>
#include <vector>

#include "app/VaultSession.hpp"
#include "crypto/SodiumRuntime.hpp"

namespace {

using vaultx::CredentialRecord;
using vaultx::RecordID;
using vaultx::app::VaultSession;

class VaultSessionTest : public ::testing::Test {
protected:
    static void SetUpTestSuite() {
        std::string error;
        ASSERT_TRUE(vaultx::crypto::initialize_sodium(error)) << error;
    }

    static CredentialRecord record(std::uint8_t seed, std::string key, std::string name) {
        CredentialRecord record;
        record.id[0] = seed;
        record.id[15] = 0x11;
        record.service_name = std::move(name);
        record.service_key = std::move(key);
        record.url = "https://example.com";
        record.username = "user";
        record.password.assign("pw-" + std::to_string(seed));
        record.created_at = 1700000000;
        record.modified_at = 1700000000;
        return record;
    }

    static std::vector<CredentialRecord> sample() {
        std::vector<CredentialRecord> records;
        records.push_back(record(1, "github.com", "GitHub"));
        records.push_back(record(2, "github.com", "GitHub Work"));
        records.push_back(record(3, "gitlab.com", "GitLab"));
        return records;
    }

    static std::vector<RecordID> ids_of(const std::vector<CredentialRecord>& records) {
        std::vector<RecordID> ids;
        for (const CredentialRecord& record : records) {
            ids.push_back(record.id);
        }
        return ids;
    }
};

TEST_F(VaultSessionTest, BuildIndexesEveryRecord) {
    std::vector<CredentialRecord> records = sample();
    const std::vector<RecordID> ids = ids_of(records);
    VaultSession session;
    ASSERT_TRUE(session.build(std::move(records)));

    EXPECT_EQ(session.record_count(), 3u);
    for (const RecordID& id : ids) {
        EXPECT_NE(session.find(id), nullptr);
        EXPECT_TRUE(session.contains(id));
    }
    EXPECT_EQ(session.ids_for_service("github.com").size(), 2u);
    EXPECT_EQ(session.ids_for_service("gitlab.com").size(), 1u);
    EXPECT_TRUE(session.ids_for_service("bitbucket.org").empty());
}

TEST_F(VaultSessionTest, BuildRejectsDuplicateIdsAndLeavesSessionEmpty) {
    std::vector<CredentialRecord> records;
    records.push_back(record(1, "github.com", "GitHub"));
    records.push_back(record(1, "gitlab.com", "GitLab"));
    VaultSession session;
    EXPECT_FALSE(session.build(std::move(records)));
    EXPECT_EQ(session.record_count(), 0u);
    EXPECT_TRUE(session.ids_for_service("github.com").empty());
}

TEST_F(VaultSessionTest, InsertAndInvalidInsert) {
    VaultSession session;
    EXPECT_TRUE(session.insert(record(1, "github.com", "GitHub")));
    EXPECT_EQ(session.record_count(), 1u);
    EXPECT_FALSE(session.insert(record(1, "gitlab.com", "Duplicate id")));
    EXPECT_EQ(session.record_count(), 1u);

    CredentialRecord invalid = record(2, "gitlab.com", "GitLab");
    invalid.password.assign("");
    EXPECT_FALSE(session.insert(std::move(invalid)));
    EXPECT_EQ(session.record_count(), 1u);
}

TEST_F(VaultSessionTest, UpdateKeepsIdAndMovesTrieEntry) {
    VaultSession session;
    ASSERT_TRUE(session.build(sample()));
    const RecordID id = record(1, "github.com", "GitHub").id;

    CredentialRecord updated = record(1, "bitbucket.org", "Bitbucket");
    updated.created_at = 1700000000;
    EXPECT_TRUE(session.update(id, std::move(updated)));

    const CredentialRecord* stored = session.find(id);
    ASSERT_NE(stored, nullptr);
    EXPECT_EQ(stored->service_key, "bitbucket.org");
    EXPECT_EQ(stored->service_name, "Bitbucket");
    EXPECT_EQ(session.ids_for_service("bitbucket.org").size(), 1u);
    EXPECT_TRUE(session.ids_for_service("github.com").size() == 1u);
    EXPECT_FALSE(session.autocomplete("bitb", 10).empty());
}

TEST_F(VaultSessionTest, UpdateRejectsWrongIdAndInvalidRecord) {
    VaultSession session;
    ASSERT_TRUE(session.build(sample()));
    const RecordID id = record(1, "github.com", "GitHub").id;

    RecordID wrong{};
    wrong[0] = 9;
    CredentialRecord renamed = record(1, "github.com", "Renamed");
    EXPECT_FALSE(session.update(wrong, std::move(renamed)));

    CredentialRecord invalid = record(1, "github.com", "Renamed");
    invalid.notes = std::string(vaultx::kMaxNotesBytes + 1, 'x');
    EXPECT_FALSE(session.update(id, std::move(invalid)));
    EXPECT_EQ(session.find(id)->service_name, "GitHub");
}

TEST_F(VaultSessionTest, RemoveDeletesFromAllIndexes) {
    VaultSession session;
    ASSERT_TRUE(session.build(sample()));
    const RecordID id = record(3, "gitlab.com", "GitLab").id;
    session.touch(id, 1700000200);
    ASSERT_EQ(session.recent().size(), 1u);

    EXPECT_TRUE(session.remove(id));
    EXPECT_EQ(session.find(id), nullptr);
    EXPECT_TRUE(session.ids_for_service("gitlab.com").empty());
    EXPECT_TRUE(session.recent().empty());
    EXPECT_EQ(session.record_count(), 2u);
    EXPECT_FALSE(session.remove(id));
}

TEST_F(VaultSessionTest, RecentListMovesToFrontAndEvicts) {
    VaultSession session;
    std::vector<CredentialRecord> records;
    for (std::uint8_t i = 1; i <= 12; ++i) {
        records.push_back(record(i, "service" + std::to_string(i) + ".com",
                                 "Service " + std::to_string(i)));
    }
    ASSERT_TRUE(session.build(std::move(records)));

    for (std::uint8_t i = 1; i <= 12; ++i) {
        RecordID id{};
        id[0] = i;
        id[15] = 0x11;
        session.touch(id, 1000 + i);
    }

    const auto recent = session.recent();
    ASSERT_EQ(recent.size(), VaultSession::kRecentCapacity);
    EXPECT_EQ(recent.front().record_id[0], 12u);
    bool found_one = false;
    for (const auto& entry : recent) {
        if (entry.record_id[0] == 1u) {
            found_one = true;
        }
    }
    EXPECT_FALSE(found_one);  // oldest entry was evicted

    // Touching an existing ID moves it to the front without a duplicate.
    RecordID id{};
    id[0] = 5;
    id[15] = 0x11;
    session.touch(id, 2000);
    const auto after = session.recent();
    EXPECT_EQ(after.size(), VaultSession::kRecentCapacity);
    EXPECT_EQ(after.front().record_id[0], 5u);
    std::size_t count_five = 0;
    for (const auto& entry : after) {
        if (entry.record_id[0] == 5u) {
            ++count_five;
        }
    }
    EXPECT_EQ(count_five, 1u);
}

TEST_F(VaultSessionTest, RenameUpdatesRecentNameWithoutReordering) {
    VaultSession session;
    ASSERT_TRUE(session.build(sample()));
    const RecordID first = record(1, "github.com", "GitHub").id;
    const RecordID second = record(3, "gitlab.com", "GitLab").id;
    session.touch(first, 1000);
    session.touch(second, 2000);

    CredentialRecord renamed = record(1, "github.com", "GitHub Personal");
    ASSERT_TRUE(session.update(first, std::move(renamed)));

    const auto recent = session.recent();
    ASSERT_EQ(recent.size(), 2u);
    EXPECT_EQ(recent.front().record_id, second);
    EXPECT_EQ(recent.back().service_name, "GitHub Personal");
}

TEST_F(VaultSessionTest, AutocompleteReturnsSortedKeys) {
    VaultSession session;
    std::vector<CredentialRecord> records;
    records.push_back(record(1, "github.com", "GitHub"));
    records.push_back(record(2, "gitlab.com", "GitLab"));
    records.push_back(record(3, "example.com", "Example"));
    ASSERT_TRUE(session.build(std::move(records)));

    const auto suggestions = session.autocomplete("git", 10);
    ASSERT_EQ(suggestions.size(), 2u);
    EXPECT_EQ(suggestions[0], "github.com");
    EXPECT_EQ(suggestions[1], "gitlab.com");
    EXPECT_TRUE(session.autocomplete("g", 10).size() == 2u);
    EXPECT_TRUE(session.autocomplete("zzz", 10).empty());
}

TEST_F(VaultSessionTest, TouchUnknownIdIsIgnored) {
    VaultSession session;
    ASSERT_TRUE(session.build(sample()));
    RecordID missing{};
    missing[0] = 42;
    session.touch(missing, 1000);
    EXPECT_TRUE(session.recent().empty());
}

}  // namespace
