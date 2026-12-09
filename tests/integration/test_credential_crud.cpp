#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <string>
#include <vector>

#include "TestSupport.hpp"
#include "app/VaultManager.hpp"
#include "crypto/Cipher.hpp"
#include "crypto/KeyDerivation.hpp"
#include "crypto/SodiumRuntime.hpp"
#include "storage/CredentialPayload.hpp"
#include "storage/VaultFile.hpp"
#include "storage/VaultFormat.hpp"

namespace {

using vaultx::SecureByteBuffer;
using vaultx::SecureText;
using vaultx::app::CredentialInput;
using vaultx::app::CredentialView;
using vaultx::app::VaultError;
using vaultx::app::VaultManager;

class CredentialCrudTest : public ::testing::Test {
protected:
    static void SetUpTestSuite() {
        std::string error;
        ASSERT_TRUE(vaultx::crypto::initialize_sodium(error)) << error;
    }

    std::filesystem::path vault_path() const { return temp_.file("vault.vlt"); }

    static CredentialInput input(std::string name, std::string url, std::string username,
                                 std::string password, std::string category = "",
                                 std::string notes = "") {
        CredentialInput value;
        value.service_name = std::move(name);
        value.url = std::move(url);
        value.username = std::move(username);
        value.password = SecureText(password);
        value.category = std::move(category);
        value.notes = std::move(notes);
        return value;
    }

    /// Replace the vault file with an authenticated payload chosen by the test.
    /// Used to prove that malformed or legacy payloads fail (or migrate) safely.
    static bool install_payload(const std::filesystem::path& path,
                                const vaultx::storage::VaultHeader& template_header,
                                const SecureByteBuffer& plaintext, const SecureText& password,
                                std::uint32_t record_count) {
        vaultx::crypto::KdfParameters parameters;
        parameters.algorithm = template_header.kdf_algorithm;
        parameters.profile = template_header.kdf_profile;
        parameters.ops_limit = template_header.ops_limit;
        parameters.mem_limit = template_header.mem_limit;
        parameters.salt = template_header.salt;

        vaultx::SecretKey key;
        std::string error;
        if (!vaultx::crypto::derive_key(password, parameters, key, error)) {
            return false;
        }

        vaultx::storage::VaultHeader header = template_header;
        header.record_count = record_count;
        header.ciphertext_length = plaintext.size() + vaultx::storage::kTagBytes;

        const auto aad = vaultx::storage::encode_header(header);
        SecureByteBuffer ciphertext;
        vaultx::crypto::CipherError cipher_error = vaultx::crypto::CipherError::None;
        if (!vaultx::crypto::encrypt_authenticated(key, header.nonce, plaintext.data(),
                                                   plaintext.size(), aad.data(), aad.size(),
                                                   ciphertext, cipher_error)) {
            return false;
        }

        vaultx::storage::StorageError storage_error = vaultx::storage::StorageError::None;
        return vaultx::storage::store_vault_file(path, header, ciphertext.data(),
                                                 ciphertext.size(), storage_error, nullptr);
    }

    vxtest::TempDir temp_;
    const SecureText password_{"test master password 1234"};
};

TEST_F(CredentialCrudTest, CreateAddRetrieveAndReopen) {
    VaultManager vault;
    VaultError error = VaultError::None;
    ASSERT_TRUE(vault.create(vault_path(), password_, error)) << vaultx::app::vault_error_name(error);

    vaultx::RecordID github_id{};
    vaultx::RecordID work_id{};
    ASSERT_TRUE(vault.add_credential(
        input("GitHub", "https://github.com/login", "alice", "s3cret-github", "Work", "2FA on"),
        github_id, error))
        << vaultx::app::vault_error_name(error);
    ASSERT_TRUE(vault.add_credential(
        input("GitHub Work", "https://github.com/work", "alice-work", "other-pass"), work_id, error))
        << vaultx::app::vault_error_name(error);

    EXPECT_EQ(vault.credential_count(), 2u);
    EXPECT_FALSE(vaultx::is_null_record_id(github_id));
    EXPECT_NE(github_id, work_id);

    const auto view = vault.get_credential(github_id, error);
    ASSERT_TRUE(view.has_value());
    EXPECT_EQ(view->service_name, "GitHub");
    EXPECT_EQ(view->service_key, "github.com");
    EXPECT_EQ(view->username, "alice");
    EXPECT_EQ(view->notes, "2FA on");
    EXPECT_GE(view->modified_at, view->created_at);

    SecureText revealed;
    ASSERT_TRUE(vault.reveal_password(github_id, revealed, error));
    EXPECT_EQ(revealed.view(), "s3cret-github");

    EXPECT_EQ(vault.find_by_service("github.com", error).size(), 2u);
    const auto suggestions = vault.autocomplete_service("git", 10, error);
    ASSERT_EQ(suggestions.size(), 1u);
    EXPECT_EQ(suggestions.front(), "github.com");

    const auto recent = vault.recent_credentials();
    ASSERT_EQ(recent.size(), 1u);
    EXPECT_EQ(recent.front().record_id, github_id);
    EXPECT_EQ(recent.front().service_name, "GitHub");

    // Nothing sensitive is written in plain text.
    const std::vector<std::uint8_t> raw = vxtest::read_raw(vault_path());
    EXPECT_FALSE(vxtest::contains_text(raw, "s3cret-github"));
    EXPECT_FALSE(vxtest::contains_text(raw, "alice-work"));
    EXPECT_FALSE(vxtest::contains_text(raw, "GitHub"));

    vault.lock();
    ASSERT_TRUE(vault.unlock(vault_path(), password_, error)) << vaultx::app::vault_error_name(error);
    EXPECT_EQ(vault.credential_count(), 2u);
    EXPECT_EQ(vault.find_by_service("github.com", error).size(), 2u);
    EXPECT_EQ(vault.autocomplete_service("git", 10, error).size(), 1u);
    EXPECT_TRUE(vault.recent_credentials().empty());  // rebuilt empty on unlock

    for (const vaultx::RecordID& id : {github_id, work_id}) {
        SecureText reopened;
        ASSERT_TRUE(vault.reveal_password(id, reopened, error));
        EXPECT_FALSE(reopened.empty());
    }
    EXPECT_EQ(vault.get_credential(github_id, error)->username, "alice");
    EXPECT_EQ(vault.get_credential(work_id, error)->username, "alice-work");
}

TEST_F(CredentialCrudTest, UpdateKeepsIdAndMovesIndexes) {
    VaultManager vault;
    VaultError error = VaultError::None;
    ASSERT_TRUE(vault.create(vault_path(), password_, error));

    vaultx::RecordID id{};
    ASSERT_TRUE(vault.add_credential(input("GitHub", "https://github.com/login", "alice",
                                           "old-pass", "Work", "old note"),
                                     id, error));
    const auto before = vault.get_credential(id, error);
    ASSERT_TRUE(before.has_value());

    ASSERT_TRUE(vault.update_credential(id,
                                        input("GitLab", "https://gitlab.com/login", "bob",
                                              "new-pass", "Personal", "new note"),
                                        error))
        << vaultx::app::vault_error_name(error);

    const auto after = vault.get_credential(id, error);
    ASSERT_TRUE(after.has_value());
    EXPECT_EQ(after->id, id);
    EXPECT_EQ(after->service_name, "GitLab");
    EXPECT_EQ(after->service_key, "gitlab.com");
    EXPECT_EQ(after->username, "bob");
    EXPECT_EQ(after->notes, "new note");
    EXPECT_EQ(after->created_at, before->created_at);
    EXPECT_GE(after->modified_at, before->modified_at);

    EXPECT_TRUE(vault.find_by_service("github.com", error).empty());
    EXPECT_EQ(vault.find_by_service("gitlab.com", error).size(), 1u);

    SecureText revealed;
    ASSERT_TRUE(vault.reveal_password(id, revealed, error));
    EXPECT_EQ(revealed.view(), "new-pass");

    vault.lock();
    ASSERT_TRUE(vault.unlock(vault_path(), password_, error));
    const auto reopened = vault.get_credential(id, error);
    ASSERT_TRUE(reopened.has_value());
    EXPECT_EQ(reopened->service_name, "GitLab");
    EXPECT_EQ(reopened->service_key, "gitlab.com");
}

TEST_F(CredentialCrudTest, DeleteRemovesIndexesAndPersists) {
    VaultManager vault;
    VaultError error = VaultError::None;
    ASSERT_TRUE(vault.create(vault_path(), password_, error));

    vaultx::RecordID keep{};
    vaultx::RecordID drop{};
    ASSERT_TRUE(vault.add_credential(input("GitHub", "https://github.com", "a", "p1"), keep, error));
    ASSERT_TRUE(vault.add_credential(input("GitLab", "https://gitlab.com", "b", "p2"), drop, error));

    SecureText revealed;
    ASSERT_TRUE(vault.reveal_password(drop, revealed, error));
    ASSERT_EQ(vault.recent_credentials().size(), 1u);

    ASSERT_TRUE(vault.delete_credential(drop, error)) << vaultx::app::vault_error_name(error);
    EXPECT_EQ(vault.credential_count(), 1u);
    EXPECT_FALSE(vault.get_credential(drop, error).has_value());
    EXPECT_EQ(error, VaultError::NotFound);
    EXPECT_TRUE(vault.find_by_service("gitlab.com", error).empty());
    EXPECT_TRUE(vault.recent_credentials().empty());

    EXPECT_FALSE(vault.delete_credential(drop, error));
    EXPECT_EQ(error, VaultError::NotFound);

    vault.lock();
    ASSERT_TRUE(vault.unlock(vault_path(), password_, error));
    EXPECT_EQ(vault.credential_count(), 1u);
    EXPECT_TRUE(vault.get_credential(keep, error).has_value());
    EXPECT_FALSE(vault.get_credential(drop, error).has_value());
}

TEST_F(CredentialCrudTest, MissingAndInvalidInputsAreRejected) {
    VaultManager vault;
    VaultError error = VaultError::None;
    ASSERT_TRUE(vault.create(vault_path(), password_, error));

    vaultx::RecordID missing{};
    missing[3] = 7;
    EXPECT_FALSE(vault.get_credential(missing, error).has_value());
    EXPECT_EQ(error, VaultError::NotFound);
    EXPECT_FALSE(vault.update_credential(missing, input("X", "", "u", "p"), error));
    EXPECT_EQ(error, VaultError::NotFound);
    EXPECT_FALSE(vault.delete_credential(missing, error));
    EXPECT_EQ(error, VaultError::NotFound);

    const std::vector<std::uint8_t> before = vxtest::read_raw(vault_path());
    vaultx::RecordID id{};
    EXPECT_FALSE(vault.add_credential(input("", "", "u", "p"), id, error));
    EXPECT_EQ(error, VaultError::InvalidCredential);
    EXPECT_FALSE(vault.add_credential(input("Name", "", "u", ""), id, error));
    EXPECT_EQ(error, VaultError::InvalidCredential);
    EXPECT_FALSE(vault.add_credential(input("Name", "not a host", "u", "p"), id, error));
    EXPECT_EQ(error, VaultError::InvalidCredential);
    EXPECT_FALSE(vault.add_credential(
        input(std::string(vaultx::kMaxServiceNameBytes + 1, 'x'), "", "u", "p"), id, error));
    EXPECT_EQ(error, VaultError::InvalidCredential);

    EXPECT_EQ(vault.credential_count(), 0u);
    EXPECT_EQ(vxtest::read_raw(vault_path()), before);

    // A service name without a URL is normalized into a usable key.
    ASSERT_TRUE(vault.add_credential(input("Example", "", "u", "p"), id, error))
        << vaultx::app::vault_error_name(error);
    EXPECT_EQ(vault.get_credential(id, error)->service_key, "example");
}

TEST_F(CredentialCrudTest, FailedMutationsRollBackEveryIndex) {
#if !defined(_WIN32)
    VaultManager vault;
    VaultError error = VaultError::None;
    ASSERT_TRUE(vault.create(vault_path(), password_, error));

    vaultx::RecordID existing{};
    ASSERT_TRUE(vault.add_credential(input("GitHub", "https://github.com", "alice", "old-pass",
                                           "Work", "note"),
                                     existing, error));
    const std::vector<std::uint8_t> file_before = vxtest::read_raw(vault_path());
    ASSERT_EQ(vault.credential_count(), 1u);

    {
        vxtest::ScopedDirectoryMode locked(temp_.path(), std::filesystem::perms::owner_read |
                                                           std::filesystem::perms::owner_exec);

        // Create fails and leaves no trace in memory or in the Trie.
        vaultx::RecordID new_id{};
        EXPECT_FALSE(vault.add_credential(input("GitLab", "https://gitlab.com", "bob", "p2"),
                                          new_id, error));
        EXPECT_EQ(error, VaultError::SaveFailed);
        EXPECT_EQ(vault.credential_count(), 1u);
        EXPECT_TRUE(vault.find_by_service("gitlab.com", error).empty());
        EXPECT_EQ(vault.autocomplete_service("git", 10, error).size(), 1u);

        // Update fails and keeps the old fields.
        EXPECT_FALSE(vault.update_credential(existing,
                                             input("Renamed", "https://example.com", "bob",
                                                   "new-pass"),
                                             error));
        EXPECT_EQ(error, VaultError::SaveFailed);
        const auto still_old = vault.get_credential(existing, error);
        ASSERT_TRUE(still_old.has_value());
        EXPECT_EQ(still_old->service_name, "GitHub");
        EXPECT_EQ(still_old->service_key, "github.com");
        EXPECT_EQ(still_old->username, "alice");
        SecureText password;
        ASSERT_TRUE(vault.reveal_password(existing, password, error));
        EXPECT_EQ(password.view(), "old-pass");
        EXPECT_EQ(vault.find_by_service("example.com", error).size(), 0u);

        // Delete fails and keeps the record and its indexes.
        EXPECT_FALSE(vault.delete_credential(existing, error));
        EXPECT_EQ(error, VaultError::SaveFailed);
        EXPECT_EQ(vault.credential_count(), 1u);
        EXPECT_EQ(vault.find_by_service("github.com", error).size(), 1u);
        EXPECT_EQ(vxtest::read_raw(vault_path()), file_before);
    }

    // After the directory is writable again the session still works.
    ASSERT_TRUE(vault.save(error)) << vaultx::app::vault_error_name(error);
    vaultx::RecordID later{};
    ASSERT_TRUE(vault.add_credential(input("GitLab", "https://gitlab.com", "bob", "p2"), later,
                                     error));
    vault.lock();
    ASSERT_TRUE(vault.unlock(vault_path(), password_, error));
    EXPECT_EQ(vault.credential_count(), 2u);
    EXPECT_EQ(vault.find_by_service("gitlab.com", error).size(), 1u);
#endif
}

TEST_F(CredentialCrudTest, MutationReportsReplacementDurability) {
    VaultManager vault;
    VaultError error = VaultError::None;
    ASSERT_TRUE(vault.create(vault_path(), password_, error));

    vaultx::storage::ReplaceDurability durability = vaultx::storage::ReplaceDurability::NotReported;
    vaultx::RecordID id{};
    ASSERT_TRUE(vault.add_credential(input("GitHub", "https://github.com", "a", "p"), id, error,
                                     &durability));
#if !defined(_WIN32)
    EXPECT_EQ(durability, vaultx::storage::ReplaceDurability::Synced);
#endif
    EXPECT_NE(durability, vaultx::storage::ReplaceDurability::NotReported);
}

TEST_F(CredentialCrudTest, MalformedEncryptedPayloadIsRejected) {
    VaultManager vault;
    VaultError error = VaultError::None;
    ASSERT_TRUE(vault.create(vault_path(), password_, error));
    const vaultx::storage::VaultHeader header = vault.header();
    vault.lock();

    // A payload that claims two records but carries none, with a valid tag.
    const std::array<std::uint8_t, 8> bad = {2, 0, 0, 0, 2, 0, 0, 0};
    const SecureByteBuffer plaintext =
        SecureByteBuffer::from_bytes(bad.data(), bad.size());
    ASSERT_TRUE(install_payload(vault_path(), header, plaintext, password_, 2));

    EXPECT_FALSE(vault.unlock(vault_path(), password_, error));
    EXPECT_EQ(error, VaultError::MalformedVault);
    EXPECT_FALSE(vault.is_unlocked());
}

TEST_F(CredentialCrudTest, HeaderRecordCountMustMatchPayload) {
    VaultManager vault;
    VaultError error = VaultError::None;
    ASSERT_TRUE(vault.create(vault_path(), password_, error));
    const vaultx::storage::VaultHeader header = vault.header();
    vault.lock();

    vaultx::CredentialRecord record;
    record.id[0] = 1;
    record.service_name = "GitHub";
    record.service_key = "github.com";
    record.url = "https://github.com";
    record.username = "alice";
    record.password.assign("pw");
    record.created_at = 1700000000;
    record.modified_at = 1700000000;
    const std::vector<const vaultx::CredentialRecord*> records{&record};
    SecureByteBuffer plaintext;
    vaultx::storage::StorageError storage_error = vaultx::storage::StorageError::None;
    ASSERT_TRUE(vaultx::storage::serialize_payload_v2(records, plaintext, storage_error));

    // Header claims two records, the authenticated payload holds one.
    ASSERT_TRUE(install_payload(vault_path(), header, plaintext, password_, 2));
    EXPECT_FALSE(vault.unlock(vault_path(), password_, error));
    EXPECT_EQ(error, VaultError::MalformedVault);
    EXPECT_FALSE(vault.is_unlocked());

    // The same payload unlocks when the header count is correct.
    ASSERT_TRUE(install_payload(vault_path(), header, plaintext, password_, 1));
    ASSERT_TRUE(vault.unlock(vault_path(), password_, error))
        << vaultx::app::vault_error_name(error);
    EXPECT_EQ(vault.credential_count(), 1u);
    EXPECT_EQ(vault.get_credential(record.id, error)->service_key, "github.com");
}

TEST_F(CredentialCrudTest, EmptyPayloadV1UnlocksAndUpgradesOnSave) {
    VaultManager vault;
    VaultError error = VaultError::None;
    ASSERT_TRUE(vault.create(vault_path(), password_, error));
    const vaultx::storage::VaultHeader header = vault.header();
    vault.lock();

    vaultx::storage::VaultPayload legacy;
    SecureByteBuffer plaintext;
    vaultx::storage::StorageError storage_error = vaultx::storage::StorageError::None;
    ASSERT_TRUE(vaultx::storage::serialize_payload(legacy, plaintext, storage_error));
    ASSERT_TRUE(install_payload(vault_path(), header, plaintext, password_, 0));

    ASSERT_TRUE(vault.unlock(vault_path(), password_, error)) << vaultx::app::vault_error_name(error);
    EXPECT_EQ(vault.credential_count(), 0u);

    vaultx::RecordID id{};
    ASSERT_TRUE(vault.add_credential(input("GitHub", "https://github.com", "alice", "p"), id, error));
    vault.lock();

    // The file now holds payload version 2 with one record.
    vaultx::storage::LoadedVault loaded;
    ASSERT_TRUE(vaultx::storage::load_vault_file(vault_path(), loaded, storage_error));

    vaultx::crypto::KdfParameters parameters;
    parameters.algorithm = loaded.header.kdf_algorithm;
    parameters.profile = loaded.header.kdf_profile;
    parameters.ops_limit = loaded.header.ops_limit;
    parameters.mem_limit = loaded.header.mem_limit;
    parameters.salt = loaded.header.salt;
    vaultx::SecretKey key;
    std::string kdf_error;
    ASSERT_TRUE(vaultx::crypto::derive_key(password_, parameters, key, kdf_error));
    const auto aad = vaultx::storage::encode_header(loaded.header);
    SecureByteBuffer decrypted;
    vaultx::crypto::CipherError cipher_error = vaultx::crypto::CipherError::None;
    ASSERT_TRUE(vaultx::crypto::decrypt_authenticated(
        key, loaded.header.nonce, loaded.ciphertext.data(), loaded.ciphertext.size(), aad.data(),
        aad.size(), decrypted, cipher_error));
    ASSERT_GE(decrypted.size(), 2u);
    EXPECT_EQ(decrypted.data()[0], 2);

    ASSERT_TRUE(vault.unlock(vault_path(), password_, error));
    EXPECT_EQ(vault.credential_count(), 1u);
    EXPECT_TRUE(vault.get_credential(id, error).has_value());
}

TEST_F(CredentialCrudTest, ListReturnsEveryRecordSortedById) {
    VaultManager vault;
    VaultError error = VaultError::None;
    ASSERT_TRUE(vault.create(vault_path(), password_, error));

    std::vector<vaultx::RecordID> ids;
    for (const char* host : {"github.com", "gitlab.com", "example.com"}) {
        vaultx::RecordID id{};
        ASSERT_TRUE(vault.add_credential(input(host, std::string("https://") + host, "u", "p"), id,
                                         error));
        ids.push_back(id);
    }

    const auto views = vault.list_credentials(error);
    ASSERT_EQ(views.size(), 3u);
    for (std::size_t i = 1; i < views.size(); ++i) {
        EXPECT_LT(views[i - 1].id, views[i].id);
    }
}

TEST_F(CredentialCrudTest, LockedManagerRejectsEveryOperation) {
    VaultManager vault;
    VaultError error = VaultError::None;
    vaultx::RecordID id{};

    EXPECT_FALSE(vault.add_credential(input("GitHub", "https://github.com", "u", "p"), id, error));
    EXPECT_EQ(error, VaultError::Locked);
    EXPECT_FALSE(vault.get_credential(id, error).has_value());
    EXPECT_EQ(error, VaultError::Locked);
    EXPECT_TRUE(vault.list_credentials(error).empty());
    EXPECT_TRUE(vault.recent_credentials().empty());
    EXPECT_EQ(vault.credential_count(), 0u);
}

}  // namespace
