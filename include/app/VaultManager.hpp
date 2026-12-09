#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "app/VaultSession.hpp"
#include "crypto/SecureMemory.hpp"
#include "storage/FileIO.hpp"
#include "storage/VaultFormat.hpp"

namespace vaultx::app {

/// Lifecycle and CRUD failure class. Messages never contain passwords or keys.
enum class VaultError : std::uint8_t {
    None = 0,
    VaultExists,
    VaultMissing,
    IoFailure,
    MalformedVault,
    UnsupportedFormat,
    InvalidParameters,
    AuthenticationFailed,
    KdfFailure,
    Locked,
    SaveFailed,
    InvalidCredential,
    NotFound,
    DuplicateId,
    IndexFailure,
    RecoveryFailed,
};

std::string_view vault_error_name(VaultError error) noexcept;

/// User-supplied credential data. The password is move-only.
/// `service_key` is derived from `url` when present, otherwise from
/// `service_name`; both are normalized with the same rules as the Trie.
struct CredentialInput {
    std::string service_name;
    std::string url;
    std::string username;
    SecureText password;
    std::string category;
    std::string notes;
};

/// Owns one vault file, the unlocked session key and the runtime indexes.
///
/// Persistence always happens before the in-memory state changes for a
/// mutation: records are projected into a candidate payload, encrypted and
/// atomically written, and only a successful write is followed by the index
/// update. See `docs/ARCHITECTURE.md` for the full protocol.
class VaultManager {
public:
    VaultManager() = default;
    ~VaultManager();

    VaultManager(const VaultManager&) = delete;
    VaultManager& operator=(const VaultManager&) = delete;

    /// Create a new empty vault. Fails when the file already exists.
    [[nodiscard]] bool create(const std::filesystem::path& path, const SecureText& password,
                              VaultError& error);
    [[nodiscard]] bool create(const std::filesystem::path& path, const SecureText& password,
                              std::uint8_t kdf_profile, VaultError& error);

    /// Open, authenticate and index an existing vault. On failure the manager
    /// stays locked and no partially built session is exposed.
    [[nodiscard]] bool unlock(const std::filesystem::path& path, const SecureText& password,
                              VaultError& error);

    /// Persist the current records without changing them.
    [[nodiscard]] bool save(VaultError& error,
                            storage::ReplaceDurability* durability = nullptr);

    /// Clear the key, session and all indexes.
    void lock() noexcept;

    bool is_unlocked() const noexcept { return unlocked_; }
    const std::filesystem::path& path() const noexcept { return path_; }
    const storage::VaultHeader& header() const noexcept { return header_; }
    std::size_t record_count() const noexcept { return credential_count(); }
    std::size_t credential_count() const noexcept;

    // --- CRUD ---------------------------------------------------------------

    /// Validate, assign a new random ID, persist, then index the record.
    /// The record is not kept in memory if persistence fails.
    [[nodiscard]] bool add_credential(CredentialInput&& input, RecordID& out_id,
                                      VaultError& error,
                                      storage::ReplaceDurability* durability = nullptr);

    /// Replace a record, keeping its ID and creation time. Indexes follow a
    /// changed service key.
    [[nodiscard]] bool update_credential(const RecordID& id, CredentialInput&& input,
                                         VaultError& error,
                                         storage::ReplaceDurability* durability = nullptr);

    /// Remove a record from the vault, the Trie and the recent list.
    [[nodiscard]] bool delete_credential(const RecordID& id, VaultError& error,
                                         storage::ReplaceDurability* durability = nullptr);

    /// Non-secret metadata for one record. Records the access in the recent list.
    [[nodiscard]] std::optional<CredentialView> get_credential(const RecordID& id,
                                                              VaultError& error);

    /// Explicit sensitive read. Copies the password into the caller's buffer.
    [[nodiscard]] bool reveal_password(const RecordID& id, SecureText& out, VaultError& error);

    /// All records as non-secret views, ordered by ID.
    [[nodiscard]] std::vector<CredentialView> list_credentials(VaultError& error) const;

    /// Record IDs for a normalized service key (the Trie normalizes input).
    [[nodiscard]] std::vector<RecordID> find_by_service(std::string_view service_key,
                                                       VaultError& error) const;

    /// Trie autocomplete for service keys.
    [[nodiscard]] std::vector<std::string> autocomplete_service(std::string_view prefix,
                                                               std::size_t limit,
                                                               VaultError& error) const;

    [[nodiscard]] std::vector<RecentEntry> recent_credentials() const;

private:
    [[nodiscard]] bool create_with_parameters(const std::filesystem::path& path,
                                              const SecureText& password,
                                              std::uint8_t kdf_profile, VaultError& error);

    /// Build a validated record from user input. `created_at` is preserved on
    /// update; the modification time is always "now".
    [[nodiscard]] bool make_record(const CredentialInput& input, const RecordID& id,
                                   std::uint64_t created_at, CredentialRecord& out,
                                   VaultError& error) const;

    /// Candidate state for persistence. With `replaced` null, every record is
    /// included plus `replacement` (create). With `replaced` set, that record is
    /// substituted, or skipped when `replacement` is null (delete).
    [[nodiscard]] std::vector<const CredentialRecord*> projected_records(
        const RecordID* replaced, const CredentialRecord* replacement) const;

    /// Serialize, encrypt and atomically write a candidate record set.
    [[nodiscard]] bool persist_records(const std::vector<const CredentialRecord*>& records,
                                       VaultError& error,
                                       storage::ReplaceDurability* durability);

    /// Encrypt `plaintext` and replace the current path. Updates the header only
    /// after the file is replaced.
    [[nodiscard]] bool encrypt_and_store(storage::VaultHeader header,
                                         const SecureByteBuffer& plaintext, VaultError& error,
                                         storage::ReplaceDurability* durability);

    /// Re-read the committed file and rebuild all indexes.
    [[nodiscard]] bool reload_from_disk(VaultError& error);

    /// A post-commit index failure: reload the committed file, or lock and
    /// report that the file is authoritative.
    [[nodiscard]] bool recover_after_commit(VaultError& error);

    std::filesystem::path path_;
    bool unlocked_ = false;
    storage::VaultHeader header_{};
    SecretKey key_;
    std::unique_ptr<VaultSession> session_;
};

}  // namespace vaultx::app
