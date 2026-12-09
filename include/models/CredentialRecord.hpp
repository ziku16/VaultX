#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

#include "crypto/SecureMemory.hpp"
#include "models/Ids.hpp"

namespace vaultx {

/// Field limits for one credential (PRD section 3.2).
/// Values are byte counts. The PRD gives no exact numbers, so these are
/// conservative limits: they exceed any realistic entry, keep one record well
/// under 8 KiB, and make hostile length fields easy to reject.
inline constexpr std::size_t kMaxServiceNameBytes = 256;
inline constexpr std::size_t kMaxServiceKeyBytes = 253;  // DNS name limit
inline constexpr std::size_t kMaxUrlBytes = 2048;
inline constexpr std::size_t kMaxUsernameBytes = 256;
inline constexpr std::size_t kMaxPasswordBytes = 512;
inline constexpr std::size_t kMaxCategoryBytes = 64;
inline constexpr std::size_t kMaxNotesBytes = 4096;

/// Timestamps are Unix seconds. Values after 2100-01-01 are rejected.
inline constexpr std::uint64_t kMaxTimestamp = 4102444800ULL;

/// Smallest possible serialized record: id, two timestamps, seven empty fields.
inline constexpr std::size_t kMinSerializedRecordBytes = 60;

/// One stored credential. Move-only because it owns the password.
///
/// The password is the only secret. Service name, key, URL, username, category
/// and notes are ordinary data: they must not enter logs either, but the
/// storage format treats them as payload content, not index keys.
struct CredentialRecord {
    RecordID id{};
    std::string service_name;  ///< display name, UTF-8
    std::string service_key;   ///< normalized host, used by the Trie
    std::string url;
    std::string username;
    SecureText password;
    std::string category;
    std::string notes;
    std::uint64_t created_at = 0;   ///< Unix seconds
    std::uint64_t modified_at = 0;  ///< Unix seconds, never before created_at

    CredentialRecord() = default;
    ~CredentialRecord() = default;

    CredentialRecord(const CredentialRecord&) = delete;
    CredentialRecord& operator=(const CredentialRecord&) = delete;
    CredentialRecord(CredentialRecord&&) noexcept = default;
    CredentialRecord& operator=(CredentialRecord&&) noexcept = default;

    std::size_t password_size() const noexcept { return password.size(); }
};

enum class CredentialError : std::uint8_t {
    None = 0,
    InvalidId,
    EmptyServiceName,
    ServiceNameTooLong,
    InvalidServiceKey,
    UrlTooLong,
    UsernameTooLong,
    EmptyPassword,
    PasswordTooLong,
    CategoryTooLong,
    NotesTooLong,
    InvalidTimestamp,
    ControlCharacter,
};

std::string_view credential_error_name(CredentialError error) noexcept;

struct CredentialRecordValidation {
    bool ok = false;
    CredentialError error = CredentialError::None;

    explicit operator bool() const noexcept { return ok; }
};

/// Check every field against the model rules. Does not allocate secrets and
/// never copies the password.
CredentialRecordValidation validate_credential_record(const CredentialRecord& record);

/// Seconds since the Unix epoch, from the system clock.
std::uint64_t current_timestamp_seconds() noexcept;

}  // namespace vaultx
