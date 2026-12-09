#include "app/VaultManager.hpp"

#include <algorithm>
#include <cctype>
#include <exception>
#include <utility>

#include "crypto/Cipher.hpp"
#include "crypto/KeyDerivation.hpp"
#include "models/ServiceKey.hpp"
#include "storage/CredentialPayload.hpp"
#include "storage/FileIO.hpp"
#include "storage/VaultFile.hpp"

namespace vaultx::app {

namespace {

VaultError map_storage_error(storage::StorageError error) noexcept {
    switch (error) {
        case storage::StorageError::None:
            return VaultError::None;
        case storage::StorageError::NotFound:
            return VaultError::VaultMissing;
        case storage::StorageError::BadMagic:
        case storage::StorageError::TruncatedFile:
        case storage::StorageError::InvalidHeader:
        case storage::StorageError::InvalidLength:
        case storage::StorageError::InvalidPayload:
        case storage::StorageError::FileTooLarge:
            return VaultError::MalformedVault;
        case storage::StorageError::UnsupportedVersion:
        case storage::StorageError::UnsupportedKdf:
            return VaultError::UnsupportedFormat;
        default:
            return VaultError::IoFailure;
    }
}

crypto::KdfParameters kdf_parameters_from_header(const storage::VaultHeader& header) {
    crypto::KdfParameters parameters;
    parameters.algorithm = header.kdf_algorithm;
    parameters.profile = header.kdf_profile;
    parameters.ops_limit = header.ops_limit;
    parameters.mem_limit = header.mem_limit;
    parameters.salt = header.salt;
    return parameters;
}

std::string trim_ascii(std::string_view text) {
    const auto is_space = [](unsigned char c) {
        return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v';
    };
    std::size_t begin = 0;
    while (begin < text.size() && is_space(static_cast<unsigned char>(text[begin]))) {
        ++begin;
    }
    std::size_t end = text.size();
    while (end > begin && is_space(static_cast<unsigned char>(text[end - 1]))) {
        --end;
    }
    return std::string(text.substr(begin, end - begin));
}

CredentialView make_view(const CredentialRecord& record) {
    CredentialView view;
    view.id = record.id;
    view.service_name = record.service_name;
    view.service_key = record.service_key;
    view.url = record.url;
    view.username = record.username;
    view.category = record.category;
    view.notes = record.notes;
    view.created_at = record.created_at;
    view.modified_at = record.modified_at;
    return view;
}

}  // namespace

std::string_view vault_error_name(VaultError error) noexcept {
    switch (error) {
        case VaultError::None:
            return "none";
        case VaultError::VaultExists:
            return "vault already exists";
        case VaultError::VaultMissing:
            return "vault not found";
        case VaultError::IoFailure:
            return "file operation failed";
        case VaultError::MalformedVault:
            return "vault file is malformed";
        case VaultError::UnsupportedFormat:
            return "vault format is not supported";
        case VaultError::InvalidParameters:
            return "invalid vault parameters";
        case VaultError::AuthenticationFailed:
            return "unlock failed";
        case VaultError::KdfFailure:
            return "key derivation failed";
        case VaultError::Locked:
            return "vault is locked";
        case VaultError::SaveFailed:
            return "vault save failed";
        case VaultError::InvalidCredential:
            return "credential is invalid";
        case VaultError::NotFound:
            return "credential not found";
        case VaultError::DuplicateId:
            return "record id already exists";
        case VaultError::IndexFailure:
            return "index update failed";
        case VaultError::RecoveryFailed:
            return "committed vault could not be reloaded; vault locked";
    }
    return "unknown vault error";
}

VaultManager::~VaultManager() {
    lock();
}

// ---------------------------------------------------------------------------
// Lifecycle
// ---------------------------------------------------------------------------

bool VaultManager::create(const std::filesystem::path& path, const SecureText& password,
                          VaultError& error) {
    return create_with_parameters(path, password, crypto::kKdfProfileInteractive, error);
}

bool VaultManager::create(const std::filesystem::path& path, const SecureText& password,
                          std::uint8_t kdf_profile, VaultError& error) {
    return create_with_parameters(path, password, kdf_profile, error);
}

bool VaultManager::create_with_parameters(const std::filesystem::path& path,
                                          const SecureText& password,
                                          std::uint8_t kdf_profile, VaultError& error) {
    error = VaultError::None;
    lock();

    if (path.empty()) {
        error = VaultError::InvalidParameters;
        return false;
    }
    if (storage::file_exists(path)) {
        error = VaultError::VaultExists;
        return false;
    }

    const auto parameters = crypto::make_kdf_parameters(kdf_profile);
    if (!parameters.has_value()) {
        error = VaultError::InvalidParameters;
        return false;
    }

    SecretKey key;
    std::string kdf_error;
    if (!crypto::derive_key(password, *parameters, key, kdf_error)) {
        error = VaultError::KdfFailure;
        return false;
    }

    storage::VaultHeader header;
    header.kdf_algorithm = parameters->algorithm;
    header.kdf_profile = parameters->profile;
    header.ops_limit = parameters->ops_limit;
    header.mem_limit = parameters->mem_limit;
    header.salt = parameters->salt;
    header.record_count = 0;

    SecureByteBuffer plaintext;
    storage::StorageError storage_error = storage::StorageError::None;
    const std::vector<const CredentialRecord*> no_records;
    if (!storage::serialize_payload_v2(no_records, plaintext, storage_error)) {
        error = VaultError::InvalidParameters;
        return false;
    }

    std::unique_ptr<VaultSession> session;
    try {
        session = std::make_unique<VaultSession>();
    } catch (const std::exception&) {
        error = VaultError::IndexFailure;
        return false;
    }

    path_ = path;
    key_ = std::move(key);

    if (!encrypt_and_store(header, plaintext, error, nullptr)) {
        path_.clear();
        key_.clear();
        return false;
    }

    session_ = std::move(session);
    unlocked_ = true;
    return true;
}

bool VaultManager::unlock(const std::filesystem::path& path, const SecureText& password,
                          VaultError& error) {
    error = VaultError::None;
    lock();

    storage::LoadedVault loaded;
    storage::StorageError storage_error = storage::StorageError::None;
    if (!storage::load_vault_file(path, loaded, storage_error)) {
        error = map_storage_error(storage_error);
        return false;
    }

    const crypto::KdfParameters parameters = kdf_parameters_from_header(loaded.header);
    if (!crypto::valid_kdf_parameters(parameters)) {
        error = VaultError::UnsupportedFormat;
        return false;
    }

    SecretKey key;
    std::string kdf_error;
    if (!crypto::derive_key(password, parameters, key, kdf_error)) {
        error = VaultError::KdfFailure;
        return false;
    }

    const auto aad = storage::encode_header(loaded.header);
    SecureByteBuffer plaintext;
    crypto::CipherError cipher_error = crypto::CipherError::None;
    if (!crypto::decrypt_authenticated(key, loaded.header.nonce, loaded.ciphertext.data(),
                                       loaded.ciphertext.size(), aad.data(), aad.size(),
                                       plaintext, cipher_error)) {
        error = VaultError::AuthenticationFailed;
        return false;
    }

    storage::ParsedPayload parsed;
    if (!storage::parse_payload_any(plaintext.data(), plaintext.size(), parsed, storage_error)) {
        error = map_storage_error(storage_error);
        if (error == VaultError::None) {
            error = VaultError::MalformedVault;
        }
        return false;
    }
    if (parsed.records.size() != loaded.header.record_count) {
        error = VaultError::MalformedVault;
        return false;
    }

    std::unique_ptr<VaultSession> session;
    try {
        session = std::make_unique<VaultSession>();
        if (!session->build(std::move(parsed.records))) {
            error = VaultError::MalformedVault;
            return false;
        }
    } catch (const std::exception&) {
        error = VaultError::IndexFailure;
        return false;
    }

    path_ = path;
    header_ = loaded.header;
    key_ = std::move(key);
    session_ = std::move(session);
    unlocked_ = true;
    return true;
}

bool VaultManager::save(VaultError& error, storage::ReplaceDurability* durability) {
    error = VaultError::None;
    if (!unlocked_ || session_ == nullptr) {
        error = VaultError::Locked;
        return false;
    }
    return persist_records(projected_records(nullptr, nullptr), error, durability);
}

void VaultManager::lock() noexcept {
    session_.reset();
    key_.clear();
    header_ = storage::VaultHeader{};
    path_.clear();
    unlocked_ = false;
}

std::size_t VaultManager::credential_count() const noexcept {
    return session_ == nullptr ? 0 : session_->record_count();
}

// ---------------------------------------------------------------------------
// CRUD
// ---------------------------------------------------------------------------

bool VaultManager::make_record(const CredentialInput& input, const RecordID& id,
                               std::uint64_t created_at, CredentialRecord& out,
                               VaultError& error) const {
    const std::string service_name = trim_ascii(input.service_name);
    if (service_name.empty()) {
        error = VaultError::InvalidCredential;
        return false;
    }
    if (input.password.empty() || input.password.size() > kMaxPasswordBytes) {
        error = VaultError::InvalidCredential;
        return false;
    }

    const std::string url = trim_ascii(input.url);
    const std::string_view key_source = url.empty() ? std::string_view(service_name) : url;
    const ServiceKeyResult key = normalize_service_key(key_source);
    if (!key.ok) {
        error = VaultError::InvalidCredential;
        return false;
    }

    CredentialRecord record;
    record.id = id;
    record.service_name = service_name;
    record.service_key = key.key;
    record.url = url;
    record.username = input.username;
    record.password.assign(input.password.view());
    record.category = input.category;
    record.notes = input.notes;
    record.created_at = created_at;
    record.modified_at = current_timestamp_seconds();
    if (record.modified_at < created_at) {
        record.modified_at = created_at;
    }

    const CredentialRecordValidation validation = validate_credential_record(record);
    if (!validation.ok) {
        error = VaultError::InvalidCredential;
        return false;
    }

    out = std::move(record);
    return true;
}

std::vector<const CredentialRecord*> VaultManager::projected_records(
    const RecordID* replaced, const CredentialRecord* replacement) const {
    std::vector<const CredentialRecord*> records;
    if (session_ == nullptr) {
        return records;
    }

    session_->for_each_record([&records, replaced, replacement](const RecordID& id,
                                                                const CredentialRecord& record) {
        if (replaced != nullptr && id == *replaced) {
            if (replacement != nullptr) {
                records.push_back(replacement);
            }
            return;
        }
        records.push_back(&record);
    });

    if (replaced == nullptr && replacement != nullptr) {
        records.push_back(replacement);
    }

    // Stable order keeps the payload deterministic for a given record set.
    std::sort(records.begin(), records.end(),
              [](const CredentialRecord* left, const CredentialRecord* right) {
                  return left->id < right->id;
              });
    return records;
}

bool VaultManager::encrypt_and_store(storage::VaultHeader header,
                                     const SecureByteBuffer& plaintext, VaultError& error,
                                     storage::ReplaceDurability* durability) {
    header.ciphertext_length = plaintext.size() + crypto::kAeadTagBytes;

    std::string nonce_error;
    if (!crypto::random_nonce_distinct(header_.nonce, header.nonce, nonce_error)) {
        error = VaultError::InvalidParameters;
        return false;
    }

    const auto aad = storage::encode_header(header);
    SecureByteBuffer ciphertext;
    crypto::CipherError cipher_error = crypto::CipherError::None;
    if (!crypto::encrypt_authenticated(key_, header.nonce, plaintext.data(), plaintext.size(),
                                       aad.data(), aad.size(), ciphertext, cipher_error)) {
        error = VaultError::SaveFailed;
        return false;
    }

    storage::StorageError storage_error = storage::StorageError::None;
    if (!storage::store_vault_file(path_, header, ciphertext.data(), ciphertext.size(),
                                   storage_error, durability)) {
        error = VaultError::SaveFailed;
        return false;
    }

    header_ = header;
    return true;
}

bool VaultManager::persist_records(const std::vector<const CredentialRecord*>& records,
                                   VaultError& error,
                                   storage::ReplaceDurability* durability) {
    if (records.size() > storage::kMaxRecordCount) {
        error = VaultError::InvalidCredential;
        return false;
    }

    SecureByteBuffer plaintext;
    storage::StorageError storage_error = storage::StorageError::None;
    if (!storage::serialize_payload_v2(records, plaintext, storage_error)) {
        error = VaultError::InvalidCredential;
        return false;
    }

    storage::VaultHeader header = header_;
    header.record_count = static_cast<std::uint32_t>(records.size());
    return encrypt_and_store(header, plaintext, error, durability);
}

bool VaultManager::reload_from_disk(VaultError& error) {
    storage::LoadedVault loaded;
    storage::StorageError storage_error = storage::StorageError::None;
    if (!storage::load_vault_file(path_, loaded, storage_error)) {
        error = map_storage_error(storage_error);
        return false;
    }

    const auto aad = storage::encode_header(loaded.header);
    SecureByteBuffer plaintext;
    crypto::CipherError cipher_error = crypto::CipherError::None;
    if (!crypto::decrypt_authenticated(key_, loaded.header.nonce, loaded.ciphertext.data(),
                                       loaded.ciphertext.size(), aad.data(), aad.size(),
                                       plaintext, cipher_error)) {
        error = VaultError::AuthenticationFailed;
        return false;
    }

    storage::ParsedPayload parsed;
    if (!storage::parse_payload_any(plaintext.data(), plaintext.size(), parsed, storage_error)) {
        error = VaultError::MalformedVault;
        return false;
    }
    if (parsed.records.size() != loaded.header.record_count) {
        error = VaultError::MalformedVault;
        return false;
    }

    auto session = std::make_unique<VaultSession>();
    if (!session->build(std::move(parsed.records))) {
        error = VaultError::IndexFailure;
        return false;
    }

    header_ = loaded.header;
    session_ = std::move(session);
    return true;
}

bool VaultManager::recover_after_commit(VaultError& error) {
    VaultError reload_error = VaultError::None;
    if (reload_from_disk(reload_error)) {
        error = VaultError::None;  // committed file is now mirrored in memory
        return true;
    }
    lock();
    error = VaultError::RecoveryFailed;
    return false;
}

bool VaultManager::add_credential(CredentialInput&& input, RecordID& out_id, VaultError& error,
                                  storage::ReplaceDurability* durability) {
    error = VaultError::None;
    if (!unlocked_ || session_ == nullptr) {
        error = VaultError::Locked;
        return false;
    }

    CredentialRecord record;
    const RecordID id = generate_record_id();
    if (!make_record(input, id, current_timestamp_seconds(), record, error)) {
        return false;
    }
    if (session_->contains(id)) {
        error = VaultError::DuplicateId;
        return false;
    }

    std::vector<const CredentialRecord*> projected = projected_records(nullptr, &record);
    if (!persist_records(projected, error, durability)) {
        return false;
    }

    try {
        if (!session_->insert(std::move(record))) {
            error = VaultError::IndexFailure;
            return recover_after_commit(error);
        }
    } catch (const std::exception&) {
        error = VaultError::IndexFailure;
        return recover_after_commit(error);
    }

    out_id = id;
    return true;
}

bool VaultManager::update_credential(const RecordID& id, CredentialInput&& input,
                                     VaultError& error,
                                     storage::ReplaceDurability* durability) {
    error = VaultError::None;
    if (!unlocked_ || session_ == nullptr) {
        error = VaultError::Locked;
        return false;
    }

    const CredentialRecord* existing = session_->find(id);
    if (existing == nullptr) {
        error = VaultError::NotFound;
        return false;
    }

    CredentialRecord updated;
    if (!make_record(input, id, existing->created_at, updated, error)) {
        return false;
    }

    std::vector<const CredentialRecord*> projected = projected_records(&id, &updated);
    if (!persist_records(projected, error, durability)) {
        return false;
    }

    try {
        if (!session_->update(id, std::move(updated))) {
            error = VaultError::IndexFailure;
            return recover_after_commit(error);
        }
    } catch (const std::exception&) {
        error = VaultError::IndexFailure;
        return recover_after_commit(error);
    }
    return true;
}

bool VaultManager::delete_credential(const RecordID& id, VaultError& error,
                                     storage::ReplaceDurability* durability) {
    error = VaultError::None;
    if (!unlocked_ || session_ == nullptr) {
        error = VaultError::Locked;
        return false;
    }
    if (session_->find(id) == nullptr) {
        error = VaultError::NotFound;
        return false;
    }

    std::vector<const CredentialRecord*> projected = projected_records(&id, nullptr);
    if (!persist_records(projected, error, durability)) {
        return false;
    }

    try {
        if (!session_->remove(id)) {
            error = VaultError::IndexFailure;
            return recover_after_commit(error);
        }
    } catch (const std::exception&) {
        error = VaultError::IndexFailure;
        return recover_after_commit(error);
    }
    return true;
}

std::optional<CredentialView> VaultManager::get_credential(const RecordID& id,
                                                           VaultError& error) {
    error = VaultError::None;
    if (!unlocked_ || session_ == nullptr) {
        error = VaultError::Locked;
        return std::nullopt;
    }
    const CredentialRecord* record = session_->find(id);
    if (record == nullptr) {
        error = VaultError::NotFound;
        return std::nullopt;
    }
    session_->touch(id, current_timestamp_seconds());
    return make_view(*record);
}

bool VaultManager::reveal_password(const RecordID& id, SecureText& out, VaultError& error) {
    error = VaultError::None;
    if (!unlocked_ || session_ == nullptr) {
        error = VaultError::Locked;
        return false;
    }
    const CredentialRecord* record = session_->find(id);
    if (record == nullptr) {
        error = VaultError::NotFound;
        return false;
    }
    out.assign(record->password.view());
    session_->touch(id, current_timestamp_seconds());
    return true;
}

std::vector<CredentialView> VaultManager::list_credentials(VaultError& error) const {
    error = VaultError::None;
    std::vector<CredentialView> views;
    if (!unlocked_ || session_ == nullptr) {
        error = VaultError::Locked;
        return views;
    }
    std::vector<const CredentialRecord*> records;
    session_->for_each_record([&records](const RecordID&, const CredentialRecord& record) {
        records.push_back(&record);
    });
    std::sort(records.begin(), records.end(),
              [](const CredentialRecord* left, const CredentialRecord* right) {
                  return left->id < right->id;
              });
    views.reserve(records.size());
    for (const CredentialRecord* record : records) {
        views.push_back(make_view(*record));
    }
    return views;
}

std::vector<RecordID> VaultManager::find_by_service(std::string_view service_key,
                                                    VaultError& error) const {
    error = VaultError::None;
    if (!unlocked_ || session_ == nullptr) {
        error = VaultError::Locked;
        return {};
    }
    return session_->ids_for_service(service_key);
}

std::vector<std::string> VaultManager::autocomplete_service(std::string_view prefix,
                                                            std::size_t limit,
                                                            VaultError& error) const {
    error = VaultError::None;
    if (!unlocked_ || session_ == nullptr) {
        error = VaultError::Locked;
        return {};
    }
    return session_->autocomplete(prefix, limit);
}

std::vector<RecentEntry> VaultManager::recent_credentials() const {
    if (session_ == nullptr) {
        return {};
    }
    return session_->recent();
}

}  // namespace vaultx::app
