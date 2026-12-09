#include "models/CredentialRecord.hpp"

#include <chrono>

#include "models/ServiceKey.hpp"

namespace vaultx {

namespace {

bool has_control_character(std::string_view text) noexcept {
    for (const char c : text) {
        const auto byte = static_cast<unsigned char>(c);
        if (byte < 0x20U || byte == 0x7FU) {
            return true;
        }
    }
    return false;
}

bool has_nul(std::string_view text) noexcept {
    for (const char c : text) {
        if (c == '\0') {
            return true;
        }
    }
    return false;
}

CredentialRecordValidation fail(CredentialError error) {
    CredentialRecordValidation result;
    result.ok = false;
    result.error = error;
    return result;
}

}  // namespace

std::string_view credential_error_name(CredentialError error) noexcept {
    switch (error) {
        case CredentialError::None:
            return "none";
        case CredentialError::InvalidId:
            return "record id is invalid";
        case CredentialError::EmptyServiceName:
            return "service name is empty";
        case CredentialError::ServiceNameTooLong:
            return "service name is too long";
        case CredentialError::InvalidServiceKey:
            return "service key is invalid";
        case CredentialError::UrlTooLong:
            return "url is too long";
        case CredentialError::UsernameTooLong:
            return "username is too long";
        case CredentialError::EmptyPassword:
            return "password is empty";
        case CredentialError::PasswordTooLong:
            return "password is too long";
        case CredentialError::CategoryTooLong:
            return "category is too long";
        case CredentialError::NotesTooLong:
            return "notes are too long";
        case CredentialError::InvalidTimestamp:
            return "timestamp is invalid";
        case CredentialError::ControlCharacter:
            return "field contains a control character";
    }
    return "unknown credential error";
}

CredentialRecordValidation validate_credential_record(const CredentialRecord& record) {
    if (is_null_record_id(record.id)) {
        return fail(CredentialError::InvalidId);
    }

    if (record.service_name.empty()) {
        return fail(CredentialError::EmptyServiceName);
    }
    if (record.service_name.size() > kMaxServiceNameBytes) {
        return fail(CredentialError::ServiceNameTooLong);
    }
    if (has_control_character(record.service_name)) {
        return fail(CredentialError::ControlCharacter);
    }

    if (record.service_key.empty() || record.service_key.size() > kMaxServiceKeyBytes) {
        return fail(CredentialError::InvalidServiceKey);
    }
    const ServiceKeyResult normalized = normalize_service_key(record.service_key);
    if (!normalized.ok || normalized.key != record.service_key) {
        return fail(CredentialError::InvalidServiceKey);
    }

    if (record.url.size() > kMaxUrlBytes) {
        return fail(CredentialError::UrlTooLong);
    }
    if (has_control_character(record.url)) {
        return fail(CredentialError::ControlCharacter);
    }

    if (record.username.size() > kMaxUsernameBytes) {
        return fail(CredentialError::UsernameTooLong);
    }
    if (has_nul(record.username)) {
        return fail(CredentialError::ControlCharacter);
    }

    if (record.password.empty()) {
        return fail(CredentialError::EmptyPassword);
    }
    if (record.password.size() > kMaxPasswordBytes) {
        return fail(CredentialError::PasswordTooLong);
    }

    if (record.category.size() > kMaxCategoryBytes) {
        return fail(CredentialError::CategoryTooLong);
    }
    if (has_nul(record.category)) {
        return fail(CredentialError::ControlCharacter);
    }

    if (record.notes.size() > kMaxNotesBytes) {
        return fail(CredentialError::NotesTooLong);
    }
    if (has_nul(record.notes)) {
        return fail(CredentialError::ControlCharacter);
    }

    if (record.created_at == 0 || record.created_at > kMaxTimestamp ||
        record.modified_at == 0 || record.modified_at > kMaxTimestamp ||
        record.modified_at < record.created_at) {
        return fail(CredentialError::InvalidTimestamp);
    }

    CredentialRecordValidation result;
    result.ok = true;
    return result;
}

std::uint64_t current_timestamp_seconds() noexcept {
    const auto now = std::chrono::system_clock::now().time_since_epoch();
    const auto seconds = std::chrono::duration_cast<std::chrono::seconds>(now).count();
    if (seconds <= 0) {
        return 1;
    }
    return static_cast<std::uint64_t>(seconds);
}

}  // namespace vaultx
