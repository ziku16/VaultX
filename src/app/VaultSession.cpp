#include "app/VaultSession.hpp"

#include <utility>

namespace vaultx::app {

bool VaultSession::build(std::vector<CredentialRecord>&& records) {
    clear();
    for (CredentialRecord& record : records) {
        if (!insert(std::move(record))) {
            clear();
            return false;
        }
    }
    return true;
}

bool VaultSession::insert(CredentialRecord&& record) {
    const CredentialRecordValidation validation = validate_credential_record(record);
    if (!validation.ok) {
        return false;
    }

    const RecordID id = record.id;
    const std::string service_key = record.service_key;

    if (!records_.insert(id, std::move(record))) {
        return false;
    }
    if (!trie_.insert(service_key, id)) {
        records_.remove(id);
        return false;
    }
    return true;
}

bool VaultSession::update(const RecordID& id, CredentialRecord&& updated) {
    if (updated.id != id) {
        return false;
    }
    const CredentialRecordValidation validation = validate_credential_record(updated);
    if (!validation.ok) {
        return false;
    }

    CredentialRecord* existing = records_.search(id);
    if (existing == nullptr) {
        return false;
    }

    const std::string old_key = existing->service_key;
    const std::string old_name = existing->service_name;
    const std::string new_key = updated.service_key;
    const std::string new_name = updated.service_name;
    const bool key_changed = old_key != new_key;

    if (key_changed) {
        if (!trie_.remove(old_key, id)) {
            return false;
        }
        if (!trie_.insert(new_key, id)) {
            trie_.insert(old_key, id);  // restore the old index entry
            return false;
        }
    }

    if (!records_.update(id, std::move(updated))) {
        if (key_changed) {
            trie_.remove(new_key, id);
            trie_.insert(old_key, id);
        }
        return false;
    }

    if (old_name != new_name) {
        recent_.refresh_service_name(id, new_name);
    }
    return true;
}

bool VaultSession::remove(const RecordID& id) {
    const CredentialRecord* existing = records_.search(id);
    if (existing == nullptr) {
        return false;
    }
    const std::string service_key = existing->service_key;

    if (!trie_.remove(service_key, id)) {
        return false;
    }
    if (!records_.remove(id)) {
        trie_.insert(service_key, id);  // restore the index entry
        return false;
    }
    recent_.remove(id);
    return true;
}

const CredentialRecord* VaultSession::find(const RecordID& id) const {
    return records_.search(id);
}

bool VaultSession::contains(const RecordID& id) const {
    return records_.contains(id);
}

std::size_t VaultSession::record_count() const noexcept {
    return records_.size();
}

bool VaultSession::empty() const noexcept {
    return records_.empty();
}

void VaultSession::touch(const RecordID& id, std::uint64_t timestamp) {
    const CredentialRecord* record = records_.search(id);
    if (record == nullptr) {
        return;
    }
    recent_.access_record(id, record->service_name, timestamp);
}

std::vector<RecentEntry> VaultSession::recent() const {
    return recent_.get_recent_list();
}

std::vector<RecordID> VaultSession::ids_for_service(std::string_view service_key) const {
    std::vector<RecordID> ids;
    trie_.search(service_key, ids);
    return ids;
}

std::vector<std::string> VaultSession::autocomplete(std::string_view prefix,
                                                    std::size_t limit) const {
    return trie_.autocomplete(prefix, limit);
}

void VaultSession::clear() noexcept {
    records_.clear();
    trie_.clear();
    recent_.clear();
}

}  // namespace vaultx::app
