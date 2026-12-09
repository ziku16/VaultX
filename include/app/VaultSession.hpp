#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "dsa/DoublyLinkedList.hpp"
#include "dsa/HashTable.hpp"
#include "dsa/Trie.hpp"
#include "models/CredentialRecord.hpp"

namespace vaultx::app {

/// Non-secret snapshot of a credential for the terminal layer.
/// The password is deliberately absent; use `VaultManager::reveal_password`.
struct CredentialView {
    RecordID id{};
    std::string service_name;
    std::string service_key;
    std::string url;
    std::string username;
    std::string category;
    std::string notes;
    std::uint64_t created_at = 0;
    std::uint64_t modified_at = 0;
};

/// In-memory indexes for one unlocked session.
///
/// The Hash Table owns the canonical records. The Trie indexes normalized
/// service keys, and the doubly linked list holds the recent-access entries.
/// None of these is persistent: the encrypted vault is the source of truth.
///
/// The class is not movable or copyable because the Trie owns a raw root. The
/// manager holds it through `std::unique_ptr` and swaps a fully built session in
/// only after every index is ready.
class VaultSession {
public:
    static constexpr std::size_t kRecentCapacity = 10;

    VaultSession() = default;
    ~VaultSession() = default;

    VaultSession(const VaultSession&) = delete;
    VaultSession& operator=(const VaultSession&) = delete;
    VaultSession(VaultSession&&) = delete;
    VaultSession& operator=(VaultSession&&) = delete;

    /// Replace the indexes with `records`. Returns false and leaves the session
    /// empty when a record is invalid, an ID repeats, or an index insert fails.
    bool build(std::vector<CredentialRecord>&& records);

    /// Add one validated record to the store and the Trie.
    bool insert(CredentialRecord&& record);

    /// Replace an existing record. Keeps its ID and updates the Trie when the
    /// service key changes.
    bool update(const RecordID& id, CredentialRecord&& updated);

    /// Remove a record from the store, the Trie and the recent list.
    bool remove(const RecordID& id);

    const CredentialRecord* find(const RecordID& id) const;
    bool contains(const RecordID& id) const;

    std::size_t record_count() const noexcept;
    bool empty() const noexcept;

    /// Visit every canonical record; used for serialization projections.
    template <typename Fn>
    void for_each_record(Fn&& fn) const {
        records_.for_each(std::forward<Fn>(fn));
    }

    /// Record a view: move the ID to the head of the recent list.
    void touch(const RecordID& id, std::uint64_t timestamp);

    std::vector<RecentEntry> recent() const;
    std::vector<RecordID> ids_for_service(std::string_view service_key) const;
    std::vector<std::string> autocomplete(std::string_view prefix, std::size_t limit) const;

    /// Drop every index entry.
    void clear() noexcept;

private:
    HashTable<CredentialRecord> records_;
    Trie trie_;
    DoublyLinkedList recent_{kRecentCapacity};
};

}  // namespace vaultx::app
