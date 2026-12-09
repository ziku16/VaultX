#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "models/Ids.hpp"

namespace vaultx {

/// One recent-access entry. Contains no password, username or key
/// (PRD section 7, DSA 3).
struct RecentEntry {
    RecordID record_id{};
    std::string service_name;
    std::uint64_t access_time = 0;
};

/// Custom doubly linked list used as the recently accessed list.
/// Nodes are allocated manually; no `std::list`.
class DoublyLinkedList {
public:
    static constexpr std::size_t kDefaultCapacity = 10;

    /// Throws std::invalid_argument when `capacity` is 0.
    explicit DoublyLinkedList(std::size_t capacity = kDefaultCapacity);
    ~DoublyLinkedList();

    DoublyLinkedList(const DoublyLinkedList&) = delete;
    DoublyLinkedList& operator=(const DoublyLinkedList&) = delete;
    DoublyLinkedList(DoublyLinkedList&& other) noexcept;
    DoublyLinkedList& operator=(DoublyLinkedList&& other) noexcept;

    /// Record an access: move an existing ID to the head, or insert a new head
    /// and evict the tail when over capacity. Updates name and access time.
    void access_record(const RecordID& id, std::string_view service_name, std::uint64_t access_time);

    /// Remove one ID. Returns false when it is not in the list.
    bool remove(const RecordID& id);

    /// Update the stored display name without changing the access order.
    /// Used when a credential is renamed. Returns false when the ID is absent.
    bool refresh_service_name(const RecordID& id, std::string_view service_name);

    /// Entry for an ID, or nullptr. O(C) without a handle.
    const RecentEntry* find(const RecordID& id) const noexcept;

    /// Newest first (head to tail).
    std::vector<RecentEntry> get_recent_list() const;

    /// Oldest first (tail to head). Demonstrates reverse traversal.
    std::vector<RecentEntry> get_recent_list_oldest_first() const;

    std::size_t size() const noexcept { return size_; }
    std::size_t capacity() const noexcept { return capacity_; }
    bool empty() const noexcept { return size_ == 0; }

    /// Free every node. Does not change the capacity.
    void clear() noexcept;

private:
    struct Node {
        Node* prev = nullptr;
        Node* next = nullptr;
        RecentEntry entry;
    };

    Node* find_node(const RecordID& id) const noexcept;
    void unlink(Node* node) noexcept;
    void push_front(Node* node) noexcept;

    Node* head_ = nullptr;
    Node* tail_ = nullptr;
    std::size_t size_ = 0;
    std::size_t capacity_ = kDefaultCapacity;
};

}  // namespace vaultx
