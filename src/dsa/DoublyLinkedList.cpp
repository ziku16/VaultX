#include "dsa/DoublyLinkedList.hpp"

#include <stdexcept>
#include <utility>

namespace vaultx {

DoublyLinkedList::DoublyLinkedList(std::size_t capacity) : capacity_(capacity) {
    if (capacity_ == 0) {
        throw std::invalid_argument("DoublyLinkedList capacity must be at least 1");
    }
}

DoublyLinkedList::~DoublyLinkedList() {
    clear();
}

DoublyLinkedList::DoublyLinkedList(DoublyLinkedList&& other) noexcept
    : head_(other.head_), tail_(other.tail_), size_(other.size_), capacity_(other.capacity_) {
    other.head_ = nullptr;
    other.tail_ = nullptr;
    other.size_ = 0;
}

DoublyLinkedList& DoublyLinkedList::operator=(DoublyLinkedList&& other) noexcept {
    if (this != &other) {
        clear();
        head_ = other.head_;
        tail_ = other.tail_;
        size_ = other.size_;
        capacity_ = other.capacity_;
        other.head_ = nullptr;
        other.tail_ = nullptr;
        other.size_ = 0;
    }
    return *this;
}

DoublyLinkedList::Node* DoublyLinkedList::find_node(const RecordID& id) const noexcept {
    for (Node* node = head_; node != nullptr; node = node->next) {
        if (node->entry.record_id == id) {
            return node;
        }
    }
    return nullptr;
}

void DoublyLinkedList::unlink(Node* node) noexcept {
    if (node->prev != nullptr) {
        node->prev->next = node->next;
    } else {
        head_ = node->next;
    }
    if (node->next != nullptr) {
        node->next->prev = node->prev;
    } else {
        tail_ = node->prev;
    }
    node->prev = nullptr;
    node->next = nullptr;
    --size_;
}

void DoublyLinkedList::push_front(Node* node) noexcept {
    node->prev = nullptr;
    node->next = head_;
    if (head_ != nullptr) {
        head_->prev = node;
    }
    head_ = node;
    if (tail_ == nullptr) {
        tail_ = node;
    }
    ++size_;
}

void DoublyLinkedList::access_record(const RecordID& id, std::string_view service_name,
                                     std::uint64_t access_time) {
    Node* existing = find_node(id);
    if (existing != nullptr) {
        unlink(existing);
        existing->entry.service_name = std::string(service_name);
        existing->entry.access_time = access_time;
        push_front(existing);
        return;
    }

    Node* node = new Node();
    node->entry.record_id = id;
    node->entry.service_name = std::string(service_name);
    node->entry.access_time = access_time;
    push_front(node);

    if (size_ > capacity_) {
        Node* oldest = tail_;
        unlink(oldest);
        delete oldest;
    }
}

bool DoublyLinkedList::remove(const RecordID& id) {
    Node* node = find_node(id);
    if (node == nullptr) {
        return false;
    }
    unlink(node);
    delete node;
    return true;
}

bool DoublyLinkedList::refresh_service_name(const RecordID& id, std::string_view service_name) {
    Node* node = find_node(id);
    if (node == nullptr) {
        return false;
    }
    node->entry.service_name = std::string(service_name);
    return true;
}

const RecentEntry* DoublyLinkedList::find(const RecordID& id) const noexcept {
    const Node* node = find_node(id);
    return node == nullptr ? nullptr : &node->entry;
}

std::vector<RecentEntry> DoublyLinkedList::get_recent_list() const {
    std::vector<RecentEntry> entries;
    entries.reserve(size_);
    for (const Node* node = head_; node != nullptr; node = node->next) {
        entries.push_back(node->entry);
    }
    return entries;
}

std::vector<RecentEntry> DoublyLinkedList::get_recent_list_oldest_first() const {
    std::vector<RecentEntry> entries;
    entries.reserve(size_);
    for (const Node* node = tail_; node != nullptr; node = node->prev) {
        entries.push_back(node->entry);
    }
    return entries;
}

void DoublyLinkedList::clear() noexcept {
    Node* node = head_;
    while (node != nullptr) {
        Node* next = node->next;
        delete node;
        node = next;
    }
    head_ = nullptr;
    tail_ = nullptr;
    size_ = 0;
}

}  // namespace vaultx
