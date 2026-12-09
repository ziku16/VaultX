#pragma once

#include <cstddef>
#include <cstdint>

#include "models/Ids.hpp"

namespace vaultx {

/// FNV-1a 64-bit hash over the 16 ID bytes (PRD section 7, DSA 1).
struct Fnv1aHash {
    std::size_t operator()(const RecordID& key) const noexcept;
};

/// Custom hash table with separate chaining and manual bucket storage.
///
/// The template parameter `Hash` exists so tests can force collisions with a
/// constant hash. Production code uses the default `Fnv1aHash`.
///
/// The value type is expected to be move-only when it holds sensitive data;
/// the table never copies a value.
template <typename V, typename Hash = Fnv1aHash>
class HashTable {
public:
    static constexpr std::size_t kDefaultCapacity = 16;
    static constexpr std::size_t kMinCapacity = 8;
    static constexpr double kMaxLoadFactor = 0.75;

    explicit HashTable(std::size_t initial_capacity = kDefaultCapacity);
    ~HashTable();

    HashTable(const HashTable&) = delete;
    HashTable& operator=(const HashTable&) = delete;
    HashTable(HashTable&& other) noexcept;
    HashTable& operator=(HashTable&& other) noexcept;

    /// Insert a new key. Returns false for a duplicate key (stored value stays).
    bool insert(const RecordID& key, V&& value);

    /// Return the stored value, or nullptr when the key is absent.
    V* search(const RecordID& key) noexcept;
    const V* search(const RecordID& key) const noexcept;

    /// Replace the value of an existing key. Returns false when absent.
    bool update(const RecordID& key, V&& value);

    /// Remove a key. Returns false when absent.
    bool remove(const RecordID& key);

    bool contains(const RecordID& key) const noexcept;

    std::size_t size() const noexcept { return size_; }
    std::size_t capacity() const noexcept { return capacity_; }
    bool empty() const noexcept { return size_ == 0; }
    double load_factor() const noexcept;

    /// Remove every entry and release all chain nodes.
    void clear() noexcept;

    /// Rebuild the bucket array with at least `new_capacity` buckets.
    /// Returns false when `new_capacity` is smaller than the current size.
    bool rehash(std::size_t new_capacity);

    /// Longest bucket chain; useful for collision demonstrations.
    std::size_t longest_chain() const noexcept;

    /// Visit every entry. `fn` takes (const RecordID&, const V&).
    template <typename Fn>
    void for_each(Fn&& fn) const {
        for (std::size_t bucket = 0; bucket < capacity_; ++bucket) {
            for (const Node* node = buckets_[bucket]; node != nullptr; node = node->next) {
                fn(node->key, node->value);
            }
        }
    }

private:
    struct Node {
        RecordID key;
        V value;
        Node* next;
    };

    Node* find_node(const RecordID& key) const noexcept;
    static std::size_t normalize_capacity(std::size_t requested) noexcept;
    void release_nodes() noexcept;

    Node** buckets_ = nullptr;
    std::size_t capacity_ = 0;
    std::size_t size_ = 0;
    Hash hash_;
};

// ---------------------------------------------------------------------------
// Implementation (header-only template)
// ---------------------------------------------------------------------------

template <typename V, typename Hash>
HashTable<V, Hash>::HashTable(std::size_t initial_capacity)
    : capacity_(normalize_capacity(initial_capacity)) {
    buckets_ = new Node*[capacity_]();
}

template <typename V, typename Hash>
HashTable<V, Hash>::~HashTable() {
    release_nodes();
    delete[] buckets_;
}

template <typename V, typename Hash>
HashTable<V, Hash>::HashTable(HashTable&& other) noexcept
    : buckets_(other.buckets_),
      capacity_(other.capacity_),
      size_(other.size_),
      hash_(other.hash_) {
    other.buckets_ = nullptr;
    other.capacity_ = 0;
    other.size_ = 0;
}

template <typename V, typename Hash>
HashTable<V, Hash>& HashTable<V, Hash>::operator=(HashTable&& other) noexcept {
    if (this != &other) {
        release_nodes();
        delete[] buckets_;
        buckets_ = other.buckets_;
        capacity_ = other.capacity_;
        size_ = other.size_;
        hash_ = other.hash_;
        other.buckets_ = nullptr;
        other.capacity_ = 0;
        other.size_ = 0;
    }
    return *this;
}

template <typename V, typename Hash>
std::size_t HashTable<V, Hash>::normalize_capacity(std::size_t requested) noexcept {
    std::size_t capacity = kMinCapacity;
    while (capacity < requested) {
        const std::size_t doubled = capacity * 2;
        if (doubled <= capacity) {
            return capacity;  // overflow guard
        }
        capacity = doubled;
    }
    return capacity;
}

template <typename V, typename Hash>
typename HashTable<V, Hash>::Node* HashTable<V, Hash>::find_node(const RecordID& key) const noexcept {
    if (capacity_ == 0) {
        return nullptr;
    }
    const std::size_t bucket = hash_(key) % capacity_;
    for (Node* node = buckets_[bucket]; node != nullptr; node = node->next) {
        if (node->key == key) {
            return node;
        }
    }
    return nullptr;
}

template <typename V, typename Hash>
bool HashTable<V, Hash>::insert(const RecordID& key, V&& value) {
    if (find_node(key) != nullptr) {
        return false;
    }

    const std::size_t threshold = (capacity_ * 3) / 4;
    if (size_ + 1 > threshold) {
        if (!rehash(capacity_ * 2)) {
            return false;
        }
    }

    const std::size_t bucket = hash_(key) % capacity_;
    Node* node = new Node{key, std::move(value), buckets_[bucket]};
    buckets_[bucket] = node;
    ++size_;
    return true;
}

template <typename V, typename Hash>
V* HashTable<V, Hash>::search(const RecordID& key) noexcept {
    Node* node = find_node(key);
    return node == nullptr ? nullptr : &node->value;
}

template <typename V, typename Hash>
const V* HashTable<V, Hash>::search(const RecordID& key) const noexcept {
    const Node* node = find_node(key);
    return node == nullptr ? nullptr : &node->value;
}

template <typename V, typename Hash>
bool HashTable<V, Hash>::update(const RecordID& key, V&& value) {
    Node* node = find_node(key);
    if (node == nullptr) {
        return false;
    }
    node->value = std::move(value);
    return true;
}

template <typename V, typename Hash>
bool HashTable<V, Hash>::remove(const RecordID& key) {
    if (capacity_ == 0) {
        return false;
    }
    const std::size_t bucket = hash_(key) % capacity_;

    Node* previous = nullptr;
    for (Node* node = buckets_[bucket]; node != nullptr; node = node->next) {
        if (node->key == key) {
            if (previous == nullptr) {
                buckets_[bucket] = node->next;
            } else {
                previous->next = node->next;
            }
            delete node;  // value destructor zeroes sensitive storage
            --size_;
            return true;
        }
        previous = node;
    }
    return false;
}

template <typename V, typename Hash>
bool HashTable<V, Hash>::contains(const RecordID& key) const noexcept {
    return find_node(key) != nullptr;
}

template <typename V, typename Hash>
double HashTable<V, Hash>::load_factor() const noexcept {
    if (capacity_ == 0) {
        return 0.0;
    }
    return static_cast<double>(size_) / static_cast<double>(capacity_);
}

template <typename V, typename Hash>
void HashTable<V, Hash>::clear() noexcept {
    release_nodes();
    size_ = 0;
}

template <typename V, typename Hash>
void HashTable<V, Hash>::release_nodes() noexcept {
    for (std::size_t bucket = 0; bucket < capacity_; ++bucket) {
        Node* node = buckets_[bucket];
        while (node != nullptr) {
            Node* next = node->next;
            delete node;
            node = next;
        }
        buckets_[bucket] = nullptr;
    }
}

template <typename V, typename Hash>
bool HashTable<V, Hash>::rehash(std::size_t new_capacity) {
    if (new_capacity < size_) {
        return false;
    }
    const std::size_t target = normalize_capacity(new_capacity);
    if (target == capacity_) {
        return true;
    }

    Node** fresh = new Node*[target]();
    for (std::size_t bucket = 0; bucket < capacity_; ++bucket) {
        Node* node = buckets_[bucket];
        while (node != nullptr) {
            Node* next = node->next;
            const std::size_t target_bucket = hash_(node->key) % target;
            node->next = fresh[target_bucket];
            fresh[target_bucket] = node;
            node = next;
        }
    }

    delete[] buckets_;
    buckets_ = fresh;
    capacity_ = target;
    return true;
}

template <typename V, typename Hash>
std::size_t HashTable<V, Hash>::longest_chain() const noexcept {
    std::size_t longest = 0;
    for (std::size_t bucket = 0; bucket < capacity_; ++bucket) {
        std::size_t length = 0;
        for (const Node* node = buckets_[bucket]; node != nullptr; node = node->next) {
            ++length;
        }
        if (length > longest) {
            longest = length;
        }
    }
    return longest;
}

}  // namespace vaultx
