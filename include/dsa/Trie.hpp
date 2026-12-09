#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "models/Ids.hpp"

namespace vaultx {

/// Custom prefix tree for normalized service keys (PRD section 7, DSA 2).
///
/// Each node keeps a sorted dynamic array of `{character, child}` entries and
/// finds a child by binary search. A terminal node owns the list of record IDs
/// that share the key. Keys are normalized on every call, so callers may pass a
/// URL, a bare host or mixed case. No library trie and no associative container.
class Trie {
public:
    Trie();
    ~Trie();

    Trie(const Trie&) = delete;
    Trie& operator=(const Trie&) = delete;

    /// Insert a record ID for a normalized key. Returns false for an invalid or
    /// empty key, and for an ignored duplicate `(key, id)` pair.
    bool insert(std::string_view raw_key, const RecordID& id);

    /// Exact lookup. Fills `out` with every ID stored at the key.
    /// Returns false when the key is invalid or absent.
    bool search(std::string_view raw_key, std::vector<RecordID>& out) const;

    /// True when at least one stored key starts with the prefix.
    bool starts_with(std::string_view raw_prefix) const;

    /// Lexicographically sorted full keys under the prefix, at most `limit`.
    /// An empty prefix starts at the root; `limit` 0 returns nothing.
    std::vector<std::string> autocomplete(std::string_view raw_prefix, std::size_t limit) const;

    /// Remove one ID. Returns false when the key or the pair is absent.
    /// Prunes nodes that have no IDs and no children.
    bool remove(std::string_view raw_key, const RecordID& id);

    /// Free the whole tree below the root.
    void clear() noexcept;

    /// Number of stored (key, ID) pairs.
    std::size_t size() const noexcept { return id_count_; }

    /// Allocated nodes, including the root. Useful for pruning demonstrations.
    std::size_t node_count() const noexcept;

private:
    struct Node;

    struct Child {
        unsigned char character;
        Node* child;
    };

    static Node* make_node();
    static void free_node(Node* node) noexcept;
    static std::size_t child_index(const Node* node, unsigned char character) noexcept;
    static void child_insert(Node* node, unsigned char character, Node* child);
    static void child_grow(Node* node);
    static void child_remove_at(Node* node, std::size_t index) noexcept;
    static std::size_t count_nodes(const Node* node) noexcept;
    static void collect(const Node* node, const std::string& prefix, std::size_t limit,
                        std::vector<std::string>& out);

    /// Walk to the node for `key`. Returns nullptr when the path is missing.
    Node* find_node(const std::string& key) const noexcept;

    Node* root_ = nullptr;
    std::size_t id_count_ = 0;
};

}  // namespace vaultx
