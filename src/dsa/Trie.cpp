#include "dsa/Trie.hpp"

#include <algorithm>
#include <utility>

#include "models/ServiceKey.hpp"

namespace vaultx {

struct Trie::Node {
    Child* children = nullptr;
    std::size_t child_count = 0;
    std::size_t child_capacity = 0;
    std::vector<RecordID> ids;
};

Trie::Trie() : root_(make_node()) {}

Trie::~Trie() {
    free_node(root_);
}

Trie::Node* Trie::make_node() {
    return new Node();
}

void Trie::free_node(Node* node) noexcept {
    if (node == nullptr) {
        return;
    }
    for (std::size_t i = 0; i < node->child_count; ++i) {
        free_node(node->children[i].child);
    }
    delete[] node->children;
    delete node;
}

std::size_t Trie::child_index(const Node* node, unsigned char character) noexcept {
    std::size_t low = 0;
    std::size_t high = node->child_count;
    while (low < high) {
        const std::size_t middle = low + (high - low) / 2;
        if (node->children[middle].character < character) {
            low = middle + 1;
        } else {
            high = middle;
        }
    }
    return low;
}

void Trie::child_grow(Node* node) {
    const std::size_t next = node->child_capacity == 0 ? 4 : node->child_capacity * 2;
    Child* fresh = new Child[next];
    for (std::size_t i = 0; i < node->child_count; ++i) {
        fresh[i] = node->children[i];
    }
    delete[] node->children;
    node->children = fresh;
    node->child_capacity = next;
}

void Trie::child_insert(Node* node, unsigned char character, Node* child) {
    if (node->child_count == node->child_capacity) {
        child_grow(node);
    }
    const std::size_t position = child_index(node, character);
    for (std::size_t i = node->child_count; i > position; --i) {
        node->children[i] = node->children[i - 1];
    }
    node->children[position] = Child{character, child};
    ++node->child_count;
}

void Trie::child_remove_at(Node* node, std::size_t index) noexcept {
    for (std::size_t i = index + 1; i < node->child_count; ++i) {
        node->children[i - 1] = node->children[i];
    }
    --node->child_count;
}

Trie::Node* Trie::find_node(const std::string& key) const noexcept {
    Node* node = root_;
    for (const char raw_character : key) {
        const auto character = static_cast<unsigned char>(raw_character);
        const std::size_t position = child_index(node, character);
        if (position == node->child_count || node->children[position].character != character) {
            return nullptr;
        }
        node = node->children[position].child;
    }
    return node;
}

bool Trie::insert(std::string_view raw_key, const RecordID& id) {
    const ServiceKeyResult normalized = normalize_service_key(raw_key);
    if (!normalized.ok) {
        return false;
    }

    Node* node = root_;
    for (const char raw_character : normalized.key) {
        const auto character = static_cast<unsigned char>(raw_character);
        std::size_t position = child_index(node, character);
        if (position == node->child_count || node->children[position].character != character) {
            child_insert(node, character, make_node());
            position = child_index(node, character);
        }
        node = node->children[position].child;
    }

    if (std::find(node->ids.begin(), node->ids.end(), id) != node->ids.end()) {
        return false;
    }
    node->ids.push_back(id);
    ++id_count_;
    return true;
}

bool Trie::search(std::string_view raw_key, std::vector<RecordID>& out) const {
    out.clear();
    const ServiceKeyResult normalized = normalize_service_key(raw_key);
    if (!normalized.ok) {
        return false;
    }

    const Node* node = find_node(normalized.key);
    if (node == nullptr || node->ids.empty()) {
        return false;
    }
    out = node->ids;
    return true;
}

bool Trie::starts_with(std::string_view raw_prefix) const {
    const std::optional<std::string> prefix = normalize_service_prefix(raw_prefix);
    if (!prefix.has_value()) {
        return false;
    }
    return find_node(*prefix) != nullptr;
}

std::vector<std::string> Trie::autocomplete(std::string_view raw_prefix, std::size_t limit) const {
    std::vector<std::string> results;
    const std::optional<std::string> prefix = normalize_service_prefix(raw_prefix);
    if (!prefix.has_value() || limit == 0) {
        return results;
    }

    const Node* node = find_node(*prefix);
    if (node == nullptr) {
        return results;
    }
    collect(node, *prefix, limit, results);
    return results;
}

void Trie::collect(const Node* node, const std::string& prefix, std::size_t limit,
                   std::vector<std::string>& out) {
    if (out.size() >= limit) {
        return;
    }
    if (!node->ids.empty()) {
        out.push_back(prefix);
    }
    for (std::size_t i = 0; i < node->child_count && out.size() < limit; ++i) {
        collect(node->children[i].child, prefix + static_cast<char>(node->children[i].character),
                limit, out);
    }
}

bool Trie::remove(std::string_view raw_key, const RecordID& id) {
    const ServiceKeyResult normalized = normalize_service_key(raw_key);
    if (!normalized.ok) {
        return false;
    }

    std::vector<Node*> path;
    std::vector<std::size_t> child_positions;
    path.push_back(root_);

    Node* node = root_;
    for (const char raw_character : normalized.key) {
        const auto character = static_cast<unsigned char>(raw_character);
        const std::size_t position = child_index(node, character);
        if (position == node->child_count || node->children[position].character != character) {
            return false;
        }
        child_positions.push_back(position);
        node = node->children[position].child;
        path.push_back(node);
    }

    const auto found = std::find(node->ids.begin(), node->ids.end(), id);
    if (found == node->ids.end()) {
        return false;
    }
    node->ids.erase(found);
    --id_count_;

    // Prune bottom-up while a node has no IDs and no children.
    for (std::size_t depth = path.size(); depth-- > 1;) {
        Node* current = path[depth];
        if (!current->ids.empty() || current->child_count > 0) {
            break;
        }
        Node* parent = path[depth - 1];
        child_remove_at(parent, child_positions[depth - 1]);
        free_node(current);  // also releases the node's child array
    }
    return true;
}

std::size_t Trie::node_count() const noexcept {
    return count_nodes(root_);
}

std::size_t Trie::count_nodes(const Node* node) noexcept {
    if (node == nullptr) {
        return 0;
    }
    std::size_t total = 1;
    for (std::size_t i = 0; i < node->child_count; ++i) {
        total += count_nodes(node->children[i].child);
    }
    return total;
}

void Trie::clear() noexcept {
    for (std::size_t i = 0; i < root_->child_count; ++i) {
        free_node(root_->children[i].child);
    }
    delete[] root_->children;
    root_->children = nullptr;
    root_->child_count = 0;
    root_->child_capacity = 0;
    root_->ids.clear();
    id_count_ = 0;
}

}  // namespace vaultx
