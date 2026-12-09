#include "dsa/Graph.hpp"

#include <algorithm>
#include <utility>

#include "models/ServiceKey.hpp"

namespace vaultx {

Graph::~Graph() {
    clear();
}

bool Graph::add_vertex(std::string_view service_key) {
    const ServiceKeyResult normalized = normalize_service_key(service_key);
    if (!normalized.ok) {
        return false;
    }
    if (index_of(normalized.key).has_value()) {
        return false;
    }

    ensure_capacity();
    vertices_[vertex_count_].key = normalized.key;
    vertices_[vertex_count_].edges = nullptr;
    ++vertex_count_;
    return true;
}

void Graph::ensure_capacity() {
    if (vertex_count_ < capacity_) {
        return;
    }
    const std::size_t next = capacity_ == 0 ? 8 : capacity_ * 2;
    Vertex* fresh = new Vertex[next];
    for (std::size_t i = 0; i < vertex_count_; ++i) {
        fresh[i].key = std::move(vertices_[i].key);
        fresh[i].edges = vertices_[i].edges;
    }
    delete[] vertices_;
    vertices_ = fresh;
    capacity_ = next;
}

std::optional<std::size_t> Graph::index_of(const std::string& normalized_key) const noexcept {
    for (std::size_t i = 0; i < vertex_count_; ++i) {
        if (vertices_[i].key == normalized_key) {
            return i;
        }
    }
    return std::nullopt;
}

bool Graph::has_vertex(std::string_view service_key) const {
    const ServiceKeyResult normalized = normalize_service_key(service_key);
    if (!normalized.ok) {
        return false;
    }
    return index_of(normalized.key).has_value();
}

Graph::Edge* Graph::find_edge(const Vertex& vertex, std::size_t target) noexcept {
    for (Edge* edge = vertex.edges; edge != nullptr; edge = edge->next) {
        if (edge->target == target) {
            return edge;
        }
    }
    return nullptr;
}

void Graph::append_edge(Vertex& vertex, std::size_t target, std::string_view label) {
    Edge* edge = new Edge{target, std::string(label), nullptr};
    if (vertex.edges == nullptr) {
        vertex.edges = edge;
        return;
    }
    Edge* tail = vertex.edges;
    while (tail->next != nullptr) {
        tail = tail->next;
    }
    tail->next = edge;
}

bool Graph::remove_edge(Vertex& vertex, std::size_t target) noexcept {
    Edge* previous = nullptr;
    for (Edge* edge = vertex.edges; edge != nullptr; edge = edge->next) {
        if (edge->target == target) {
            if (previous == nullptr) {
                vertex.edges = edge->next;
            } else {
                previous->next = edge->next;
            }
            delete edge;
            return true;
        }
        previous = edge;
    }
    return false;
}

void Graph::free_edges(Edge* head) noexcept {
    while (head != nullptr) {
        Edge* next = head->next;
        delete head;
        head = next;
    }
}

bool Graph::add_relationship(std::string_view service_a, std::string_view service_b,
                             std::string_view label) {
    const ServiceKeyResult a = normalize_service_key(service_a);
    const ServiceKeyResult b = normalize_service_key(service_b);
    if (!a.ok || !b.ok) {
        return false;
    }
    if (label.empty() || label.size() > kMaxRelationshipLabelLength) {
        return false;
    }
    if (a.key == b.key) {
        return false;  // self-edges are rejected
    }

    const std::optional<std::size_t> index_a = index_of(a.key);
    const std::optional<std::size_t> index_b = index_of(b.key);
    if (!index_a.has_value() || !index_b.has_value()) {
        return false;
    }
    if (find_edge(vertices_[*index_a], *index_b) != nullptr) {
        return false;  // duplicate endpoint pair is rejected
    }

    append_edge(vertices_[*index_a], *index_b, label);
    append_edge(vertices_[*index_b], *index_a, label);
    ++edge_count_;
    return true;
}

bool Graph::remove_relationship(std::string_view service_a, std::string_view service_b) {
    const ServiceKeyResult a = normalize_service_key(service_a);
    const ServiceKeyResult b = normalize_service_key(service_b);
    if (!a.ok || !b.ok) {
        return false;
    }

    const std::optional<std::size_t> index_a = index_of(a.key);
    const std::optional<std::size_t> index_b = index_of(b.key);
    if (!index_a.has_value() || !index_b.has_value()) {
        return false;
    }

    const bool removed_a = remove_edge(vertices_[*index_a], *index_b);
    const bool removed_b = remove_edge(vertices_[*index_b], *index_a);
    if (!removed_a && !removed_b) {
        return false;
    }
    --edge_count_;
    return true;
}

std::optional<std::string> Graph::relationship_label(std::string_view service_a,
                                                     std::string_view service_b) const {
    const ServiceKeyResult a = normalize_service_key(service_a);
    const ServiceKeyResult b = normalize_service_key(service_b);
    if (!a.ok || !b.ok) {
        return std::nullopt;
    }
    const std::optional<std::size_t> index_a = index_of(a.key);
    const std::optional<std::size_t> index_b = index_of(b.key);
    if (!index_a.has_value() || !index_b.has_value()) {
        return std::nullopt;
    }
    const Edge* edge = find_edge(vertices_[*index_a], *index_b);
    if (edge == nullptr) {
        return std::nullopt;
    }
    return edge->label;
}

std::vector<std::string> Graph::adjacent_services(std::string_view service_key) const {
    std::vector<std::string> neighbours;
    const ServiceKeyResult normalized = normalize_service_key(service_key);
    if (!normalized.ok) {
        return neighbours;
    }
    const std::optional<std::size_t> index = index_of(normalized.key);
    if (!index.has_value()) {
        return neighbours;
    }

    for (const Edge* edge = vertices_[*index].edges; edge != nullptr; edge = edge->next) {
        neighbours.push_back(vertices_[edge->target].key);
    }
    return neighbours;
}

bool Graph::remove_vertex(std::string_view service_key) {
    const ServiceKeyResult normalized = normalize_service_key(service_key);
    if (!normalized.ok) {
        return false;
    }
    const std::optional<std::size_t> found = index_of(normalized.key);
    if (!found.has_value()) {
        return false;
    }
    const std::size_t index = *found;

    // 1. Remove the reverse half of every incident edge.
    for (const Edge* edge = vertices_[index].edges; edge != nullptr; edge = edge->next) {
        remove_edge(vertices_[edge->target], index);
        --edge_count_;
    }
    free_edges(vertices_[index].edges);
    vertices_[index].edges = nullptr;

    // 2. Move the last vertex into the freed slot.
    const std::size_t last = vertex_count_ - 1;
    if (index != last) {
        vertices_[index].key = std::move(vertices_[last].key);
        vertices_[index].edges = vertices_[last].edges;
        vertices_[last].edges = nullptr;
        // 3. Repoint edges that targeted the moved vertex.
        for (std::size_t i = 0; i < last; ++i) {
            for (Edge* edge = vertices_[i].edges; edge != nullptr; edge = edge->next) {
                if (edge->target == last) {
                    edge->target = index;
                }
            }
        }
    }

    vertices_[last].key.clear();
    vertices_[last].edges = nullptr;
    --vertex_count_;
    return true;
}

std::vector<std::size_t> Graph::bfs_order(std::size_t start) const {
    std::vector<std::size_t> order;
    if (start >= vertex_count_) {
        return order;
    }

    std::vector<char> visited(vertex_count_, 0);
    std::vector<std::size_t> queue;
    queue.reserve(vertex_count_);
    queue.push_back(start);
    visited[start] = 1;

    std::size_t head = 0;
    while (head < queue.size()) {
        const std::size_t index = queue[head];
        ++head;
        order.push_back(index);
        for (const Edge* edge = vertices_[index].edges; edge != nullptr; edge = edge->next) {
            if (visited[edge->target] == 0) {
                visited[edge->target] = 1;
                queue.push_back(edge->target);
            }
        }
    }
    return order;
}

std::vector<std::string> Graph::bfs(std::string_view start) const {
    std::vector<std::string> keys;
    const ServiceKeyResult normalized = normalize_service_key(start);
    if (!normalized.ok) {
        return keys;
    }
    const std::optional<std::size_t> index = index_of(normalized.key);
    if (!index.has_value()) {
        return keys;
    }
    for (const std::size_t vertex : bfs_order(*index)) {
        keys.push_back(vertices_[vertex].key);
    }
    return keys;
}

std::vector<std::string> Graph::dfs(std::string_view start) const {
    std::vector<std::string> keys;
    const ServiceKeyResult normalized = normalize_service_key(start);
    if (!normalized.ok) {
        return keys;
    }
    const std::optional<std::size_t> index = index_of(normalized.key);
    if (!index.has_value()) {
        return keys;
    }

    std::vector<char> visited(vertex_count_, 0);
    std::vector<std::size_t> stack;
    stack.push_back(*index);

    while (!stack.empty()) {
        const std::size_t current = stack.back();
        stack.pop_back();
        if (visited[current] != 0) {
            continue;
        }
        visited[current] = 1;
        keys.push_back(vertices_[current].key);

        std::vector<std::size_t> neighbours;
        for (const Edge* edge = vertices_[current].edges; edge != nullptr; edge = edge->next) {
            neighbours.push_back(edge->target);
        }
        // Push in reverse so the first adjacency entry is visited first.
        for (auto it = neighbours.rbegin(); it != neighbours.rend(); ++it) {
            if (visited[*it] == 0) {
                stack.push_back(*it);
            }
        }
    }
    return keys;
}

std::optional<std::vector<std::string>> Graph::shortest_path(std::string_view from,
                                                             std::string_view to) const {
    const ServiceKeyResult start_key = normalize_service_key(from);
    const ServiceKeyResult goal_key = normalize_service_key(to);
    if (!start_key.ok || !goal_key.ok) {
        return std::nullopt;
    }
    const std::optional<std::size_t> start = index_of(start_key.key);
    const std::optional<std::size_t> goal = index_of(goal_key.key);
    if (!start.has_value() || !goal.has_value()) {
        return std::nullopt;
    }

    const std::size_t none = vertex_count_;
    std::vector<std::size_t> parent(vertex_count_, none);
    std::vector<char> visited(vertex_count_, 0);
    std::vector<std::size_t> queue;
    queue.push_back(*start);
    visited[*start] = 1;

    std::size_t head = 0;
    bool found = false;
    while (head < queue.size()) {
        const std::size_t current = queue[head];
        ++head;
        if (current == *goal) {
            found = true;
            break;
        }
        for (const Edge* edge = vertices_[current].edges; edge != nullptr; edge = edge->next) {
            if (visited[edge->target] == 0) {
                visited[edge->target] = 1;
                parent[edge->target] = current;
                queue.push_back(edge->target);
            }
        }
    }
    if (!found) {
        return std::nullopt;
    }

    std::vector<std::string> path;
    for (std::size_t at = *goal; at != none; at = parent[at]) {
        path.push_back(vertices_[at].key);
        if (at == *start) {
            break;
        }
    }
    std::reverse(path.begin(), path.end());
    return path;
}

std::vector<std::vector<std::string>> Graph::connected_components() const {
    std::vector<std::vector<std::string>> components;
    std::vector<char> visited(vertex_count_, 0);

    for (std::size_t i = 0; i < vertex_count_; ++i) {
        if (visited[i] != 0) {
            continue;
        }
        const std::vector<std::size_t> order = bfs_order(i);
        std::vector<std::string> component;
        component.reserve(order.size());
        for (const std::size_t vertex : order) {
            if (visited[vertex] != 0) {
                continue;
            }
            visited[vertex] = 1;
            component.push_back(vertices_[vertex].key);
        }
        components.push_back(std::move(component));
    }
    return components;
}

void Graph::clear() noexcept {
    for (std::size_t i = 0; i < vertex_count_; ++i) {
        free_edges(vertices_[i].edges);
        vertices_[i].edges = nullptr;
        vertices_[i].key.clear();
    }
    delete[] vertices_;
    vertices_ = nullptr;
    vertex_count_ = 0;
    capacity_ = 0;
    edge_count_ = 0;
}

}  // namespace vaultx
