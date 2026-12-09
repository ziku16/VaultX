#pragma once

#include <cstddef>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace vaultx {

/// Custom undirected graph of user-defined service relationships
/// (PRD section 7, DSA 6).
///
/// Vertices live in a manually managed dynamic array. Each vertex owns a
/// manually allocated singly linked adjacency list, and each undirected edge is
/// stored in both endpoint lists. The graph contains no credential IDs,
/// usernames, passwords or keys.
class Graph {
public:
    static constexpr std::size_t kMaxRelationshipLabelLength = 64;

    Graph() = default;
    ~Graph();

    Graph(const Graph&) = delete;
    Graph& operator=(const Graph&) = delete;

    /// Add an isolated vertex. Keys are normalized; duplicates are rejected.
    bool add_vertex(std::string_view service_key);

    /// Remove a vertex and every incident edge. Also renumbers the stored
    /// adjacency targets after the swap-with-last removal.
    bool remove_vertex(std::string_view service_key);

    bool has_vertex(std::string_view service_key) const;

    /// Add an undirected edge with a label. Rejects a missing vertex, a
    /// self-edge, an empty or over-long label, and a duplicate pair.
    bool add_relationship(std::string_view service_a, std::string_view service_b,
                          std::string_view label);

    /// Remove the edge in both directions. Returns false when it is absent.
    bool remove_relationship(std::string_view service_a, std::string_view service_b);

    /// Label of the edge between two services, or nullopt when absent.
    std::optional<std::string> relationship_label(std::string_view service_a,
                                                 std::string_view service_b) const;

    /// Neighbour keys in edge insertion order. Empty for a missing vertex.
    std::vector<std::string> adjacent_services(std::string_view service_key) const;

    /// Breadth-first traversal from `start`, in `start` first order.
    std::vector<std::string> bfs(std::string_view start) const;

    /// Depth-first traversal from `start`.
    std::vector<std::string> dfs(std::string_view start) const;

    /// Unweighted shortest path including both endpoints. nullopt when
    /// unreachable or when an endpoint is missing.
    std::optional<std::vector<std::string>> shortest_path(std::string_view from,
                                                          std::string_view to) const;

    /// All connected components, in vertex insertion order inside each.
    std::vector<std::vector<std::string>> connected_components() const;

    std::size_t vertex_count() const noexcept { return vertex_count_; }
    std::size_t edge_count() const noexcept { return edge_count_; }

    /// Free all adjacency lists, keys and the vertex array.
    void clear() noexcept;

private:
    struct Edge {
        std::size_t target;
        std::string label;
        Edge* next;
    };

    struct Vertex {
        std::string key;
        Edge* edges = nullptr;
    };

    std::optional<std::size_t> index_of(const std::string& normalized_key) const noexcept;
    void ensure_capacity();
    static Edge* find_edge(const Vertex& vertex, std::size_t target) noexcept;
    static void append_edge(Vertex& vertex, std::size_t target, std::string_view label);
    static bool remove_edge(Vertex& vertex, std::size_t target) noexcept;
    static void free_edges(Edge* head) noexcept;

    /// Vertex indices in breadth-first order from `start`.
    std::vector<std::size_t> bfs_order(std::size_t start) const;

    Vertex* vertices_ = nullptr;
    std::size_t vertex_count_ = 0;
    std::size_t capacity_ = 0;
    std::size_t edge_count_ = 0;
};

}  // namespace vaultx
