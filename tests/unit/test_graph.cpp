#include <gtest/gtest.h>

#include <string>
#include <vector>

#include "dsa/Graph.hpp"

namespace {

using vaultx::Graph;

constexpr const char* kGitHub = "github.com";
constexpr const char* kGoogle = "google.com";
constexpr const char* kYouTube = "youtube.com";
constexpr const char* kLinkedIn = "linkedin.com";
constexpr const char* kMicrosoft = "microsoft.com";

/// Fixture from PRD section 7:
/// GitHub--Google, Google--YouTube, GitHub--LinkedIn, Microsoft--LinkedIn.
void build_fixture(Graph& graph) {
    graph.add_vertex(kGitHub);
    graph.add_vertex(kGoogle);
    graph.add_vertex(kYouTube);
    graph.add_vertex(kLinkedIn);
    graph.add_vertex(kMicrosoft);
    graph.add_relationship(kGitHub, kGoogle, "shared account");
    graph.add_relationship(kGoogle, kYouTube, "same owner");
    graph.add_relationship(kGitHub, kLinkedIn, "professional");
    graph.add_relationship(kMicrosoft, kLinkedIn, "work");
}

}  // namespace

TEST(Graph, EmptyGraph) {
    Graph graph;
    EXPECT_EQ(graph.vertex_count(), 0u);
    EXPECT_EQ(graph.edge_count(), 0u);
    EXPECT_TRUE(graph.adjacent_services(kGitHub).empty());
    EXPECT_TRUE(graph.bfs(kGitHub).empty());
    EXPECT_TRUE(graph.dfs(kGitHub).empty());
    EXPECT_FALSE(graph.shortest_path(kGitHub, kGoogle).has_value());
    EXPECT_TRUE(graph.connected_components().empty());
    EXPECT_FALSE(graph.has_vertex(kGitHub));
}

TEST(Graph, AddAndRemoveVertex) {
    Graph graph;
    EXPECT_TRUE(graph.add_vertex(kGitHub));
    EXPECT_FALSE(graph.add_vertex(kGitHub));  // duplicate rejected
    EXPECT_EQ(graph.vertex_count(), 1u);
    EXPECT_TRUE(graph.has_vertex("https://GitHub.com/path"));

    EXPECT_TRUE(graph.remove_vertex(kGitHub));
    EXPECT_FALSE(graph.remove_vertex(kGitHub));
    EXPECT_EQ(graph.vertex_count(), 0u);
    EXPECT_FALSE(graph.has_vertex(kGitHub));
}

TEST(Graph, InvalidVertexInputRejected) {
    Graph graph;
    EXPECT_FALSE(graph.add_vertex(""));
    EXPECT_FALSE(graph.add_vertex("bad host.com"));
    EXPECT_FALSE(graph.add_vertex("b\xC3\xBC" "cher.de"));
    EXPECT_FALSE(graph.has_vertex(""));
    EXPECT_EQ(graph.vertex_count(), 0u);
}

TEST(Graph, RelationshipValidation) {
    Graph graph;
    graph.add_vertex(kGitHub);
    graph.add_vertex(kGoogle);

    EXPECT_FALSE(graph.add_relationship(kGitHub, kGitHub, "self"));  // self-edge
    EXPECT_FALSE(graph.add_relationship(kGitHub, kGoogle, ""));       // empty label
    EXPECT_FALSE(graph.add_relationship(kGitHub, "example.org", "x"));
    EXPECT_FALSE(graph.add_relationship(std::string(65, 'x'), kGoogle, "label"));
    EXPECT_EQ(graph.edge_count(), 0u);

    EXPECT_TRUE(graph.add_relationship(kGitHub, kGoogle, "shared account"));
    EXPECT_EQ(graph.edge_count(), 1u);
}

TEST(Graph, DuplicateEdgesAreRejected) {
    Graph graph;
    graph.add_vertex(kGitHub);
    graph.add_vertex(kGoogle);

    EXPECT_TRUE(graph.add_relationship(kGitHub, kGoogle, "shared account"));
    EXPECT_FALSE(graph.add_relationship(kGoogle, kGitHub, "reverse duplicate"));
    EXPECT_EQ(graph.edge_count(), 1u);
}

TEST(Graph, UndirectedAdjacencyBothWays) {
    Graph graph;
    graph.add_vertex(kGitHub);
    graph.add_vertex(kGoogle);
    graph.add_relationship(kGitHub, kGoogle, "shared account");

    const std::vector<std::string> from_github = graph.adjacent_services(kGitHub);
    const std::vector<std::string> from_google = graph.adjacent_services(kGoogle);
    ASSERT_EQ(from_github.size(), 1u);
    ASSERT_EQ(from_google.size(), 1u);
    EXPECT_EQ(from_github[0], kGoogle);
    EXPECT_EQ(from_google[0], kGitHub);

    const auto label = graph.relationship_label(kGitHub, kGoogle);
    ASSERT_TRUE(label.has_value());
    EXPECT_EQ(*label, "shared account");
    EXPECT_FALSE(graph.relationship_label(kGitHub, kYouTube).has_value());
}

TEST(Graph, RemoveRelationship) {
    Graph graph;
    build_fixture(graph);
    EXPECT_EQ(graph.edge_count(), 4u);

    EXPECT_TRUE(graph.remove_relationship(kGoogle, kYouTube));
    EXPECT_EQ(graph.edge_count(), 3u);
    EXPECT_TRUE(graph.adjacent_services(kYouTube).empty());
    EXPECT_FALSE(graph.remove_relationship(kGoogle, kYouTube));
    EXPECT_FALSE(graph.relationship_label(kGoogle, kYouTube).has_value());
}

TEST(Graph, BfsOrder) {
    Graph graph;
    build_fixture(graph);
    const std::vector<std::string> order = graph.bfs(kGitHub);
    const std::vector<std::string> expected = {kGitHub, kGoogle, kLinkedIn, kYouTube, kMicrosoft};
    EXPECT_EQ(order, expected);
}

TEST(Graph, DfsOrder) {
    Graph graph;
    build_fixture(graph);
    const std::vector<std::string> order = graph.dfs(kGitHub);
    const std::vector<std::string> expected = {kGitHub, kGoogle, kYouTube, kLinkedIn, kMicrosoft};
    EXPECT_EQ(order, expected);
}

TEST(Graph, ShortestPath) {
    Graph graph;
    build_fixture(graph);

    const auto path = graph.shortest_path(kGitHub, kMicrosoft);
    ASSERT_TRUE(path.has_value());
    const std::vector<std::string> expected = {kGitHub, kLinkedIn, kMicrosoft};
    EXPECT_EQ(*path, expected);

    const auto same = graph.shortest_path(kGitHub, "https://GITHUB.com");
    ASSERT_TRUE(same.has_value());
    EXPECT_EQ(same->size(), 1u);

    EXPECT_FALSE(graph.shortest_path(kGitHub, "example.org").has_value());
}

TEST(Graph, CyclicGraphTraversal) {
    Graph graph;
    for (const char* key : {"a.com", "b.com", "c.com"}) {
        graph.add_vertex(key);
    }
    graph.add_relationship("a.com", "b.com", "one");
    graph.add_relationship("b.com", "c.com", "two");
    graph.add_relationship("c.com", "a.com", "three");
    EXPECT_EQ(graph.edge_count(), 3u);

    EXPECT_EQ(graph.bfs("a.com").size(), 3u);
    EXPECT_EQ(graph.dfs("a.com").size(), 3u);

    const auto path = graph.shortest_path("a.com", "c.com");
    ASSERT_TRUE(path.has_value());
    const std::vector<std::string> expected = {"a.com", "c.com"};
    EXPECT_EQ(*path, expected);
}

TEST(Graph, DisconnectedComponents) {
    Graph graph;
    for (const char* key : {"a.com", "b.com", "c.com", "d.com"}) {
        graph.add_vertex(key);
    }
    graph.add_relationship("a.com", "b.com", "link");

    const auto components = graph.connected_components();
    ASSERT_EQ(components.size(), 3u);
    EXPECT_EQ(components[0], (std::vector<std::string>{"a.com", "b.com"}));
    EXPECT_EQ(components[1], (std::vector<std::string>{"c.com"}));
    EXPECT_EQ(components[2], (std::vector<std::string>{"d.com"}));

    EXPECT_FALSE(graph.shortest_path("a.com", "c.com").has_value());
    EXPECT_EQ(graph.bfs("c.com").size(), 1u);
}

TEST(Graph, VertexRemovalRemovesIncidentEdgesAndRemapsIndices) {
    Graph graph;
    for (const char* key : {"a.com", "b.com", "c.com", "d.com"}) {
        graph.add_vertex(key);
    }
    graph.add_relationship("a.com", "b.com", "ab");
    graph.add_relationship("c.com", "d.com", "cd");

    EXPECT_TRUE(graph.remove_vertex("a.com"));
    EXPECT_EQ(graph.vertex_count(), 3u);
    EXPECT_EQ(graph.edge_count(), 1u);
    EXPECT_TRUE(graph.adjacent_services("b.com").empty());

    // "d.com" moved into the freed slot; its edge must still resolve.
    const std::vector<std::string> d_neighbours = graph.adjacent_services("d.com");
    ASSERT_EQ(d_neighbours.size(), 1u);
    EXPECT_EQ(d_neighbours[0], "c.com");

    const auto path = graph.shortest_path("d.com", "c.com");
    ASSERT_TRUE(path.has_value());
    EXPECT_EQ(path->size(), 2u);
}

TEST(Graph, ClearThenReuse) {
    Graph graph;
    build_fixture(graph);
    graph.clear();

    EXPECT_EQ(graph.vertex_count(), 0u);
    EXPECT_EQ(graph.edge_count(), 0u);
    EXPECT_TRUE(graph.bfs(kGitHub).empty());

    EXPECT_TRUE(graph.add_vertex(kGitHub));
    EXPECT_TRUE(graph.add_vertex(kGoogle));
    EXPECT_TRUE(graph.add_relationship(kGitHub, kGoogle, "again"));
    EXPECT_EQ(graph.edge_count(), 1u);
}

TEST(Graph, ManyVerticesGrowStorage) {
    Graph graph;
    for (int i = 0; i < 50; ++i) {
        const std::string key = "service" + std::to_string(i) + ".example";
        ASSERT_TRUE(graph.add_vertex(key));
        if (i > 0) {
            ASSERT_TRUE(graph.add_relationship(key, "service" + std::to_string(i - 1) + ".example",
                                               "chain"));
        }
    }
    EXPECT_EQ(graph.vertex_count(), 50u);
    EXPECT_EQ(graph.edge_count(), 49u);
    EXPECT_EQ(graph.bfs("service0.example").size(), 50u);
    EXPECT_EQ(graph.connected_components().size(), 1u);
}
