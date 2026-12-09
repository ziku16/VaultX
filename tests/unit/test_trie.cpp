#include <gtest/gtest.h>

#include <cstdint>
#include <string>
#include <vector>

#include "dsa/Trie.hpp"
#include "models/Ids.hpp"
#include "models/ServiceKey.hpp"

namespace {

using vaultx::RecordID;
using vaultx::Trie;

RecordID make_id(std::uint8_t seed) {
    RecordID id{};
    id[0] = seed;
    return id;
}

std::vector<RecordID> search_ids(const Trie& trie, const std::string& key) {
    std::vector<RecordID> ids;
    if (!trie.search(key, ids)) {
        ids.clear();
    }
    return ids;
}

}  // namespace

TEST(ServiceKeyNormalization, LowercasesAndTrims) {
    const auto result = vaultx::normalize_service_key("  GitHub.COM  ");
    ASSERT_TRUE(result.ok) << result.error;
    EXPECT_EQ(result.key, "github.com");
}

TEST(ServiceKeyNormalization, ExtractsHostFromUrl) {
    const auto result =
        vaultx::normalize_service_key("https://user:secret@Example.com:8443/path?q=1#top");
    ASSERT_TRUE(result.ok) << result.error;
    EXPECT_EQ(result.key, "example.com");
}

TEST(ServiceKeyNormalization, RemovesTrailingDot) {
    const auto result = vaultx::normalize_service_key("example.com.");
    ASSERT_TRUE(result.ok) << result.error;
    EXPECT_EQ(result.key, "example.com");
}

TEST(ServiceKeyNormalization, AcceptsAlabelHosts) {
    const auto result = vaultx::normalize_service_key("xn--bcher-kva.example");
    ASSERT_TRUE(result.ok) << result.error;
    EXPECT_EQ(result.key, "xn--bcher-kva.example");
}

TEST(ServiceKeyNormalization, RejectsNonAsciiInput) {
    const auto result = vaultx::normalize_service_key("b\xC3\xBC" "cher.de");
    EXPECT_FALSE(result.ok);
    EXPECT_FALSE(result.error.empty());
}

TEST(ServiceKeyNormalization, RejectsInvalidKeys) {
    EXPECT_FALSE(vaultx::normalize_service_key("").ok);
    EXPECT_FALSE(vaultx::normalize_service_key("   ").ok);
    EXPECT_FALSE(vaultx::normalize_service_key("github..com").ok);
    EXPECT_FALSE(vaultx::normalize_service_key("-bad.com").ok);
    EXPECT_FALSE(vaultx::normalize_service_key("bad-.com").ok);
    EXPECT_FALSE(vaultx::normalize_service_key("bad host.com").ok);
    EXPECT_FALSE(vaultx::normalize_service_key("[::1]").ok);
}

TEST(ServiceKeyPrefixNormalization, AllowsPartialHosts) {
    const auto prefix = vaultx::normalize_service_prefix("  GitH");
    ASSERT_TRUE(prefix.has_value());
    EXPECT_EQ(*prefix, "gith");

    const auto empty = vaultx::normalize_service_prefix("");
    ASSERT_TRUE(empty.has_value());
    EXPECT_TRUE(empty->empty());

    EXPECT_FALSE(vaultx::normalize_service_prefix("gith\xC3\xBC").has_value());
}

TEST(Trie, EmptyTrie) {
    Trie trie;
    EXPECT_EQ(trie.size(), 0u);
    EXPECT_EQ(trie.node_count(), 1u);

    std::vector<RecordID> ids;
    EXPECT_FALSE(trie.search("github.com", ids));
    EXPECT_TRUE(ids.empty());
    EXPECT_FALSE(trie.starts_with("g"));
    EXPECT_TRUE(trie.autocomplete("", 10).empty());
    EXPECT_FALSE(trie.remove("github.com", make_id(1)));
}

TEST(Trie, SingleInsertAndExactSearch) {
    Trie trie;
    ASSERT_TRUE(trie.insert("github.com", make_id(1)));
    EXPECT_EQ(trie.size(), 1u);

    const std::vector<RecordID> ids = search_ids(trie, "github.com");
    ASSERT_EQ(ids.size(), 1u);
    EXPECT_EQ(ids[0], make_id(1));
}

TEST(Trie, InsertNormalizesTheKey) {
    Trie trie;
    ASSERT_TRUE(trie.insert("https://GitHub.com/login", make_id(1)));
    EXPECT_EQ(search_ids(trie, "GITHUB.COM").size(), 1u);
    EXPECT_EQ(search_ids(trie, "github.com.").size(), 1u);
}

TEST(Trie, MultipleIdsShareOneKey) {
    Trie trie;
    ASSERT_TRUE(trie.insert("google.com", make_id(1)));
    ASSERT_TRUE(trie.insert("google.com", make_id(2)));
    EXPECT_EQ(trie.size(), 2u);

    const std::vector<RecordID> ids = search_ids(trie, "google.com");
    ASSERT_EQ(ids.size(), 2u);
    EXPECT_EQ(ids[0], make_id(1));
    EXPECT_EQ(ids[1], make_id(2));
}

TEST(Trie, DuplicatePairIsIgnored) {
    Trie trie;
    ASSERT_TRUE(trie.insert("github.com", make_id(1)));
    EXPECT_FALSE(trie.insert("github.com", make_id(1)));
    EXPECT_EQ(trie.size(), 1u);
}

TEST(Trie, InvalidKeysAreRejected) {
    Trie trie;
    EXPECT_FALSE(trie.insert("", make_id(1)));
    EXPECT_FALSE(trie.insert("b\xC3\xBC" "cher.de", make_id(1)));
    EXPECT_FALSE(trie.insert("github..com", make_id(1)));
    EXPECT_EQ(trie.size(), 0u);

    std::vector<RecordID> ids;
    EXPECT_FALSE(trie.search("github..com", ids));
}

TEST(Trie, PrefixMatchingAndAutocompleteOrder) {
    Trie trie;
    ASSERT_TRUE(trie.insert("github.com", make_id(1)));
    ASSERT_TRUE(trie.insert("gitlab.com", make_id(2)));
    ASSERT_TRUE(trie.insert("google.com", make_id(3)));

    EXPECT_TRUE(trie.starts_with("git"));
    EXPECT_TRUE(trie.starts_with("gith"));
    EXPECT_FALSE(trie.starts_with("bitbucket"));

    const std::vector<std::string> git = trie.autocomplete("Git", 10);
    ASSERT_EQ(git.size(), 2u);
    EXPECT_EQ(git[0], "github.com");
    EXPECT_EQ(git[1], "gitlab.com");

    const std::vector<std::string> limited = trie.autocomplete("", 2);
    ASSERT_EQ(limited.size(), 2u);
    EXPECT_EQ(limited[0], "github.com");
    EXPECT_EQ(limited[1], "gitlab.com");

    EXPECT_TRUE(trie.autocomplete("g", 0).empty());
    EXPECT_TRUE(trie.autocomplete("zzz", 10).empty());
}

TEST(Trie, PrefixAutocompleteAcceptsUrlInput) {
    Trie trie;
    ASSERT_TRUE(trie.insert("github.com", make_id(1)));
    const std::vector<std::string> results = trie.autocomplete("https://git", 5);
    ASSERT_EQ(results.size(), 1u);
    EXPECT_EQ(results[0], "github.com");
}

TEST(Trie, RemoveOneIdKeepsSharedKey) {
    Trie trie;
    ASSERT_TRUE(trie.insert("google.com", make_id(1)));
    ASSERT_TRUE(trie.insert("google.com", make_id(2)));

    EXPECT_TRUE(trie.remove("google.com", make_id(1)));
    EXPECT_EQ(trie.size(), 1u);

    const std::vector<RecordID> ids = search_ids(trie, "google.com");
    ASSERT_EQ(ids.size(), 1u);
    EXPECT_EQ(ids[0], make_id(2));
    EXPECT_TRUE(trie.starts_with("google"));
}

TEST(Trie, RemovingLastIdPrunesUnusedNodes) {
    Trie trie;
    ASSERT_TRUE(trie.insert("a.com", make_id(1)));
    EXPECT_EQ(trie.node_count(), 6u);  // root + "a.com"

    EXPECT_TRUE(trie.remove("a.com", make_id(1)));
    EXPECT_EQ(trie.size(), 0u);
    EXPECT_EQ(trie.node_count(), 1u);
    EXPECT_FALSE(trie.starts_with("a"));
}

TEST(Trie, SharedPrefixDeletionKeepsSiblings) {
    Trie trie;
    ASSERT_TRUE(trie.insert("github.com", make_id(1)));
    ASSERT_TRUE(trie.insert("gitlab.com", make_id(2)));
    EXPECT_EQ(trie.node_count(), 18u);  // root + shared "git" + two 7-char suffixes

    EXPECT_TRUE(trie.remove("github.com", make_id(1)));
    EXPECT_EQ(trie.size(), 1u);
    EXPECT_EQ(trie.node_count(), 11u);
    EXPECT_TRUE(search_ids(trie, "github.com").empty());
    EXPECT_EQ(search_ids(trie, "gitlab.com").size(), 1u);
    EXPECT_TRUE(trie.starts_with("git"));
}

TEST(Trie, RemoveMissingEntriesReturnsFalse) {
    Trie trie;
    ASSERT_TRUE(trie.insert("github.com", make_id(1)));

    EXPECT_FALSE(trie.remove("github.com", make_id(2)));
    EXPECT_FALSE(trie.remove("gitlab.com", make_id(1)));
    EXPECT_FALSE(trie.remove("", make_id(1)));
    EXPECT_EQ(trie.size(), 1u);
    EXPECT_EQ(trie.node_count(), 11u);
}

TEST(Trie, ClearThenReuse) {
    Trie trie;
    ASSERT_TRUE(trie.insert("github.com", make_id(1)));
    ASSERT_TRUE(trie.insert("google.com", make_id(2)));
    trie.clear();

    EXPECT_EQ(trie.size(), 0u);
    EXPECT_EQ(trie.node_count(), 1u);
    EXPECT_TRUE(search_ids(trie, "github.com").empty());

    ASSERT_TRUE(trie.insert("github.com", make_id(3)));
    EXPECT_EQ(search_ids(trie, "github.com").size(), 1u);
}

TEST(Trie, RepeatedInsertAndRemoveKeepsCountsAccurate) {
    Trie trie;
    for (int round = 0; round < 20; ++round) {
        ASSERT_TRUE(trie.insert("github.com", make_id(1)));
        ASSERT_TRUE(trie.insert("gitlab.com", make_id(2)));
        EXPECT_EQ(trie.size(), 2u);
        ASSERT_TRUE(trie.remove("github.com", make_id(1)));
        ASSERT_TRUE(trie.remove("gitlab.com", make_id(2)));
        EXPECT_EQ(trie.size(), 0u);
        EXPECT_EQ(trie.node_count(), 1u);
    }
}
