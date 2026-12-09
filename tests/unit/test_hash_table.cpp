#include <gtest/gtest.h>

#include <cstdint>
#include <string>
#include <utility>

#include "dsa/HashTable.hpp"
#include "models/Ids.hpp"

namespace {

using vaultx::Fnv1aHash;
using vaultx::HashTable;
using vaultx::RecordID;

RecordID make_id(std::uint8_t seed) {
    RecordID id{};
    id[0] = seed;
    id[1] = static_cast<std::uint8_t>(seed + 1U);
    id[15] = static_cast<std::uint8_t>(255U - seed);
    return id;
}

/// Test-only hash that sends every key to bucket 0, forcing long chains.
struct ConstantHash {
    std::size_t operator()(const RecordID&) const noexcept { return 0; }
};

struct MovableValue {
    std::string text;
    int number = 0;

    MovableValue() = default;
    MovableValue(std::string value_text, int value_number)
        : text(std::move(value_text)), number(value_number) {}

    MovableValue(const MovableValue&) = delete;
    MovableValue& operator=(const MovableValue&) = delete;
    MovableValue(MovableValue&&) noexcept = default;
    MovableValue& operator=(MovableValue&&) noexcept = default;
};

}  // namespace

TEST(RecordId, HexRoundTrip) {
    RecordID id{};
    for (std::size_t i = 0; i < id.size(); ++i) {
        id[i] = static_cast<std::uint8_t>(i * 16U + i);
    }
    const std::string hex = vaultx::record_id_to_hex(id);
    ASSERT_EQ(hex.size(), 32u);

    const auto parsed = vaultx::record_id_from_hex(hex);
    ASSERT_TRUE(parsed.has_value());
    EXPECT_EQ(*parsed, id);
}

TEST(RecordId, RejectsMalformedText) {
    EXPECT_FALSE(vaultx::record_id_from_hex("").has_value());
    EXPECT_FALSE(vaultx::record_id_from_hex("0123").has_value());
    EXPECT_FALSE(vaultx::record_id_from_hex(std::string(32, 'z')).has_value());
    EXPECT_FALSE(vaultx::record_id_from_hex(std::string(33, 'a')).has_value());
}

TEST(RecordId, AcceptsUpperCaseHex) {
    const std::string upper = "00112233445566778899AABBCCDDEEFF";
    const auto parsed = vaultx::record_id_from_hex(upper);
    ASSERT_TRUE(parsed.has_value());
    EXPECT_EQ(vaultx::record_id_to_hex(*parsed), "00112233445566778899aabbccddeeff");
}

TEST(RecordId, NullIdDetected) {
    EXPECT_TRUE(vaultx::is_null_record_id(RecordID{}));
    EXPECT_FALSE(vaultx::is_null_record_id(make_id(1)));
}

TEST(Fnv1aHash, IsDeterministicAndSeparatesKeys) {
    Fnv1aHash hash;
    const RecordID first = make_id(1);
    const RecordID second = make_id(2);
    EXPECT_EQ(hash(first), hash(first));
    EXPECT_NE(hash(first), hash(second));
}

TEST(HashTable, EmptyTable) {
    HashTable<std::string> table;
    EXPECT_TRUE(table.empty());
    EXPECT_EQ(table.size(), 0u);
    EXPECT_GE(table.capacity(), 8u);
    EXPECT_EQ(table.load_factor(), 0.0);
    EXPECT_EQ(table.search(make_id(1)), nullptr);
    EXPECT_FALSE(table.contains(make_id(1)));
    EXPECT_FALSE(table.remove(make_id(1)));
    EXPECT_EQ(table.longest_chain(), 0u);
}

TEST(HashTable, InsertAndSearchSingleEntry) {
    HashTable<std::string> table;
    EXPECT_TRUE(table.insert(make_id(1), std::string("alpha")));

    const std::string* value = table.search(make_id(1));
    ASSERT_NE(value, nullptr);
    EXPECT_EQ(*value, "alpha");
    EXPECT_EQ(table.size(), 1u);
}

TEST(HashTable, DuplicateInsertIsRejected) {
    HashTable<std::string> table;
    ASSERT_TRUE(table.insert(make_id(1), std::string("first")));
    EXPECT_FALSE(table.insert(make_id(1), std::string("second")));

    EXPECT_EQ(table.size(), 1u);
    const std::string* value = table.search(make_id(1));
    ASSERT_NE(value, nullptr);
    EXPECT_EQ(*value, "first");
}

TEST(HashTable, MissingKeyReturnsNull) {
    HashTable<std::string> table;
    table.insert(make_id(1), std::string("alpha"));
    EXPECT_EQ(table.search(make_id(2)), nullptr);
}

TEST(HashTable, UpdateExistingAndMissing) {
    HashTable<std::string> table;
    table.insert(make_id(1), std::string("old"));
    EXPECT_TRUE(table.update(make_id(1), std::string("new")));
    ASSERT_NE(table.search(make_id(1)), nullptr);
    EXPECT_EQ(*table.search(make_id(1)), "new");

    EXPECT_FALSE(table.update(make_id(2), std::string("orphan")));
    EXPECT_EQ(table.size(), 1u);
}

TEST(HashTable, ChainRemovalHandlesHeadMiddleAndTail) {
    HashTable<std::string, ConstantHash> table;
    for (std::uint8_t i = 1; i <= 5; ++i) {
        ASSERT_TRUE(table.insert(make_id(i), "value-" + std::to_string(i)));
    }
    ASSERT_EQ(table.longest_chain(), 5u);

    EXPECT_TRUE(table.remove(make_id(1)));  // head of the chain
    EXPECT_TRUE(table.remove(make_id(3)));  // middle
    EXPECT_TRUE(table.remove(make_id(5)));  // tail
    EXPECT_FALSE(table.remove(make_id(1)));

    EXPECT_EQ(table.size(), 2u);
    EXPECT_EQ(table.longest_chain(), 2u);
    ASSERT_NE(table.search(make_id(2)), nullptr);
    ASSERT_NE(table.search(make_id(4)), nullptr);
    EXPECT_EQ(table.search(make_id(3)), nullptr);
}

TEST(HashTable, ForcedCollisionsKeepAllEntriesFindable) {
    HashTable<std::string, ConstantHash> table;
    for (std::uint8_t i = 0; i < 40; ++i) {
        ASSERT_TRUE(table.insert(make_id(i), "v" + std::to_string(i)));
    }
    EXPECT_EQ(table.size(), 40u);
    EXPECT_EQ(table.longest_chain(), 40u);
    for (std::uint8_t i = 0; i < 40; ++i) {
        EXPECT_NE(table.search(make_id(i)), nullptr) << "missing " << static_cast<int>(i);
    }
}

TEST(HashTable, RehashPreservesEveryEntry) {
    HashTable<std::string> table;
    for (std::uint8_t i = 0; i < 100; ++i) {
        ASSERT_TRUE(table.insert(make_id(i), "v" + std::to_string(i)));
    }
    EXPECT_EQ(table.size(), 100u);
    EXPECT_GT(table.capacity(), 100u);
    EXPECT_LE(table.load_factor(), HashTable<std::string>::kMaxLoadFactor);

    for (std::uint8_t i = 0; i < 100; ++i) {
        const std::string* value = table.search(make_id(i));
        ASSERT_NE(value, nullptr);
        EXPECT_EQ(*value, "v" + std::to_string(i));
    }
}

TEST(HashTable, ExplicitRehashAndCapacityChecks) {
    HashTable<std::string> table;
    for (std::uint8_t i = 0; i < 10; ++i) {
        table.insert(make_id(i), "v");
    }
    const std::size_t before = table.capacity();
    EXPECT_TRUE(table.rehash(before * 4));
    EXPECT_GT(table.capacity(), before);
    EXPECT_EQ(table.size(), 10u);
    EXPECT_EQ(*table.search(make_id(4)), "v");

    EXPECT_FALSE(table.rehash(1));  // smaller than the entry count
}

TEST(HashTable, LoadFactorNeverExceedsThresholdOnInsert) {
    HashTable<std::string> table;
    for (std::uint8_t i = 0; i < 200; ++i) {
        ASSERT_TRUE(table.insert(make_id(i), "v"));
        EXPECT_LE(table.load_factor(), HashTable<std::string>::kMaxLoadFactor);
    }
}

TEST(HashTable, ClearThenReuse) {
    HashTable<std::string> table;
    table.insert(make_id(1), std::string("alpha"));
    table.insert(make_id(2), std::string("beta"));
    table.clear();

    EXPECT_TRUE(table.empty());
    EXPECT_EQ(table.search(make_id(1)), nullptr);
    EXPECT_TRUE(table.insert(make_id(3), std::string("gamma")));
    EXPECT_EQ(table.size(), 1u);
}

TEST(HashTable, MoveTransfersEntries) {
    HashTable<std::string> table;
    table.insert(make_id(1), std::string("alpha"));
    HashTable<std::string> moved(std::move(table));

    EXPECT_TRUE(table.empty());
    EXPECT_EQ(table.capacity(), 0u);
    ASSERT_NE(moved.search(make_id(1)), nullptr);
    EXPECT_EQ(*moved.search(make_id(1)), "alpha");

    HashTable<std::string> assigned;
    assigned = std::move(moved);
    ASSERT_NE(assigned.search(make_id(1)), nullptr);
}

TEST(HashTable, MoveOnlyValues) {
    HashTable<MovableValue> table;
    ASSERT_TRUE(table.insert(make_id(1), MovableValue("alpha", 7)));
    MovableValue* value = table.search(make_id(1));
    ASSERT_NE(value, nullptr);
    EXPECT_EQ(value->text, "alpha");

    EXPECT_TRUE(table.update(make_id(1), MovableValue("beta", 9)));
    EXPECT_EQ(table.search(make_id(1))->number, 9);
    EXPECT_EQ(table.search(make_id(1))->text, "beta");

    EXPECT_TRUE(table.remove(make_id(1)));
    EXPECT_TRUE(table.empty());
}

TEST(HashTable, ForEachVisitsEveryEntryOnce) {
    HashTable<std::string> table;
    table.insert(make_id(1), std::string("alpha"));
    table.insert(make_id(2), std::string("beta"));

    std::size_t visits = 0;
    std::size_t total_length = 0;
    table.for_each([&visits, &total_length](const RecordID&, const std::string& value) {
        ++visits;
        total_length += value.size();
    });
    EXPECT_EQ(visits, 2u);
    EXPECT_EQ(total_length, 9u);
}

TEST(HashTable, RepeatedInsertAndRemoveCycles) {
    HashTable<std::string> table;
    for (int cycle = 0; cycle < 20; ++cycle) {
        for (std::uint8_t i = 0; i < 10; ++i) {
            ASSERT_TRUE(table.insert(make_id(i), std::string("v")));
        }
        EXPECT_EQ(table.size(), 10u);
        for (std::uint8_t i = 0; i < 10; ++i) {
            ASSERT_TRUE(table.remove(make_id(i)));
        }
        EXPECT_TRUE(table.empty());
    }
}

TEST(HashTable, TenThousandRecords) {
    HashTable<int> table;
    constexpr std::size_t kCount = 10000;
    for (std::size_t i = 0; i < kCount; ++i) {
        RecordID id{};
        id[0] = static_cast<std::uint8_t>(i & 0xFFU);
        id[1] = static_cast<std::uint8_t>((i >> 8) & 0xFFU);
        id[2] = static_cast<std::uint8_t>((i >> 16) & 0xFFU);
        ASSERT_TRUE(table.insert(id, static_cast<int>(i)));
    }
    EXPECT_EQ(table.size(), kCount);

    for (std::size_t i = 0; i < kCount; i += 97) {
        RecordID id{};
        id[0] = static_cast<std::uint8_t>(i & 0xFFU);
        id[1] = static_cast<std::uint8_t>((i >> 8) & 0xFFU);
        id[2] = static_cast<std::uint8_t>((i >> 16) & 0xFFU);
        const int* value = table.search(id);
        ASSERT_NE(value, nullptr);
        EXPECT_EQ(*value, static_cast<int>(i));
    }
}
