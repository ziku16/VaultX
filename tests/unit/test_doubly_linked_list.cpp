#include <gtest/gtest.h>

#include <cstdint>
#include <stdexcept>
#include <utility>
#include <vector>

#include "dsa/DoublyLinkedList.hpp"
#include "models/Ids.hpp"

namespace {

using vaultx::DoublyLinkedList;
using vaultx::RecentEntry;
using vaultx::RecordID;

RecordID make_id(std::uint8_t seed) {
    RecordID id{};
    id[0] = seed;
    return id;
}

std::vector<RecordID> ids_of(const std::vector<RecentEntry>& entries) {
    std::vector<RecordID> ids;
    ids.reserve(entries.size());
    for (const RecentEntry& entry : entries) {
        ids.push_back(entry.record_id);
    }
    return ids;
}

}  // namespace

TEST(DoublyLinkedList, EmptyList) {
    DoublyLinkedList list;
    EXPECT_TRUE(list.empty());
    EXPECT_EQ(list.size(), 0u);
    EXPECT_EQ(list.capacity(), DoublyLinkedList::kDefaultCapacity);
    EXPECT_EQ(list.find(make_id(1)), nullptr);
    EXPECT_TRUE(list.get_recent_list().empty());
    EXPECT_FALSE(list.remove(make_id(1)));
}

TEST(DoublyLinkedList, InvalidCapacityRejected) {
    EXPECT_THROW(DoublyLinkedList list(0), std::invalid_argument);
}

TEST(DoublyLinkedList, SingleEntryIsHeadAndTail) {
    DoublyLinkedList list;
    list.access_record(make_id(1), "github.com", 100);

    ASSERT_EQ(list.size(), 1u);
    const std::vector<RecentEntry> forward = list.get_recent_list();
    const std::vector<RecentEntry> backward = list.get_recent_list_oldest_first();
    ASSERT_EQ(forward.size(), 1u);
    ASSERT_EQ(backward.size(), 1u);
    EXPECT_EQ(forward.front().record_id, make_id(1));
    EXPECT_EQ(backward.front().record_id, make_id(1));
    EXPECT_EQ(forward.front().service_name, "github.com");
    EXPECT_EQ(forward.front().access_time, 100u);
}

TEST(DoublyLinkedList, TwoEntriesKeepInsertionOrderNewestFirst) {
    DoublyLinkedList list;
    list.access_record(make_id(1), "github.com", 100);
    list.access_record(make_id(2), "gitlab.com", 200);

    const std::vector<RecordID> ids = ids_of(list.get_recent_list());
    ASSERT_EQ(ids.size(), 2u);
    EXPECT_EQ(ids[0], make_id(2));
    EXPECT_EQ(ids[1], make_id(1));

    const std::vector<RecordID> oldest = ids_of(list.get_recent_list_oldest_first());
    EXPECT_EQ(oldest[0], make_id(1));
    EXPECT_EQ(oldest[1], make_id(2));
}

TEST(DoublyLinkedList, RepeatedAccessMovesToFrontWithoutDuplicating) {
    DoublyLinkedList list;
    list.access_record(make_id(1), "github.com", 100);
    list.access_record(make_id(2), "gitlab.com", 200);
    list.access_record(make_id(3), "google.com", 300);
    list.access_record(make_id(1), "github.com", 400);

    ASSERT_EQ(list.size(), 3u);
    const std::vector<RecentEntry> entries = list.get_recent_list();
    EXPECT_EQ(entries[0].record_id, make_id(1));
    EXPECT_EQ(entries[0].access_time, 400u);
    EXPECT_EQ(entries[1].record_id, make_id(3));
    EXPECT_EQ(entries[2].record_id, make_id(2));
}

TEST(DoublyLinkedList, CapacityEvictsOldest) {
    DoublyLinkedList list(3);
    for (std::uint8_t i = 1; i <= 5; ++i) {
        list.access_record(make_id(i), "service" + std::to_string(i), i);
    }

    ASSERT_EQ(list.size(), 3u);
    const std::vector<RecordID> ids = ids_of(list.get_recent_list());
    EXPECT_EQ(ids[0], make_id(5));
    EXPECT_EQ(ids[1], make_id(4));
    EXPECT_EQ(ids[2], make_id(3));
    EXPECT_EQ(list.find(make_id(1)), nullptr);
    EXPECT_EQ(list.find(make_id(2)), nullptr);
}

TEST(DoublyLinkedList, RemovingHeadTailAndMiddle) {
    DoublyLinkedList list;
    for (std::uint8_t i = 1; i <= 3; ++i) {
        list.access_record(make_id(i), "service" + std::to_string(i), i);
    }

    EXPECT_TRUE(list.remove(make_id(2)));  // middle
    ASSERT_EQ(list.size(), 2u);
    EXPECT_TRUE(list.remove(make_id(3)));  // head
    ASSERT_EQ(list.size(), 1u);
    EXPECT_TRUE(list.remove(make_id(1)));  // tail
    EXPECT_TRUE(list.empty());
    EXPECT_TRUE(list.get_recent_list().empty());
}

TEST(DoublyLinkedList, RemovingMissingEntryReturnsFalse) {
    DoublyLinkedList list;
    list.access_record(make_id(1), "github.com", 100);
    EXPECT_FALSE(list.remove(make_id(9)));
    EXPECT_EQ(list.size(), 1u);
}

TEST(DoublyLinkedList, ClearKeepsCapacity) {
    DoublyLinkedList list(2);
    list.access_record(make_id(1), "a.com", 1);
    list.access_record(make_id(2), "b.com", 2);
    list.clear();

    EXPECT_TRUE(list.empty());
    EXPECT_EQ(list.capacity(), 2u);
    list.access_record(make_id(3), "c.com", 3);
    EXPECT_EQ(list.size(), 1u);
}

TEST(DoublyLinkedList, MoveTransfersNodes) {
    DoublyLinkedList list;
    list.access_record(make_id(1), "github.com", 100);

    DoublyLinkedList moved(std::move(list));
    EXPECT_TRUE(list.empty());
    ASSERT_EQ(moved.size(), 1u);
    EXPECT_NE(moved.find(make_id(1)), nullptr);

    DoublyLinkedList assigned;
    assigned = std::move(moved);
    ASSERT_EQ(assigned.size(), 1u);
    EXPECT_EQ(assigned.get_recent_list().front().service_name, "github.com");
}

TEST(DoublyLinkedList, RepeatedAccessCyclesStayConsistent) {
    DoublyLinkedList list(4);
    for (int round = 0; round < 25; ++round) {
        list.access_record(make_id(static_cast<std::uint8_t>(round % 6)), "svc", 1);
        ASSERT_LE(list.size(), 4u);
        const std::vector<RecentEntry> forward = list.get_recent_list();
        const std::vector<RecentEntry> backward = list.get_recent_list_oldest_first();
        ASSERT_EQ(forward.size(), backward.size());
        EXPECT_EQ(forward.front().record_id, backward.back().record_id);
        EXPECT_EQ(forward.back().record_id, backward.front().record_id);
    }
}
