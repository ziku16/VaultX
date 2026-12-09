#include <gtest/gtest.h>

#include <cstdint>
#include <stdexcept>
#include <utility>

#include "crypto/SecureMemory.hpp"
#include "dsa/Stack.hpp"
#include "models/UndoAction.hpp"

namespace {

using vaultx::SecureByteBuffer;
using vaultx::Stack;
using vaultx::UndoAction;
using vaultx::UndoOperation;
using vaultx::RecordID;

RecordID make_id(std::uint8_t seed) {
    RecordID id{};
    id[0] = seed;
    return id;
}

UndoAction make_action(UndoOperation operation, std::uint8_t seed) {
    UndoAction action;
    action.operation = operation;
    action.record_id = make_id(seed);
    action.previous_service_key = "github.com";
    return action;
}

UndoAction make_snapshot_action(std::uint8_t seed, std::size_t snapshot_size) {
    UndoAction action = make_action(UndoOperation::Delete, seed);
    SecureByteBuffer snapshot(snapshot_size);
    for (std::size_t i = 0; i < snapshot_size; ++i) {
        snapshot.data()[i] = static_cast<std::uint8_t>(i + seed);
    }
    action.snapshot = std::move(snapshot);
    action.has_snapshot = true;
    return action;
}

}  // namespace

TEST(Stack, EmptyStack) {
    Stack stack;
    EXPECT_TRUE(stack.is_empty());
    EXPECT_FALSE(stack.is_full());
    EXPECT_EQ(stack.size(), 0u);
    EXPECT_EQ(stack.capacity(), Stack::kDefaultMaxHistory);
    EXPECT_EQ(stack.peek(), nullptr);
    EXPECT_FALSE(stack.pop().has_value());
}

TEST(Stack, InvalidCapacityRejected) {
    EXPECT_THROW(Stack stack(0), std::invalid_argument);
}

TEST(Stack, PushPeekPopIsLifo) {
    Stack stack;
    ASSERT_TRUE(stack.push(make_action(UndoOperation::Add, 1)));
    ASSERT_TRUE(stack.push(make_action(UndoOperation::Update, 2)));
    ASSERT_TRUE(stack.push(make_action(UndoOperation::Delete, 3)));

    ASSERT_EQ(stack.size(), 3u);
    ASSERT_NE(stack.peek(), nullptr);
    EXPECT_EQ(stack.peek()->operation, UndoOperation::Delete);

    const auto top = stack.pop();
    ASSERT_TRUE(top.has_value());
    EXPECT_EQ(top->record_id, make_id(3));
    EXPECT_EQ(stack.size(), 2u);

    EXPECT_EQ(stack.peek()->record_id, make_id(2));
    EXPECT_EQ(stack.pop()->record_id, make_id(2));
    EXPECT_EQ(stack.pop()->record_id, make_id(1));
    EXPECT_TRUE(stack.is_empty());
}

TEST(Stack, PeekDoesNotChangeSize) {
    Stack stack;
    stack.push(make_action(UndoOperation::Add, 1));
    EXPECT_NE(stack.peek(), nullptr);
    EXPECT_NE(stack.peek(), nullptr);
    EXPECT_EQ(stack.size(), 1u);
}

TEST(Stack, BoundedOverflowIsReported) {
    Stack stack(3);
    EXPECT_EQ(stack.capacity(), 3u);
    ASSERT_TRUE(stack.push(make_action(UndoOperation::Add, 1)));
    ASSERT_TRUE(stack.push(make_action(UndoOperation::Add, 2)));
    ASSERT_TRUE(stack.push(make_action(UndoOperation::Add, 3)));

    EXPECT_TRUE(stack.is_full());
    EXPECT_FALSE(stack.push(make_action(UndoOperation::Add, 4)));
    EXPECT_EQ(stack.size(), 3u);
    EXPECT_EQ(stack.peek()->record_id, make_id(3));
}

TEST(Stack, GrowsUpToMaximumHistory) {
    Stack stack(10);
    for (std::uint8_t i = 1; i <= 10; ++i) {
        ASSERT_TRUE(stack.push(make_action(UndoOperation::Add, i)));
    }
    EXPECT_EQ(stack.size(), 10u);
    EXPECT_FALSE(stack.push(make_action(UndoOperation::Add, 11)));
}

TEST(Stack, SnapshotsMoveWithTheAction) {
    Stack stack;
    UndoAction action = make_snapshot_action(1, 16);
    const std::uint8_t first_byte = action.snapshot.data()[0];

    ASSERT_TRUE(stack.push(std::move(action)));
    EXPECT_TRUE(action.snapshot.empty());
    EXPECT_EQ(action.snapshot.size(), 0u);

    const auto popped = stack.pop();
    ASSERT_TRUE(popped.has_value());
    EXPECT_TRUE(popped->has_snapshot);
    ASSERT_EQ(popped->snapshot.size(), 16u);
    EXPECT_EQ(popped->snapshot.data()[0], first_byte);
}

TEST(Stack, ClearReleasesEveryAction) {
    Stack stack(5);
    for (std::uint8_t i = 1; i <= 3; ++i) {
        ASSERT_TRUE(stack.push(make_snapshot_action(i, 8)));
    }
    stack.clear();

    EXPECT_TRUE(stack.is_empty());
    EXPECT_EQ(stack.size(), 0u);
    EXPECT_EQ(stack.peek(), nullptr);
    EXPECT_FALSE(stack.pop().has_value());

    EXPECT_TRUE(stack.push(make_action(UndoOperation::Add, 9)));
    EXPECT_EQ(stack.size(), 1u);
}

TEST(Stack, RepeatedPushPopKeepsOrder) {
    Stack stack(4);
    for (int round = 0; round < 10; ++round) {
        ASSERT_TRUE(stack.push(make_action(UndoOperation::Update, 1)));
        ASSERT_TRUE(stack.push(make_action(UndoOperation::Update, 2)));
        EXPECT_EQ(stack.pop()->record_id, make_id(2));
        EXPECT_EQ(stack.pop()->record_id, make_id(1));
        EXPECT_FALSE(stack.pop().has_value());
    }
}

TEST(Stack, MoveTransfersActions) {
    Stack stack;
    stack.push(make_snapshot_action(1, 4));

    Stack moved(std::move(stack));
    EXPECT_TRUE(stack.is_empty());
    ASSERT_EQ(moved.size(), 1u);
    EXPECT_EQ(moved.peek()->record_id, make_id(1));

    Stack assigned;
    assigned = std::move(moved);
    ASSERT_EQ(assigned.size(), 1u);
    EXPECT_EQ(assigned.pop()->snapshot.size(), 4u);
}

TEST(UndoOperationNames, AreStable) {
    EXPECT_EQ(vaultx::undo_operation_name(UndoOperation::Add), "add");
    EXPECT_EQ(vaultx::undo_operation_name(UndoOperation::Update), "update");
    EXPECT_EQ(vaultx::undo_operation_name(UndoOperation::Delete), "delete");
}
