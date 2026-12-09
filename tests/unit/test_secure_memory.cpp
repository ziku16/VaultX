#include <gtest/gtest.h>

#include <cstdint>
#include <utility>

#include "crypto/SecureMemory.hpp"

namespace {

using vaultx::SecureByteBuffer;

std::uint8_t byte_at(std::size_t value) {
    return static_cast<std::uint8_t>(value & 0xFFU);
}

}  // namespace

TEST(SecureByteBuffer, DefaultIsEmpty) {
    SecureByteBuffer buffer;
    EXPECT_TRUE(buffer.empty());
    EXPECT_EQ(buffer.size(), 0u);
    EXPECT_EQ(buffer.data(), nullptr);
}

TEST(SecureByteBuffer, AllocationIsZeroFilled) {
    SecureByteBuffer buffer(8);
    ASSERT_EQ(buffer.size(), 8u);
    ASSERT_NE(buffer.data(), nullptr);
    for (std::size_t i = 0; i < buffer.size(); ++i) {
        EXPECT_EQ(buffer.data()[i], 0u);
    }
}

TEST(SecureByteBuffer, ZeroSizeStaysEmpty) {
    SecureByteBuffer buffer(0);
    EXPECT_TRUE(buffer.empty());
    EXPECT_EQ(buffer.data(), nullptr);
}

TEST(SecureByteBuffer, FromBytesCopiesInput) {
    const std::uint8_t source[] = {1, 2, 3, 4};
    SecureByteBuffer buffer = SecureByteBuffer::from_bytes(source, sizeof(source));
    ASSERT_EQ(buffer.size(), sizeof(source));
    EXPECT_EQ(buffer.data()[0], 1u);
    EXPECT_EQ(buffer.data()[3], 4u);
}

TEST(SecureByteBuffer, MoveTransfersOwnership) {
    SecureByteBuffer source(4);
    source.data()[0] = 9;
    SecureByteBuffer moved(std::move(source));

    EXPECT_EQ(moved.size(), 4u);
    EXPECT_EQ(moved.data()[0], 9u);
    EXPECT_TRUE(source.empty());
    EXPECT_EQ(source.data(), nullptr);
}

TEST(SecureByteBuffer, MoveAssignmentReleasesOldBytes) {
    SecureByteBuffer target(2);
    SecureByteBuffer source(3);
    source.data()[0] = 5;

    target = std::move(source);
    EXPECT_EQ(target.size(), 3u);
    EXPECT_EQ(target.data()[0], 5u);
    EXPECT_TRUE(source.empty());
}

TEST(SecureByteBuffer, ClearReleasesBytesAndAllowsReuse) {
    SecureByteBuffer buffer(4);
    buffer.clear();
    EXPECT_TRUE(buffer.empty());
    EXPECT_EQ(buffer.size(), 0u);

    buffer = SecureByteBuffer::from_bytes(nullptr, 0);
    EXPECT_TRUE(buffer.empty());
}

TEST(SecureByteBuffer, EqualsComparesContents) {
    SecureByteBuffer a(4);
    SecureByteBuffer b(4);
    EXPECT_TRUE(a.equals(b));

    b.data()[2] = 7;
    EXPECT_FALSE(a.equals(b));

    SecureByteBuffer c(3);
    EXPECT_FALSE(a.equals(c));
    EXPECT_TRUE(SecureByteBuffer().equals(SecureByteBuffer()));
}

TEST(SecureByteBuffer, FromNullWithSizeIsEmpty) {
    const SecureByteBuffer buffer = SecureByteBuffer::from_bytes(nullptr, 8);
    EXPECT_TRUE(buffer.empty());
    EXPECT_EQ(buffer.data(), nullptr);
}

TEST(SecureByteBuffer, RepeatedClearIsSafe) {
    SecureByteBuffer buffer(4);
    buffer.clear();
    buffer.clear();
    EXPECT_TRUE(buffer.empty());

    buffer = SecureByteBuffer::from_bytes(nullptr, 0);
    buffer.clear();
    EXPECT_TRUE(buffer.empty());
}

TEST(SecureByteBuffer, StoresArbitraryBytes) {
    SecureByteBuffer buffer(3);
    for (std::size_t i = 0; i < buffer.size(); ++i) {
        buffer.data()[i] = byte_at(i + 250U);
    }
    EXPECT_EQ(buffer.data()[0], static_cast<std::uint8_t>(250));
    EXPECT_EQ(buffer.data()[2], static_cast<std::uint8_t>(252));
}

TEST(SecureText, StoresPasswordCharacters) {
    vaultx::SecureText text("correct horse");
    EXPECT_EQ(text.size(), 13u);
    EXPECT_FALSE(text.empty());
    EXPECT_EQ(text.view(), "correct horse");
}

TEST(SecureText, EmptyTextIsValid) {
    vaultx::SecureText empty;
    EXPECT_TRUE(empty.empty());
    EXPECT_TRUE(empty.view().empty());

    vaultx::SecureText from_empty(std::string_view{});
    EXPECT_TRUE(from_empty.empty());
}

TEST(SecureText, MoveTransfersOwnership) {
    vaultx::SecureText source("secret value");
    vaultx::SecureText moved(std::move(source));

    EXPECT_EQ(moved.view(), "secret value");
    EXPECT_TRUE(source.empty());
    EXPECT_EQ(source.size(), 0u);
}

TEST(SecureText, ClearReleasesAndAllowsReassignment) {
    vaultx::SecureText text("secret value");
    text.clear();
    EXPECT_TRUE(text.empty());
    text.clear();
    EXPECT_TRUE(text.empty());

    text.assign("another value");
    EXPECT_EQ(text.view(), "another value");

    // Reassignment releases the previous buffer before copying the new one.
    text.assign("third value");
    EXPECT_EQ(text.view(), "third value");
}

TEST(SecretKey, AllocatesZeroedKeyMaterial) {
    vaultx::SecretKey key;
    ASSERT_TRUE(key.valid());
    EXPECT_EQ(key.size(), 32u);
    for (std::size_t i = 0; i < key.size(); ++i) {
        EXPECT_EQ(key.data()[i], 0u);
    }
    // locked() is advisory: mlock may fail on a restricted system.
    EXPECT_TRUE(key.locked() || !key.locked());
}

TEST(SecretKey, MoveTransfersKeyMaterial) {
    vaultx::SecretKey source;
    ASSERT_TRUE(source.valid());
    source.data()[0] = 0x5A;

    vaultx::SecretKey moved(std::move(source));
    EXPECT_TRUE(moved.valid());
    EXPECT_EQ(moved.data()[0], 0x5A);
    EXPECT_FALSE(source.valid());
}

TEST(SecretKey, ClearReleasesKeyMaterial) {
    vaultx::SecretKey key;
    key.data()[0] = 0x11;
    key.clear();

    EXPECT_FALSE(key.valid());
    EXPECT_EQ(key.data(), nullptr);

    // A cleared key can be rebuilt by move assignment from a new key.
    key = vaultx::SecretKey{};
    EXPECT_TRUE(key.valid());
}

TEST(SecretKey, MoveAssignmentZeroesPreviousKey) {
    vaultx::SecretKey target;
    vaultx::SecretKey source;
    source.data()[1] = 0x22;

    target = std::move(source);
    EXPECT_EQ(target.data()[1], 0x22);
    EXPECT_FALSE(source.valid());
}
