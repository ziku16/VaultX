#include <gtest/gtest.h>

#include <cstdint>
#include <stdexcept>
#include <utility>

#include "crypto/SecureMemory.hpp"
#include "dsa/CircularQueue.hpp"
#include "models/ImportJob.hpp"

namespace {

using vaultx::CircularQueue;
using vaultx::ImportJob;
using vaultx::SecureByteBuffer;

ImportJob make_job(std::uint64_t job_id, std::size_t ciphertext_size = 4) {
    ImportJob job;
    job.job_id = job_id;
    job.source_line = static_cast<std::uint32_t>(job_id);
    job.service_key_hint = "example.com";
    SecureByteBuffer bytes(ciphertext_size);
    for (std::size_t i = 0; i < ciphertext_size; ++i) {
        bytes.data()[i] = static_cast<std::uint8_t>(job_id + i);
    }
    job.ciphertext = std::move(bytes);
    return job;
}

}  // namespace

TEST(CircularQueue, EmptyQueue) {
    CircularQueue queue;
    EXPECT_TRUE(queue.is_empty());
    EXPECT_FALSE(queue.is_full());
    EXPECT_EQ(queue.size(), 0u);
    EXPECT_EQ(queue.capacity(), CircularQueue::kDefaultCapacity);
    EXPECT_EQ(queue.front(), nullptr);
    EXPECT_FALSE(queue.dequeue().has_value());
}

TEST(CircularQueue, InvalidCapacityRejected) {
    EXPECT_THROW(CircularQueue queue(0), std::invalid_argument);
}

TEST(CircularQueue, SingleJobRoundTrip) {
    CircularQueue queue(2);
    ASSERT_TRUE(queue.enqueue(make_job(7)));

    ASSERT_EQ(queue.size(), 1u);
    ASSERT_NE(queue.front(), nullptr);
    EXPECT_EQ(queue.front()->job_id, 7u);
    EXPECT_EQ(queue.front()->source_line, 7u);

    const auto job = queue.dequeue();
    ASSERT_TRUE(job.has_value());
    EXPECT_EQ(job->job_id, 7u);
    EXPECT_EQ(job->ciphertext.size(), 4u);
    EXPECT_TRUE(queue.is_empty());
}

TEST(CircularQueue, FifoOrder) {
    CircularQueue queue(4);
    for (std::uint64_t i = 1; i <= 3; ++i) {
        ASSERT_TRUE(queue.enqueue(make_job(i)));
    }
    EXPECT_EQ(queue.dequeue()->job_id, 1u);
    EXPECT_EQ(queue.dequeue()->job_id, 2u);
    EXPECT_EQ(queue.dequeue()->job_id, 3u);
    EXPECT_TRUE(queue.is_empty());
}

TEST(CircularQueue, FullQueueRejectsAndKeepsFront) {
    CircularQueue queue(2);
    ASSERT_TRUE(queue.enqueue(make_job(1)));
    ASSERT_TRUE(queue.enqueue(make_job(2)));
    EXPECT_TRUE(queue.is_full());
    EXPECT_FALSE(queue.enqueue(make_job(3)));
    EXPECT_EQ(queue.size(), 2u);
    EXPECT_EQ(queue.front()->job_id, 1u);
}

TEST(CircularQueue, WraparoundKeepsOrderAndSize) {
    CircularQueue queue(4);
    for (std::uint64_t i = 1; i <= 4; ++i) {
        ASSERT_TRUE(queue.enqueue(make_job(i)));
    }
    EXPECT_EQ(queue.dequeue()->job_id, 1u);
    EXPECT_EQ(queue.dequeue()->job_id, 2u);
    EXPECT_EQ(queue.size(), 2u);

    ASSERT_TRUE(queue.enqueue(make_job(5)));
    ASSERT_TRUE(queue.enqueue(make_job(6)));
    EXPECT_EQ(queue.size(), 4u);
    EXPECT_FALSE(queue.enqueue(make_job(7)));

    EXPECT_EQ(queue.dequeue()->job_id, 3u);
    EXPECT_EQ(queue.dequeue()->job_id, 4u);
    EXPECT_EQ(queue.dequeue()->job_id, 5u);
    EXPECT_EQ(queue.dequeue()->job_id, 6u);
    EXPECT_TRUE(queue.is_empty());
}

TEST(CircularQueue, SizeTracksWrapAcrossManyCycles) {
    CircularQueue queue(3);
    std::uint64_t next_id = 1;
    for (int round = 0; round < 10; ++round) {
        ASSERT_TRUE(queue.enqueue(make_job(next_id++)));
        ASSERT_TRUE(queue.enqueue(make_job(next_id++)));
        ASSERT_EQ(queue.size(), 2u);

        ASSERT_TRUE(queue.dequeue().has_value());
        EXPECT_EQ(queue.size(), 1u);

        ASSERT_TRUE(queue.enqueue(make_job(next_id++)));
        EXPECT_EQ(queue.size(), 2u);
        EXPECT_EQ(queue.front()->job_id, next_id - 2U);

        EXPECT_EQ(queue.dequeue()->job_id, next_id - 2U);
        EXPECT_EQ(queue.dequeue()->job_id, next_id - 1U);
        EXPECT_TRUE(queue.is_empty());
    }
}

TEST(CircularQueue, ClearThenReuse) {
    CircularQueue queue(2);
    ASSERT_TRUE(queue.enqueue(make_job(1)));
    queue.clear();

    EXPECT_TRUE(queue.is_empty());
    EXPECT_EQ(queue.size(), 0u);
    EXPECT_EQ(queue.capacity(), 2u);
    EXPECT_EQ(queue.front(), nullptr);
    EXPECT_FALSE(queue.dequeue().has_value());

    ASSERT_TRUE(queue.enqueue(make_job(2)));
    EXPECT_EQ(queue.front()->job_id, 2u);
}

TEST(CircularQueue, MoveTransfersJobs) {
    CircularQueue queue(3);
    ASSERT_TRUE(queue.enqueue(make_job(5)));
    ASSERT_TRUE(queue.enqueue(make_job(6)));

    CircularQueue moved(std::move(queue));
    EXPECT_TRUE(queue.is_empty());
    ASSERT_EQ(moved.size(), 2u);
    EXPECT_EQ(moved.dequeue()->job_id, 5u);

    CircularQueue assigned;
    assigned = std::move(moved);
    ASSERT_EQ(assigned.size(), 1u);
    EXPECT_EQ(assigned.dequeue()->job_id, 6u);
}

TEST(CircularQueue, CiphertextBuffersSurviveQueueOperations) {
    CircularQueue queue(2);
    ASSERT_TRUE(queue.enqueue(make_job(9, 6)));

    const auto job = queue.dequeue();
    ASSERT_TRUE(job.has_value());
    ASSERT_EQ(job->ciphertext.size(), 6u);
    EXPECT_EQ(job->ciphertext.data()[0], static_cast<std::uint8_t>(9));
    EXPECT_EQ(job->ciphertext.data()[5], static_cast<std::uint8_t>(14));
}

TEST(CircularQueue, SingleSlotWraps) {
    CircularQueue queue(1);
    for (std::uint64_t i = 1; i <= 5; ++i) {
        ASSERT_TRUE(queue.enqueue(make_job(i)));
        EXPECT_TRUE(queue.is_full());
        EXPECT_EQ(queue.dequeue()->job_id, i);
        EXPECT_TRUE(queue.is_empty());
    }
}
