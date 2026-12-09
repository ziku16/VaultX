#pragma once

#include <cstddef>
#include <optional>

#include "models/ImportJob.hpp"

namespace vaultx {

/// Custom fixed-capacity circular queue for encrypted import jobs
/// (PRD section 7, DSA 5).
///
/// Indices are `front_` plus `count_` modulo `capacity_`; no resizing, so the
/// memory held by queued ciphertext is bounded. No `std::queue` or `std::deque`.
class CircularQueue {
public:
    static constexpr std::size_t kDefaultCapacity = 32;

    /// Throws std::invalid_argument when `capacity` is 0.
    explicit CircularQueue(std::size_t capacity = kDefaultCapacity);
    ~CircularQueue();

    CircularQueue(const CircularQueue&) = delete;
    CircularQueue& operator=(const CircularQueue&) = delete;
    CircularQueue(CircularQueue&& other) noexcept;
    CircularQueue& operator=(CircularQueue&& other) noexcept;

    /// Append a job at the rear. Returns false when full; the caller reports the
    /// unqueued input (PRD section 7, DSA 5 overflow policy).
    bool enqueue(ImportJob&& job);

    /// Remove and return the job at the front. nullopt when empty.
    std::optional<ImportJob> dequeue();

    /// Peek at the front job without removing it, or nullptr when empty.
    const ImportJob* front() const noexcept;

    bool is_empty() const noexcept { return count_ == 0; }
    bool is_full() const noexcept { return count_ == capacity_; }
    std::size_t size() const noexcept { return count_; }
    std::size_t capacity() const noexcept { return capacity_; }

    /// Release all queued jobs and reset the indices.
    void clear() noexcept;

private:
    ImportJob* slots_ = nullptr;
    std::size_t capacity_ = 0;
    std::size_t front_ = 0;
    std::size_t count_ = 0;
};

}  // namespace vaultx
