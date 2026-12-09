#include "dsa/CircularQueue.hpp"

#include <stdexcept>
#include <utility>

namespace vaultx {

CircularQueue::CircularQueue(std::size_t capacity) : capacity_(capacity) {
    if (capacity_ == 0) {
        throw std::invalid_argument("CircularQueue capacity must be at least 1");
    }
    slots_ = new ImportJob[capacity_];
}

CircularQueue::~CircularQueue() {
    delete[] slots_;
}

CircularQueue::CircularQueue(CircularQueue&& other) noexcept
    : slots_(other.slots_),
      capacity_(other.capacity_),
      front_(other.front_),
      count_(other.count_) {
    other.slots_ = nullptr;
    other.capacity_ = 0;
    other.front_ = 0;
    other.count_ = 0;
}

CircularQueue& CircularQueue::operator=(CircularQueue&& other) noexcept {
    if (this != &other) {
        delete[] slots_;
        slots_ = other.slots_;
        capacity_ = other.capacity_;
        front_ = other.front_;
        count_ = other.count_;
        other.slots_ = nullptr;
        other.capacity_ = 0;
        other.front_ = 0;
        other.count_ = 0;
    }
    return *this;
}

bool CircularQueue::enqueue(ImportJob&& job) {
    if (is_full()) {
        return false;
    }
    const std::size_t rear = (front_ + count_) % capacity_;
    slots_[rear] = std::move(job);
    ++count_;
    return true;
}

std::optional<ImportJob> CircularQueue::dequeue() {
    if (is_empty()) {
        return std::nullopt;
    }
    ImportJob job = std::move(slots_[front_]);
    slots_[front_] = ImportJob{};  // release the moved-from slot now
    front_ = (front_ + 1) % capacity_;
    --count_;
    return job;
}

const ImportJob* CircularQueue::front() const noexcept {
    if (is_empty()) {
        return nullptr;
    }
    return &slots_[front_];
}

void CircularQueue::clear() noexcept {
    for (std::size_t i = 0; i < capacity_; ++i) {
        slots_[i] = ImportJob{};  // release every queued ciphertext buffer
    }
    front_ = 0;
    count_ = 0;
}

}  // namespace vaultx
