#include "dsa/Stack.hpp"

#include <algorithm>
#include <stdexcept>
#include <utility>

namespace vaultx {

Stack::Stack(std::size_t max_history) : max_history_(max_history) {
    if (max_history_ == 0) {
        throw std::invalid_argument("Stack max history must be at least 1");
    }
    allocated_ = std::min(kInitialAllocation, max_history_);
    data_ = new UndoAction[allocated_];
}

Stack::~Stack() {
    delete[] data_;
}

Stack::Stack(Stack&& other) noexcept
    : data_(other.data_),
      size_(other.size_),
      allocated_(other.allocated_),
      max_history_(other.max_history_) {
    other.data_ = nullptr;
    other.size_ = 0;
    other.allocated_ = 0;
    other.max_history_ = 0;
}

Stack& Stack::operator=(Stack&& other) noexcept {
    if (this != &other) {
        delete[] data_;
        data_ = other.data_;
        size_ = other.size_;
        allocated_ = other.allocated_;
        max_history_ = other.max_history_;
        other.data_ = nullptr;
        other.size_ = 0;
        other.allocated_ = 0;
        other.max_history_ = 0;
    }
    return *this;
}

bool Stack::grow() {
    if (allocated_ >= max_history_) {
        return false;
    }
    std::size_t next = allocated_ == 0 ? kInitialAllocation : allocated_ * 2;
    if (next > max_history_) {
        next = max_history_;
    }
    if (next <= allocated_) {
        return false;
    }

    UndoAction* fresh = new UndoAction[next];
    for (std::size_t i = 0; i < size_; ++i) {
        fresh[i] = std::move(data_[i]);
    }
    delete[] data_;
    data_ = fresh;
    allocated_ = next;
    return true;
}

bool Stack::push(UndoAction&& action) {
    if (size_ >= max_history_) {
        return false;
    }
    if (size_ == allocated_ && !grow()) {
        return false;
    }
    data_[size_] = std::move(action);
    ++size_;
    return true;
}

const UndoAction* Stack::peek() const noexcept {
    if (size_ == 0) {
        return nullptr;
    }
    return &data_[size_ - 1];
}

UndoAction* Stack::peek() noexcept {
    if (size_ == 0) {
        return nullptr;
    }
    return &data_[size_ - 1];
}

std::optional<UndoAction> Stack::pop() {
    if (size_ == 0) {
        return std::nullopt;
    }
    std::size_t index = size_ - 1;
    UndoAction action = std::move(data_[index]);
    data_[index] = UndoAction{};  // release the cleared slot now
    --size_;
    return action;
}

void Stack::clear() noexcept {
    delete[] data_;
    data_ = nullptr;
    size_ = 0;
    allocated_ = 0;
}

}  // namespace vaultx
