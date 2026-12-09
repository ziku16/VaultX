#pragma once

#include <cstddef>
#include <optional>

#include "models/UndoAction.hpp"

namespace vaultx {

/// Custom bounded LIFO stack of undo actions (PRD section 7, DSA 4).
///
/// Storage is a manually managed array of move-only UndoAction values that
/// grows by doubling up to `max_history`. No `std::stack` and no `std::vector`
/// as the stack implementation.
class Stack {
public:
    static constexpr std::size_t kDefaultMaxHistory = 100;
    static constexpr std::size_t kInitialAllocation = 8;

    /// Throws std::invalid_argument when `max_history` is 0.
    explicit Stack(std::size_t max_history = kDefaultMaxHistory);
    ~Stack();

    Stack(const Stack&) = delete;
    Stack& operator=(const Stack&) = delete;
    Stack(Stack&& other) noexcept;
    Stack& operator=(Stack&& other) noexcept;

    /// Push one action. Returns false when the history is full; the caller must
    /// then reject the mutation before changing data (PRD section 11.3).
    bool push(UndoAction&& action);

    /// Top action, or nullptr when empty. Valid until the next mutation.
    const UndoAction* peek() const noexcept;
    UndoAction* peek() noexcept;

    /// Remove and return the top action. nullopt when empty (underflow).
    std::optional<UndoAction> pop();

    /// Release every action, zeroing snapshot buffers through their destructors.
    void clear() noexcept;

    bool is_empty() const noexcept { return size_ == 0; }
    bool is_full() const noexcept { return size_ == max_history_; }
    std::size_t size() const noexcept { return size_; }
    std::size_t capacity() const noexcept { return max_history_; }

private:
    bool grow();

    UndoAction* data_ = nullptr;
    std::size_t size_ = 0;
    std::size_t allocated_ = 0;
    std::size_t max_history_ = kDefaultMaxHistory;
};

}  // namespace vaultx
