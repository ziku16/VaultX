#include "crypto/SecureMemory.hpp"

#include <sodium.h>

#include <algorithm>
#include <cstring>

#include "crypto/SodiumRuntime.hpp"

namespace vaultx {

// ---------------------------------------------------------------------------
// SecureByteBuffer
// ---------------------------------------------------------------------------

SecureByteBuffer::SecureByteBuffer(std::size_t size) : size_(size) {
    if (size_ > 0) {
        data_ = new std::uint8_t[size_]();
    }
}

SecureByteBuffer::~SecureByteBuffer() {
    release();
}

SecureByteBuffer::SecureByteBuffer(SecureByteBuffer&& other) noexcept
    : data_(other.data_), size_(other.size_) {
    other.data_ = nullptr;
    other.size_ = 0;
}

SecureByteBuffer& SecureByteBuffer::operator=(SecureByteBuffer&& other) noexcept {
    if (this != &other) {
        release();
        data_ = other.data_;
        size_ = other.size_;
        other.data_ = nullptr;
        other.size_ = 0;
    }
    return *this;
}

SecureByteBuffer SecureByteBuffer::from_bytes(const std::uint8_t* data, std::size_t size) {
    if (data == nullptr || size == 0) {
        return SecureByteBuffer{};
    }
    SecureByteBuffer buffer(size);
    std::copy(data, data + size, buffer.data_);
    return buffer;
}

void SecureByteBuffer::clear() noexcept {
    release();
}

void SecureByteBuffer::release() noexcept {
    if (data_ != nullptr) {
        if (size_ > 0) {
            sodium_memzero(data_, size_);
        }
        delete[] data_;
        data_ = nullptr;
    }
    size_ = 0;
}

bool SecureByteBuffer::equals(const SecureByteBuffer& other) const noexcept {
    if (size_ != other.size_) {
        return false;
    }
    if (size_ == 0) {
        return true;
    }
    return sodium_memcmp(data_, other.data_, size_) == 0;
}

// ---------------------------------------------------------------------------
// SecureText
// ---------------------------------------------------------------------------

SecureText::SecureText(std::string_view text) {
    assign(text);
}

SecureText::~SecureText() {
    release();
}

SecureText::SecureText(SecureText&& other) noexcept : data_(other.data_), size_(other.size_) {
    other.data_ = nullptr;
    other.size_ = 0;
}

SecureText& SecureText::operator=(SecureText&& other) noexcept {
    if (this != &other) {
        release();
        data_ = other.data_;
        size_ = other.size_;
        other.data_ = nullptr;
        other.size_ = 0;
    }
    return *this;
}

SecureText& SecureText::assign(std::string_view text) {
    release();
    if (!text.empty()) {
        data_ = new char[text.size()];
        size_ = text.size();
        std::memcpy(data_, text.data(), size_);
    }
    return *this;
}

std::string_view SecureText::view() const noexcept {
    if (data_ == nullptr) {
        return {};
    }
    return std::string_view(data_, size_);
}

void SecureText::clear() noexcept {
    release();
}

void SecureText::release() noexcept {
    if (data_ != nullptr) {
        if (size_ > 0) {
            sodium_memzero(data_, size_);
        }
        delete[] data_;
        data_ = nullptr;
    }
    size_ = 0;
}

// ---------------------------------------------------------------------------
// SecretKey
// ---------------------------------------------------------------------------

SecretKey::SecretKey() noexcept {
    allocate();
}

SecretKey::~SecretKey() {
    release();
}

SecretKey::SecretKey(SecretKey&& other) noexcept
    : data_(other.data_), locked_(other.locked_), sodium_allocated_(other.sodium_allocated_) {
    other.data_ = nullptr;
    other.locked_ = false;
    other.sodium_allocated_ = false;
}

SecretKey& SecretKey::operator=(SecretKey&& other) noexcept {
    if (this != &other) {
        release();
        data_ = other.data_;
        locked_ = other.locked_;
        sodium_allocated_ = other.sodium_allocated_;
        other.data_ = nullptr;
        other.locked_ = false;
        other.sodium_allocated_ = false;
    }
    return *this;
}

void SecretKey::allocate() noexcept {
    // sodium_malloc() requires an initialized libsodium runtime.
    std::string init_error;
    if (!crypto::initialize_sodium(init_error)) {
        data_ = nullptr;
        return;
    }

    data_ = static_cast<std::uint8_t*>(sodium_malloc(kSize));
    if (data_ != nullptr) {
        sodium_allocated_ = true;
        locked_ = sodium_mlock(data_, kSize) == 0;
    } else {
        // libsodium guard-page allocation failed; fall back to ordinary memory.
        data_ = new (std::nothrow) std::uint8_t[kSize]();
        sodium_allocated_ = false;
        locked_ = false;
    }
    if (data_ != nullptr) {
        sodium_memzero(data_, kSize);
    }
}

void SecretKey::clear() noexcept {
    release();
}

void SecretKey::release() noexcept {
    if (data_ != nullptr) {
        sodium_memzero(data_, kSize);
        if (sodium_allocated_) {
            if (locked_) {
                sodium_munlock(data_, kSize);
            }
            sodium_free(data_);
        } else {
            delete[] data_;
        }
        data_ = nullptr;
    }
    locked_ = false;
    sodium_allocated_ = false;
}

}  // namespace vaultx
