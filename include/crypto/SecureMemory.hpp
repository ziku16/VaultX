#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace vaultx {

/// Move-only byte buffer that zeroes its storage on release, move-out and
/// destruction. Used for serialized plaintext, AEAD staging and ciphertext.
///
/// Limits (PRD section 5.5): zeroing an owned buffer cannot erase copies that
/// the C++ runtime, the allocator or the operating system made elsewhere.
class SecureByteBuffer {
public:
    SecureByteBuffer() noexcept = default;

    /// Allocate `size` zero-filled bytes. `size` 0 gives an empty buffer.
    explicit SecureByteBuffer(std::size_t size);

    ~SecureByteBuffer();

    SecureByteBuffer(const SecureByteBuffer&) = delete;
    SecureByteBuffer& operator=(const SecureByteBuffer&) = delete;

    SecureByteBuffer(SecureByteBuffer&& other) noexcept;
    SecureByteBuffer& operator=(SecureByteBuffer&& other) noexcept;

    /// Copy `size` bytes into a new buffer.
    static SecureByteBuffer from_bytes(const std::uint8_t* data, std::size_t size);

    std::uint8_t* data() noexcept { return data_; }
    const std::uint8_t* data() const noexcept { return data_; }
    std::size_t size() const noexcept { return size_; }
    bool empty() const noexcept { return size_ == 0; }

    /// Zero the bytes and release the allocation. Safe on an empty buffer.
    void clear() noexcept;

    /// Byte-wise comparison in constant time for equal sizes.
    bool equals(const SecureByteBuffer& other) const noexcept;

private:
    void release() noexcept;

    std::uint8_t* data_ = nullptr;
    std::size_t size_ = 0;
};

/// Move-only mutable text buffer for a master password.
///
/// The copy from the caller's input exists in that caller's memory and cannot
/// be erased by VaultX. Keep this buffer's lifetime as short as possible.
class SecureText {
public:
    SecureText() noexcept = default;
    explicit SecureText(std::string_view text);
    ~SecureText();

    SecureText(const SecureText&) = delete;
    SecureText& operator=(const SecureText&) = delete;

    SecureText(SecureText&& other) noexcept;
    SecureText& operator=(SecureText&& other) noexcept;

    SecureText& assign(std::string_view text);

    std::string_view view() const noexcept;
    std::size_t size() const noexcept { return size_; }
    bool empty() const noexcept { return size_ == 0; }

    /// Zero the characters and release the allocation.
    void clear() noexcept;

private:
    void release() noexcept;

    char* data_ = nullptr;
    std::size_t size_ = 0;
};

/// Fixed 32-byte encryption key in libsodium-managed, optionally locked memory.
///
/// The allocation is zeroed on clear, move-out and destruction. `sodium_mlock`
/// may fail; `locked()` reports the result instead of promising locked memory.
class SecretKey {
public:
    static constexpr std::size_t kSize = 32;

    SecretKey() noexcept;
    ~SecretKey();

    SecretKey(const SecretKey&) = delete;
    SecretKey& operator=(const SecretKey&) = delete;

    SecretKey(SecretKey&& other) noexcept;
    SecretKey& operator=(SecretKey&& other) noexcept;

    std::uint8_t* data() noexcept { return data_; }
    const std::uint8_t* data() const noexcept { return data_; }
    static constexpr std::size_t size() noexcept { return kSize; }

    bool valid() const noexcept { return data_ != nullptr; }
    bool locked() const noexcept { return locked_; }

    /// Zero the key material and release the memory.
    void clear() noexcept;

private:
    void allocate() noexcept;
    void release() noexcept;

    std::uint8_t* data_ = nullptr;
    bool locked_ = false;
    bool sodium_allocated_ = false;
};

}  // namespace vaultx
