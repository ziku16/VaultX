#include <gtest/gtest.h>

#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#include "TestSupport.hpp"
#include "crypto/SecureMemory.hpp"
#include "crypto/SodiumRuntime.hpp"
#include "storage/FileIO.hpp"

#if !defined(_WIN32)
#include <sys/stat.h>
#endif

namespace {

using vaultx::SecureByteBuffer;
using vaultx::storage::StorageError;

class FileIoTest : public ::testing::Test {
protected:
    static void SetUpTestSuite() {
        std::string error;
        ASSERT_TRUE(vaultx::crypto::initialize_sodium(error)) << error;
    }

    vxtest::TempDir temp_;
};

}  // namespace

TEST_F(FileIoTest, WriteAndReadRoundTrip) {
    const std::filesystem::path path = temp_.file("vault.vlt");
    const std::vector<std::uint8_t> bytes = {1, 2, 3, 4, 5, 6};

    StorageError error = StorageError::None;
    ASSERT_TRUE(vaultx::storage::write_file_atomic(path, bytes.data(), bytes.size(), error))
        << vaultx::storage::storage_error_name(error);
    EXPECT_TRUE(vaultx::storage::file_exists(path));

    SecureByteBuffer read;
    ASSERT_TRUE(vaultx::storage::read_whole_file(path, 1024, read, error));
    ASSERT_EQ(read.size(), bytes.size());
    for (std::size_t i = 0; i < bytes.size(); ++i) {
        EXPECT_EQ(read.data()[i], bytes[i]);
    }
}

TEST_F(FileIoTest, ReplaceKeepsSingleTargetFile) {
    const std::filesystem::path path = temp_.file("vault.vlt");
    const std::vector<std::uint8_t> first = {1, 1, 1};
    const std::vector<std::uint8_t> second = {2, 2, 2, 2};

    StorageError error = StorageError::None;
    ASSERT_TRUE(vaultx::storage::write_file_atomic(path, first.data(), first.size(), error));
    ASSERT_TRUE(vaultx::storage::write_file_atomic(path, second.data(), second.size(), error));

    SecureByteBuffer read;
    ASSERT_TRUE(vaultx::storage::read_whole_file(path, 1024, read, error));
    ASSERT_EQ(read.size(), second.size());
    EXPECT_EQ(read.data()[0], 2);

    std::size_t entries = 0;
    for (const auto& entry : std::filesystem::directory_iterator(temp_.path())) {
        static_cast<void>(entry);
        ++entries;
    }
    EXPECT_EQ(entries, 1u);  // no leftover temporary file
}

TEST_F(FileIoTest, EmptyFileIsReadable) {
    const std::filesystem::path path = temp_.file("empty.vlt");
    {
        std::ofstream output(path, std::ios::binary);
        ASSERT_TRUE(static_cast<bool>(output));
    }

    SecureByteBuffer read;
    StorageError error = StorageError::None;
    ASSERT_TRUE(vaultx::storage::read_whole_file(path, 1024, read, error));
    EXPECT_TRUE(read.empty());
}

TEST_F(FileIoTest, MissingFileReportsNotFound) {
    SecureByteBuffer read;
    StorageError error = StorageError::None;
    EXPECT_FALSE(vaultx::storage::read_whole_file(temp_.file("absent.vlt"), 1024, read, error));
    EXPECT_EQ(error, StorageError::NotFound);
}

TEST_F(FileIoTest, OversizedFileIsRejectedBeforeReading) {
    const std::filesystem::path path = temp_.file("big.vlt");
    const std::vector<std::uint8_t> bytes(64, 0xAA);
    ASSERT_TRUE(vxtest::write_raw(path, bytes));

    SecureByteBuffer read;
    StorageError error = StorageError::None;
    EXPECT_FALSE(vaultx::storage::read_whole_file(path, 32, read, error));
    EXPECT_EQ(error, StorageError::FileTooLarge);
    EXPECT_TRUE(read.empty());
}

TEST_F(FileIoTest, MissingDirectoryFailsWrite) {
    const std::filesystem::path path = temp_.file("no-such-dir/vault.vlt");
    const std::vector<std::uint8_t> bytes = {1};
    StorageError error = StorageError::None;
    EXPECT_FALSE(vaultx::storage::write_file_atomic(path, bytes.data(), bytes.size(), error));
    EXPECT_EQ(error, StorageError::WriteFailed);
    EXPECT_FALSE(std::filesystem::exists(path));
}

TEST_F(FileIoTest, EmptyPathIsRejected) {
    const std::vector<std::uint8_t> bytes = {1};
    StorageError error = StorageError::None;
    EXPECT_FALSE(vaultx::storage::write_file_atomic({}, bytes.data(), bytes.size(), error));
    EXPECT_EQ(error, StorageError::WriteFailed);
    EXPECT_FALSE(vaultx::storage::file_exists({}));
}

TEST_F(FileIoTest, WrittenFileIsOwnerOnly) {
#if !defined(_WIN32)
    const std::filesystem::path path = temp_.file("secure.vlt");
    const std::vector<std::uint8_t> bytes = {7};
    StorageError error = StorageError::None;
    ASSERT_TRUE(vaultx::storage::write_file_atomic(path, bytes.data(), bytes.size(), error));

    struct stat info {};
    ASSERT_EQ(::stat(path.c_str(), &info), 0);
    EXPECT_EQ(info.st_mode & 0777, 0600);
#endif
}

TEST_F(FileIoTest, DurabilityIsReportedAfterSuccessfulReplace) {
    const std::filesystem::path path = temp_.file("vault.vlt");
    const std::vector<std::uint8_t> bytes = {1, 2, 3};

    StorageError error = StorageError::None;
    vaultx::storage::ReplaceDurability durability =
        vaultx::storage::ReplaceDurability::NotReported;
    ASSERT_TRUE(vaultx::storage::write_file_atomic(path, bytes.data(), bytes.size(), error,
                                                   &durability));
#if !defined(_WIN32)
    EXPECT_EQ(durability, vaultx::storage::ReplaceDurability::Synced);
#endif

    // A failed write reports nothing and leaves the previous value untouched.
    vaultx::storage::ReplaceDurability untouched =
        vaultx::storage::ReplaceDurability::NotReported;
    EXPECT_FALSE(vaultx::storage::write_file_atomic({}, bytes.data(), bytes.size(), error,
                                                    &untouched));
    EXPECT_EQ(untouched, vaultx::storage::ReplaceDurability::NotReported);
}

TEST_F(FileIoTest, FailedReplaceKeepsPreviousFile) {
#if !defined(_WIN32)
    const std::filesystem::path path = temp_.file("vault.vlt");
    const std::vector<std::uint8_t> first = {1, 2, 3, 4};
    const std::vector<std::uint8_t> second = {9, 9, 9};

    StorageError error = StorageError::None;
    ASSERT_TRUE(vaultx::storage::write_file_atomic(path, first.data(), first.size(), error));

    {
        // A read-only directory makes temporary-file creation fail before any
        // replacement can happen.
        vxtest::ScopedDirectoryMode locked(temp_.path(), std::filesystem::perms::owner_read |
                                                           std::filesystem::perms::owner_exec);
        EXPECT_FALSE(vaultx::storage::write_file_atomic(path, second.data(), second.size(), error));
        EXPECT_EQ(error, StorageError::WriteFailed);
    }

    SecureByteBuffer read;
    ASSERT_TRUE(vaultx::storage::read_whole_file(path, 1024, read, error));
    ASSERT_EQ(read.size(), first.size());
    EXPECT_EQ(std::memcmp(read.data(), first.data(), first.size()), 0);

    std::size_t entries = 0;
    for (const auto& entry : std::filesystem::directory_iterator(temp_.path())) {
        static_cast<void>(entry);
        ++entries;
    }
    EXPECT_EQ(entries, 1u);  // no leftover temporary file
#endif
}

TEST_F(FileIoTest, EmptyPayloadFileCanBeWritten) {
    const std::filesystem::path path = temp_.file("zero.vlt");
    StorageError error = StorageError::None;
    EXPECT_TRUE(vaultx::storage::write_file_atomic(path, nullptr, 0, error));
    EXPECT_TRUE(vaultx::storage::file_exists(path));
    EXPECT_EQ(std::filesystem::file_size(path), 0u);
}
