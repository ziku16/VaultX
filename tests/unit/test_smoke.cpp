#include <gtest/gtest.h>

#include <string_view>

#include "app/AppInfo.hpp"

// Proves the test binary builds and links against the core library.
TEST(BuildSmoke, ApplicationIdentityIsPresent) {
    EXPECT_FALSE(vaultx::kAppName.empty());
    EXPECT_FALSE(vaultx::kAppVersion.empty());
    EXPECT_EQ(vaultx::kAppName, std::string_view{"VaultX"});
}
