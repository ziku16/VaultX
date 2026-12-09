#include <gtest/gtest.h>

#include <sstream>
#include <string>

#include "crypto/SodiumRuntime.hpp"
#include "ui/CLI.hpp"

namespace {

class CliTest : public ::testing::Test {
protected:
    static void SetUpTestSuite() {
        std::string error;
        ASSERT_TRUE(vaultx::crypto::initialize_sodium(error)) << error;
    }

    int run_with(const std::string& input, std::string& output) {
        std::istringstream in(input);
        std::ostringstream out;
        const int code = cli_.run(in, out);
        output = out.str();
        return code;
    }

    vaultx::ui::CLI cli_;
};

}  // namespace

TEST_F(CliTest, LaunchesAndExitsCleanly) {
    std::string output;
    EXPECT_EQ(run_with("exit\n", output), 0);
    EXPECT_NE(output.find("VaultX"), std::string::npos);
    EXPECT_NE(output.find("Goodbye."), std::string::npos);
}

TEST_F(CliTest, StopsAtEndOfInput) {
    std::string output;
    EXPECT_EQ(run_with("", output), 0);
    EXPECT_NE(output.find("vaultx>"), std::string::npos);
}

TEST_F(CliTest, StatusReportsCryptoReadiness) {
    std::string output;
    EXPECT_EQ(run_with("status\nexit\n", output), 0);
    EXPECT_NE(output.find("Argon2id"), std::string::npos);
    EXPECT_NE(output.find("supported"), std::string::npos);
    EXPECT_EQ(output.find("UNSUPPORTED"), std::string::npos);
}

TEST_F(CliTest, UnknownCommandIsReported) {
    std::string output;
    EXPECT_EQ(run_with("frobnicate\nexit\n", output), 0);
    EXPECT_NE(output.find("Unknown command"), std::string::npos);
}
