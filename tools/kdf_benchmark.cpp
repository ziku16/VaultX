// VaultX KDF benchmark tool.
//
// This program is not part of the vault application. It measures the approved
// Argon2id profiles and can measure a raw custom cost for planning a future
// profile. It never writes a vault and never changes production policy.

#include <sodium.h>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <fstream>
#include <string>
#include <thread>
#include <vector>

#include "crypto/KeyDerivation.hpp"
#include "crypto/SecureMemory.hpp"
#include "crypto/SodiumRuntime.hpp"

namespace {

using Clock = std::chrono::steady_clock;

std::string first_field(const std::string& path, const std::string& prefix) {
    std::ifstream input(path);
    std::string line;
    while (std::getline(input, line)) {
        if (line.rfind(prefix, 0) != 0) {
            continue;
        }
        const auto separator = line.find_first_of(":=");
        if (separator == std::string::npos) {
            continue;
        }
        std::string value = line.substr(separator + 1);
        const auto start = value.find_first_not_of(" \t");
        if (start == std::string::npos) {
            return "unknown";
        }
        return value.substr(start);
    }
    return "unknown";
}

double milliseconds(Clock::duration duration) {
    return std::chrono::duration<double, std::milli>(duration).count();
}

double median(std::vector<double> values) {
    if (values.empty()) {
        return 0.0;
    }
    std::sort(values.begin(), values.end());
    const std::size_t middle = values.size() / 2;
    if (values.size() % 2 == 0) {
        return (values[middle - 1] + values[middle]) / 2.0;
    }
    return values[middle];
}

void print_times(const std::string& label, std::uint64_t ops, std::uint64_t mem_bytes,
                 const std::vector<double>& times) {
    if (times.empty()) {
        std::printf("%-28s no samples\n", label.c_str());
        return;
    }
    const double lowest = *std::min_element(times.begin(), times.end());
    const double highest = *std::max_element(times.begin(), times.end());
    std::printf("%-28s ops=%llu mem=%llu MiB  median=%7.1f ms  min=%7.1f ms  max=%7.1f ms  n=%zu\n",
                label.c_str(), static_cast<unsigned long long>(ops),
                static_cast<unsigned long long>(mem_bytes / (1024ULL * 1024ULL)),
                median(times), lowest, highest, times.size());
}

void benchmark_approved(std::uint8_t profile, int iterations) {
    const auto parameters = vaultx::crypto::make_kdf_parameters(profile);
    if (!parameters.has_value()) {
        std::printf("profile %u is not approved by this build\n",
                    static_cast<unsigned>(profile));
        return;
    }

    vaultx::SecureText password("vaultx benchmark password, not a secret");
    std::vector<double> times;
    std::string error;

    // One untimed warm-up run, excluded from the statistics.
    {
        vaultx::SecretKey warm_up;
        if (!vaultx::crypto::derive_key(password, *parameters, warm_up, error)) {
            std::printf("warm-up derivation failed: %s\n", error.c_str());
            return;
        }
    }

    for (int i = 0; i < iterations; ++i) {
        vaultx::SecretKey key;
        const auto start = Clock::now();
        if (!vaultx::crypto::derive_key(password, *parameters, key, error)) {
            std::printf("derivation failed: %s\n", error.c_str());
            return;
        }
        times.push_back(milliseconds(Clock::now() - start));
    }

    print_times("profile " + std::to_string(profile), parameters->ops_limit,
                parameters->mem_limit, times);
}

/// Raw Argon2id measurement for planning. Not part of the approved profiles.
void benchmark_raw(std::uint64_t ops, std::uint64_t mem_mib, int iterations) {
    const std::size_t mem_bytes =
        static_cast<std::size_t>(mem_mib) * 1024U * 1024U;
    const std::string password = "vaultx benchmark password, not a secret";
    unsigned char salt[crypto_pwhash_SALTBYTES] = {};
    randombytes_buf(salt, sizeof(salt));
    unsigned char key[32] = {};

    // Two untimed warm-up runs, excluded from the statistics.
    for (int i = 0; i < 2; ++i) {
        if (crypto_pwhash(key, sizeof(key), password.c_str(),
                          static_cast<unsigned long long>(password.size()), salt,
                          static_cast<unsigned long long>(ops), mem_bytes,
                          crypto_pwhash_ALG_ARGON2ID13) != 0) {
            std::printf("raw Argon2id warm-up failed\n");
            return;
        }
    }

    std::vector<double> times;
    for (int i = 0; i < iterations; ++i) {
        const auto start = Clock::now();
        if (crypto_pwhash(key, sizeof(key), password.c_str(),
                          static_cast<unsigned long long>(password.size()), salt,
                          static_cast<unsigned long long>(ops), mem_bytes,
                          crypto_pwhash_ALG_ARGON2ID13) != 0) {
            std::printf("raw Argon2id failed (memory limit may be too high)\n");
            return;
        }
        times.push_back(milliseconds(Clock::now() - start));
    }
    sodium_memzero(key, sizeof(key));
    print_times("raw candidate", ops, static_cast<std::uint64_t>(mem_bytes), times);
}

}  // namespace

int main(int argc, char** argv) {
    std::string init_error;
    if (!vaultx::crypto::initialize_sodium(init_error)) {
        std::fprintf(stderr, "cannot initialize libsodium: %s\n", init_error.c_str());
        return 1;
    }

    std::printf("libsodium : %s\n", sodium_version_string());
    std::printf("CPU       : %s\n", first_field("/proc/cpuinfo", "model name").c_str());
    std::printf("OS        : %s\n", first_field("/etc/os-release", "PRETTY_NAME").c_str());
    std::printf("threads   : %u\n\n", std::thread::hardware_concurrency());

    benchmark_approved(vaultx::crypto::kKdfProfileInteractive, 7);
    benchmark_approved(vaultx::crypto::kKdfProfileModerate, 3);

    if (argc == 4) {
        const std::uint64_t ops = std::strtoull(argv[1], nullptr, 10);
        const std::uint64_t mem_mib = std::strtoull(argv[2], nullptr, 10);
        const int iterations = std::atoi(argv[3]);
        if (ops == 0 || mem_mib == 0 || iterations <= 0) {
            std::fprintf(stderr, "usage: %s [ops mem_mib iterations]\n", argv[0]);
            return 2;
        }
        std::printf("\n");
        benchmark_raw(ops, mem_mib, iterations);
    }
    return 0;
}
