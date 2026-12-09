#pragma once

#include <array>
#include <cstdint>
#include <string>

#include "crypto/SecureMemory.hpp"

namespace vaultx {

/// One queued encrypted import job (PRD section 3.4).
/// The plaintext credential never enters the queue: only ciphertext and
/// non-sensitive metadata are stored.
struct ImportJob {
    std::uint64_t job_id = 0;
    std::uint32_t source_line = 0;
    std::string service_key_hint;  ///< normalized key for progress display
    SecureByteBuffer ciphertext;
    std::array<std::uint8_t, 24> nonce{};
};

}  // namespace vaultx
