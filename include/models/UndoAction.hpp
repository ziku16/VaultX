#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

#include "crypto/SecureMemory.hpp"
#include "models/Ids.hpp"

namespace vaultx {

/// Operation that produced an undo entry (PRD section 7, DSA 4).
enum class UndoOperation : std::uint8_t {
    Add = 0,
    Update = 1,
    Delete = 2,
};

std::string_view undo_operation_name(UndoOperation operation) noexcept;

/// One undo entry. Move-only because it owns an encrypted pre-image buffer.
/// `Add` stores no pre-image; `Update` and `Delete` store the prior full record
/// encrypted with a fresh nonce (encryption itself arrives in Phase 2).
struct UndoAction {
    UndoOperation operation = UndoOperation::Add;
    RecordID record_id{};
    std::string previous_service_key;
    bool has_snapshot = false;
    SecureByteBuffer snapshot;
    std::array<std::uint8_t, 24> nonce{};

    std::size_t snapshot_bytes() const noexcept { return snapshot.size(); }
};

}  // namespace vaultx
