#include "dsa/HashTable.hpp"

#include <cstdint>

namespace vaultx {

std::size_t Fnv1aHash::operator()(const RecordID& key) const noexcept {
    std::uint64_t hash = 1469598103934665603ULL;  // FNV-1a 64-bit offset basis
    for (const std::uint8_t byte : key) {
        hash ^= byte;
        hash *= 1099511628211ULL;  // FNV prime
    }
    return static_cast<std::size_t>(hash);
}

}  // namespace vaultx
