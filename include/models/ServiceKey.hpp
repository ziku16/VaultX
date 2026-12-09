#pragma once

#include <cstddef>
#include <optional>
#include <string>
#include <string_view>

namespace vaultx {

/// Maximum accepted length of a normalized service key (DNS name limit).
inline constexpr std::size_t kMaxServiceKeyLength = 253;

/// Result of normalizing a user-supplied website/service identifier.
struct ServiceKeyResult {
    bool ok = false;
    std::string key;    ///< normalized key, empty on failure
    std::string error;  ///< human-readable reason, empty on success

    explicit operator bool() const noexcept { return ok; }
};

/// Normalize a service identifier (PRD section 7, DSA 2).
///
/// Steps: trim ASCII whitespace, strip a URL scheme and any userinfo, port,
/// path, query or fragment, lower-case ASCII, remove trailing dots, and
/// validate the remaining DNS-style labels. Raw non-ASCII input is rejected
/// because VaultX does not implement IDNA conversion in v1.
ServiceKeyResult normalize_service_key(std::string_view input);

/// Normalize a partial key for prefix search and autocomplete.
/// Performs the same trimming and case folding but no label validation,
/// because a partial host such as "git" or "goog" is legitimate.
/// Returns nullopt for non-ASCII input; an empty string is a valid result and
/// means "match everything from the root".
std::optional<std::string> normalize_service_prefix(std::string_view input);

}  // namespace vaultx
