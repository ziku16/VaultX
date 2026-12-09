#pragma once

#include <string_view>

namespace vaultx {

/// Product identity shared by the UI and the build metadata.
inline constexpr std::string_view kAppName = "VaultX";
inline constexpr std::string_view kAppVersion = "0.1.0";

/// Short status line printed by the terminal interface.
inline std::string_view app_banner() noexcept { return "VaultX 0.1.0 | secure terminal password manager"; }

}  // namespace vaultx
