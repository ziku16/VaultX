#include "ui/CLI.hpp"

#include <algorithm>
#include <cctype>
#include <istream>
#include <ostream>
#include <string>

#include "app/AppInfo.hpp"
#include "crypto/SodiumRuntime.hpp"

namespace vaultx::ui {

namespace {

std::string to_lower_ascii(std::string text) {
    std::transform(text.begin(), text.end(), text.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return text;
}

std::string trim_ascii(const std::string& text) {
    const auto is_space = [](unsigned char c) { return std::isspace(c) != 0; };
    auto begin = std::find_if_not(text.begin(), text.end(), is_space);
    auto end = std::find_if_not(text.rbegin(), text.rend(), is_space).base();
    if (begin >= end) {
        return {};
    }
    return std::string(begin, end);
}

}  // namespace

void CLI::print_banner(std::ostream& out) const {
    out << "============================================\n"
        << "  " << app_banner() << "\n"
        << "  Offline-first. No network access.\n"
        << "============================================\n";
}

void CLI::print_help(std::ostream& out) const {
    out << "Commands\n"
        << "  help     Show this help\n"
        << "  version  Show application and library versions\n"
        << "  status   Show crypto runtime readiness\n"
        << "  exit     Leave VaultX\n"
        << "\n"
        << "Vault commands (unlock, credentials, search, undo, import,\n"
        << "graph, backup) arrive in later phases.\n";
}

void CLI::print_status(std::ostream& out) const {
    const auto info = crypto::crypto_runtime_info();
    out << "Application : " << kAppName << " " << kAppVersion << "\n"
        << "libsodium   : " << info.libsodium_version << "\n"
        << "AEAD        : XChaCha20-Poly1305 IETF (key " << info.aead_key_bytes
        << " B, nonce " << info.aead_nonce_bytes << " B, tag " << info.aead_tag_bytes
        << " B)\n"
        << "KDF         : Argon2id via crypto_pwhash (salt " << info.pwhash_salt_bytes
        << " B, key " << info.pwhash_key_bytes << " B)\n"
        << "Format check: "
        << (crypto::runtime_supports_vaultx_format(info) ? "supported" : "UNSUPPORTED")
        << "\n"
        << "Vault state : locked (no vault support yet)\n";
}

bool CLI::handle_command(std::string_view command, std::ostream& out) {
    const std::string cmd = to_lower_ascii(trim_ascii(std::string(command)));

    if (cmd.empty()) {
        return true;
    }
    if (cmd == "help" || cmd == "?") {
        print_help(out);
        return true;
    }
    if (cmd == "version") {
        out << kAppName << " " << kAppVersion << " | libsodium "
            << crypto::crypto_runtime_info().libsodium_version << "\n";
        return true;
    }
    if (cmd == "status") {
        print_status(out);
        return true;
    }
    if (cmd == "exit" || cmd == "quit") {
        out << "Goodbye.\n";
        return false;
    }

    out << "Unknown command: " << cmd << " (type 'help')\n";
    return true;
}

int CLI::run(std::istream& in, std::ostream& out) {
    print_banner(out);
    out << "Type 'help' for commands, 'exit' to leave.\n\n";

    std::string line;
    while (true) {
        out << "vaultx> " << std::flush;
        if (!std::getline(in, line)) {
            // End of input: treat as exit so piped input terminates cleanly.
            out << "\n";
            break;
        }
        if (!handle_command(line, out)) {
            break;
        }
    }
    return 0;
}

}  // namespace vaultx::ui
