#pragma once

#include <iosfwd>
#include <string_view>

namespace vaultx::ui {

/// Minimal terminal interface for the foundation phase.
/// It owns no vault state yet: later phases add the screens listed in PRD
/// section 9.1 to this command loop.
class CLI {
public:
    /// Run the command loop until the user exits.
    /// `in` and `out` are injected so tests can drive the interface without a TTY.
    /// Returns a process exit code.
    int run(std::istream& in, std::ostream& out);

private:
    void print_banner(std::ostream& out) const;
    void print_help(std::ostream& out) const;
    void print_status(std::ostream& out) const;

    /// Handle one command. Returns false when the loop must stop.
    bool handle_command(std::string_view command, std::ostream& out);
};

}  // namespace vaultx::ui
