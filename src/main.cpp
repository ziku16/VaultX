#include <iostream>
#include <string>

#include "crypto/SodiumRuntime.hpp"
#include "ui/CLI.hpp"

int main() {
    std::string error;
    if (!vaultx::crypto::initialize_sodium(error)) {
        std::cerr << "VaultX cannot start: " << error << "\n";
        return 1;
    }

    vaultx::ui::CLI cli;
    return cli.run(std::cin, std::cout);
}
