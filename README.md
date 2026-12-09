# VaultX

VaultX is an offline, terminal-based password manager written in C++20. It stores
one encrypted vault file (`.vlt`) protected by Argon2id and XChaCha20-Poly1305
through libsodium.

**Current state: Phase 3 (credential storage and CRUD) is complete.** The
project builds, all six manual data structures work, and the library API can
create a vault, add, read, update and delete credentials, search by service key,
lock and reopen. Credentials are stored only inside the encrypted payload
(version 2). The terminal still has no vault commands. See
`docs/IMPLEMENTATION_STATUS.md`, `docs/SECURITY.md` and
`docs/STORAGE_FORMAT.md`.

`PRD.md` is the source of truth for requirements.

## Requirements

| Item | Version |
|---|---|
| C++ compiler | GCC 13+ or Clang 16+ (C++20) |
| CMake | 3.20+ |
| libsodium | 1.0.18+ (with development headers) |
| GoogleTest | 1.12+ (tests only) |
| pkg-config | optional, used for libsodium detection |

Install on Arch Linux:

```bash
sudo pacman -S base-devel cmake libsodium gtest
```

Install on Debian/Ubuntu:

```bash
sudo apt install build-essential cmake libsodium-dev libgtest-dev
```

## Build

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build -j
```

The configure step prints how libsodium was found (pkg-config or manual lookup).
If libsodium is missing, configuration stops with a clear error.

## Run

```bash
./build/src/vaultx
```

Commands available now: `help`, `version`, `status`, `exit`.
`status` shows the detected libsodium version and confirms that the AEAD and KDF
sizes used by the vault format are present.

## Test

```bash
ctest --test-dir build --output-on-failure
```

Sanitizer build (GCC/Clang):

```bash
cmake -S . -B build-asan -DVX_ENABLE_SANITIZERS=ON
cmake --build build-asan -j
ctest --test-dir build-asan --output-on-failure
```

Warnings-as-errors build:

```bash
cmake -S . -B build -DVX_WERROR=ON
```

## Project layout

```text
include/app/       VaultManager (lifecycle and CRUD), VaultSession (indexes)
include/crypto/    Argon2id, XChaCha20-Poly1305, secure buffers, libsodium init
include/dsa/       the six manual data structures
include/models/    credential record, IDs, service keys, undo actions, import jobs
include/storage/   vault format, credential payload, file I/O, atomic replace
include/ui/        terminal interface
src/               matching implementations plus main.cpp
tests/unit/        one test file per module
tests/integration/ vault lifecycle, credential CRUD, corruption and rollback tests
docs/              architecture, security, storage format, data structures, status
```

## Library API (no CLI commands yet)

`VaultManager` exposes the Phase 3 operations:

```cpp
vault.add_credential(std::move(input), id, error);
vault.get_credential(id, error);              // metadata only
vault.reveal_password(id, out, error);        // explicit secret read
vault.update_credential(id, std::move(input), error);
vault.delete_credential(id, error);
vault.find_by_service("github.com", error);
vault.autocomplete_service("git", 10, error);
vault.recent_credentials();
```

Every mutation is persisted before the in-memory indexes change, so a failed
save leaves the previous vault and the session unchanged. See
`docs/ARCHITECTURE.md` section 7.

## Security notes

- Never commit vault files, master passwords or keys. `.gitignore` excludes
  `*.vlt` and build output.
- No network access is used by the application.
- VaultX does not protect against a compromised operating system, memory
  forensics, swap files or a malicious terminal. The PRD (section 15) states
  these limits explicitly.
