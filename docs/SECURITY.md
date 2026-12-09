# VaultX Security Notes

This document describes the cryptographic construction, key handling, memory
limits and threat model as implemented after Phase 3 (credential storage and
CRUD). It states limits explicitly and does not claim absolute protection.

## 1. Construction

```text
master password  (SecureText, move-only, zeroed on clear)
      |
      v  crypto_pwhash(..., crypto_pwhash_ALG_ARGON2ID13)
approved ops/memory values from the named profile + 16-byte salt
      |
      v
32-byte key (SecretKey, sodium_malloc, optional mlock, zeroed on clear)
      |
      v  crypto_aead_xchacha20poly1305_ietf_encrypt / _decrypt
24-byte random nonce + 88-byte header as associated data
      |
      v
ciphertext || 16-byte tag
```

Exact libsodium APIs used:

- `crypto_pwhash` with `crypto_pwhash_ALG_ARGON2ID13` (`crypto/KeyDerivation.cpp`).
- `crypto_aead_xchacha20poly1305_ietf_encrypt` and
  `crypto_aead_xchacha20poly1305_ietf_decrypt` (`crypto/Cipher.cpp`).
- `randombytes_buf` for salts, nonces and temporary names.
- `sodium_malloc`, `sodium_mlock`, `sodium_memzero`, `sodium_free`,
  `sodium_memcmp` for key material and secure buffers.

`crypto_secretbox_*` is not used. No custom cipher, KDF, MAC or encoding exists.

## 2. KDF policy (hardened in Phase 2.1)

A named profile is only valid with its exact approved cost values. The table is
in `crypto::kdf_profile_spec()` and is the single source for creating and
validating parameters.

| Profile id | Name | ops | memory |
|---:|---|---:|---:|
| 1 | interactive | `crypto_pwhash_OPSLIMIT_INTERACTIVE` (2) | `crypto_pwhash_MEMLIMIT_INTERACTIVE` (64 MiB) |
| 2 | moderate | `crypto_pwhash_OPSLIMIT_MODERATE` (3) | `crypto_pwhash_MEMLIMIT_MODERATE` (256 MiB) |

Validation rules, checked before Argon2id runs:

- Algorithm id must be `1` (Argon2id v1.3).
- Profile id must exist in the table.
- `ops_limit` and `mem_limit` must equal the table values exactly. A numeric
  range is not accepted, so a file cannot pick a weaker or more expensive
  combination under a trusted profile name.
- The salt must be non-zero.
- The table values must also fit the documented format bounds (ops 1–10, memory
  8 KiB–512 MiB); a libsodium change outside those bounds disables the profile.

Rejection happens in `valid_kdf_parameters()` before `crypto_pwhash()` is called
(`derive_key()` returns "KDF parameters are invalid"). Unsupported parameters are
never replaced by defaults.

Phase 2 vault files used profile 1 with the library constants, so they remain
readable under the exact-match rule.

## 3. KDF benchmark

Environment: Intel Core Ultra 7 255H, 16 threads, 7.4 GiB RAM, Arch Linux,
GCC 16.2.1, libsodium 1.0.22, tool `tools/kdf_benchmark.cpp` built in a normal
non-sanitizer build. Password is a fixed non-secret test string.

The tool runs untimed warm-up derivations first (one for a named profile, two for
a raw candidate) and excludes them from the statistics.

| Measurement | ops | memory | Median | Min–max | n |
|---|---:|---:|---:|---|---:|
| profile 1 (interactive), approved | 2 | 64 MiB | 42.5 ms | 41.9–47.7 ms | 7 |
| profile 2 (moderate), approved | 3 | 256 MiB | 299.0 ms | 293.7–300.3 ms | 3 |
| profile 3 candidate, run 1 | 20 | 64 MiB | 356.8 ms | 353.6–368.7 ms | 20 |
| profile 3 candidate, run 2 | 20 | 64 MiB | 358.2 ms | 353.7–373.7 ms | 20 |
| raw candidate | 16 | 64 MiB | 292.0 ms | 291.9–292.1 ms | 2 |
| raw candidate | 12 | 64 MiB | 217.7 ms | 216.3–219.1 ms | 2 |

Result: the approved interactive profile does **not** meet the PRD target of
300–500 ms on this machine. The proposed ops=20, 64 MiB configuration does meet
it consistently: every sample from both 20-iteration runs (40 samples total)
falls between 353.6 ms and 373.7 ms. The machine had a load average near 2.4
during the runs.

Proposal, not implemented in Phase 2.1:

- Add profile id 3 "vaultx-standard" with ops = 20 and memory = 64 MiB. Two
  20-sample runs measured 356.8 ms and 358.2 ms medians, all samples 353.6–373.7
  ms, inside the 300–500 ms target and inside the 100 MiB runtime memory target.
  Argon2id remains the only KDF.
- That requires raising the format ops cap from 10 to 32 and making the new
  profile the default for new vaults. Old profile 1 and 2 vaults remain readable.
- The decision belongs to Phase 3 because it changes the default cost for every
  new vault and needs a documented format/profile table update.

No profile was weakened to approach the target.

## 4. Nonce handling

- Every encryption uses a fresh 24-byte nonce from `randombytes_buf`
  (`crypto::random_nonce`).
- `create` uses one fresh nonce. `save` uses `random_nonce_distinct()`, which
  regenerates when the new nonce equals the stored one (up to 8 attempts) and
  fails instead of reusing it.
- An all-zero nonce is rejected by the crypto layer.
- Nonces are never derived from counters, timestamps or record data.
- The nonce is stored in the authenticated header.

Guarantee and limits: uniqueness rests on a 192-bit random value. For random
192-bit nonces the collision probability is negligible, but it is not zero, and
the comparison in `save` only covers the immediately previous nonce. That check
is a defensive measure against a broken generator, not a uniqueness proof. A
process that crashed after encrypting but before writing cannot record its
nonce; this is acceptable because fresh random nonces are used per save.

Tests confirm length 24, differing values across repeated generation and saves,
nonce persistence across reopen, and authentication failure when a nonce byte
changes. No test claims to prove collision impossibility.

## 5. Atomic replacement and durability

Write path: `storage::write_file_atomic()`.

1. The temporary file is created in the target's directory with
   `O_CREAT | O_EXCL` and mode `0600`.
2. The whole buffer is written in a loop. Short writes are continued, and
   `EINTR` is retried for both `write` and `fsync`.
3. The file is `fsync`-ed and closed before the rename.
4. `std::filesystem::rename` replaces the target atomically on Linux.
5. The parent directory is `fsync`-ed. If that fails, the function still returns
   true because the rename already made the new file authoritative, and it
   reports `ReplaceDurability::DirectorySyncFailed` through an optional out
   parameter. VaultX never claims the old file is intact after a successful
   rename.
6. On failure before the rename, the temporary file is removed and the old vault
   remains.
7. `VaultManager::save()` accepts an optional `ReplaceDurability*` and passes it
   through `store_vault_file()` to `write_file_atomic()`. The caller can tell a
   durable save (`Synced`) from a replaced file whose rename may not survive a
   power loss (`DirectorySyncFailed`). A failed save returns false and leaves the
   value as `NotReported`, so no durability result is implied.

The 128-bit random temporary name plus `O_EXCL` prevents overwriting an existing
temporary file. A crash can leave a stale temporary file; it is never treated as
a vault.

Windows uses `std::ofstream` and a remove-then-rename fallback that is **not
atomic**, and it reports `ReplaceDurability::NotVerified`. This path is
unverified.

## 6. Authentication and failure handling

- The 88-byte canonical header is associated data. Changing the nonce, salt,
  KDF values, lengths, record count or flags makes decryption fail.
- A non-zero decrypt return is a failure: the output is zeroed and discarded, the
  payload parser does not run, and the caller gets `AuthenticationFailed`.
- Unlock builds key, plaintext and payload in temporaries and installs the
  session only after authentication and parsing succeed. A failed unlock leaves
  the manager locked with no path and no key.
- A failed save leaves the file, header, nonce and session unchanged; the session
  can save again later.

## 7. Key and password lifetime

- The master password is passed as `SecureText`, move-only, zeroed on clear and
  destruction. The caller's input copy is outside VaultX control.
- The key lives in `SecretKey`: 32 bytes from `sodium_malloc`, best-effort
  `sodium_mlock`, zeroed before `sodium_free`. `locked()` reports the lock result.
- libsodium is initialized before `sodium_malloc` (fixed in Phase 2.1); earlier
  code could abort in `SecretKey` construction before initialization.
- Temporary keys are destroyed on every early return, including KDF failure and
  authentication failure.
- `lock()` clears the key, drops the session (records, indexes and recent
  list), and clears the header and path.
- The key never appears in the vault, a temporary file, a log or a terminal
  message.

## 8. Secure memory limits

- `sodium_memzero` erases the buffer VaultX owns. It cannot erase copies in the
  C++ runtime, `std::string` small-buffer storage, the allocator, the terminal,
  core dumps, swap, hibernation files or a hypervisor.
- A password typed into a terminal passes through the terminal driver and the
  standard input buffer before VaultX sees it.
- Freed allocator pages may retain data until the OS reuses them.
- `sodium_mlock` can fail because of resource limits; VaultX reports the result.
- Ordinary `std::string` memory is not claimed to be securely erased.

## 9. Threat model

Protects against:

- Theft of the `.vlt` file without the master password.
- Silent modification of the file: any change to header, ciphertext or tag is
  rejected before the payload is parsed.
- Accidental plaintext storage: the file holds only the header and authenticated
  ciphertext.
- Recovery mistakes: a failed save leaves the previous vault intact.
- Hostile vault parameters: profile ids and costs are checked exactly before
  Argon2id runs, so a crafted file cannot request arbitrary work.

Does not protect against:

- A compromised operating system, debugger, or code running as the same user.
- Memory forensics, swap or hibernation capture, and crash dumps.
- A malicious terminal emulator or keylogger.
- A weak master password. Password policy and failed-unlock delay are later
  phases.
- Rollback to an older valid vault file; the format has no monotonic counter.
- Metadata analysis: the header reveals the number of credentials, KDF cost,
  salt, nonce and ciphertext length.
- Loss of control after unlock while the process runs.

## 10. Credential data (Phase 3)

Storage of one credential:

- The password lives only in `CredentialRecord::password`, a `SecureText`
  (move-only, zeroed on clear). It is copied from `CredentialInput` once, and
  copied back once by `reveal_password()` into the caller's `SecureText`.
- `CredentialView` deliberately has no password field. Metadata reads cannot
  leak the secret by accident.
- Service name, key, URL, username, category and notes are ordinary
  `std::string` values. They are encrypted at rest but are not claimed to be
  zeroed in memory; the same limit as any other `std::string` in section 8.
- Serialization builds payload v2 in a `SecureByteBuffer`, which zeroes on
  release. Parsing reads from the decrypted `SecureByteBuffer`; each record
  copies its text fields into the model. The password is copied into
  `SecureText`.
- No error message, log line or `vault_error_name()` result contains a field
  value, ID, key or password. Errors carry a category only.

Indexes never contain secrets:

- Hash Table: `RecordID -> CredentialRecord` (the canonical owner).
- Trie: normalized service key and record IDs only.
- Recent list: record ID, display name, access time only.

The vault is the only source of truth. Indexes are rebuilt on every unlock and
are never written to disk.

Payload validation before a session is exposed:

- Version 1 or 2 only; any other value fails with `UnsupportedFormat`.
- Reserved field zero, record count within bounds and consistent with the
  available bytes, graph counts zero, no trailing bytes.
- Every field within its limit, required fields non-empty, no control
  characters where the model forbids them, valid normalized service key.
- Timestamps in range and `modified_at >= created_at`.
- Duplicate record IDs rejected.
- The authenticated header count must equal the parsed record count.
- A malformed payload is never partially applied; the manager stays locked.

Transaction guarantees (`VaultManager`):

- Create, update and delete serialize and persist a candidate record set before
  they touch the Hash Table, Trie or recent list. A failed validation,
  serialization, encryption or file replace leaves all three indexes and the
  old file unchanged. This is the tested rollback guarantee.
- A successful rename followed by a directory-sync failure is a successful
  replacement with uncertain crash durability (`DirectorySyncFailed`), not a
  failure. `add_credential`, `update_credential` and `delete_credential` pass an
  optional `ReplaceDurability*` to the caller.
- A post-commit index failure reloads the committed file and rebuilds the
  indexes. If that reload fails, the vault is locked and the caller gets
  `RecoveryFailed`; no stale index is kept.
- Update restores the previous Trie entry when the new key cannot be inserted.
  Delete restores the Trie entry when the Hash Table removal fails.

Tested plaintext-leak check: after creating records, the raw vault bytes are
searched for a service name, a username and a password; none is present.

## 11. Remaining risks and open items

- Interactive KDF is below the PRD time target (see section 3); profile 3 is
  proposed but not implemented.
- No password policy, unlock delay, auto-lock, master-password change, undo or
  password generator yet. Those are later phases.
- Payload v1 vaults are still readable and upgrade to v2 on the next save.
- Windows path is unverified and not atomic.
- UTF-8 sequences are not validated, only byte limits and control characters.
- A failed encryption or an index failure after the rename was not reproduced by
  fault injection; both paths are verified by code inspection and, for rollback,
  by read-only-directory tests.
- No Valgrind or side-channel review has been done.
- The benchmark is single-machine; numbers vary with CPU, power state and
  background load.
