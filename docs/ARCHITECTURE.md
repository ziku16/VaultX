# VaultX Architecture

This document describes the system as implemented. `PRD.md` is the authority for
requirements; `docs/STORAGE_FORMAT.md` and `docs/SECURITY.md` give the details of
the file format and the cryptographic choices.

## 1. Layering

```text
        +-------------------------------------------+
        |  ui/  (CLI)                               |  terminal only, no crypto
        +----------------------+--------------------+
                               |
        +----------------------v--------------------+
        |  app/  VaultManager + VaultSession        |  lifecycle, CRUD, indexes
        +------+---------------+-------------------+-+
               |               |                   |
       +-------v------+  +-----v-------+  +--------v--------+
       |  crypto/     |  |  storage/   |  |  dsa/           |
       |  Cipher      |  |  VaultFormat|  |  HashTable      |
       |  KeyDerivation| |  CredentialPayload | Trie        |
       |  SecureMemory|  |  VaultFile  |  |  DoublyLinkedList
       |  SecureMemory|  |  FileIO     |  |  DoublyLinkedList
       |  SodiumRuntime| +-------------+  |  Stack          |
       +-------+------+                  |  CircularQueue  |
               |                         |  Graph          |
       +-------v------+                  +-----------------+
       |  libsodium   |
       +--------------+
```

Rules:

- `dsa/` performs no encryption and no file I/O. It depends only on `models/`
  and `crypto/SecureMemory.hpp`.
- `crypto/` exposes only approved libsodium APIs: `crypto_pwhash` with
  `crypto_pwhash_ALG_ARGON2ID13`, and
  `crypto_aead_xchacha20poly1305_ietf_encrypt/_decrypt`.
  `crypto_secretbox_*` is never used.
- `storage/` knows the versioned byte format, bounds checks and atomic
  replacement. It never formats terminal text.
- `app/` owns the session: it combines crypto and storage, holds the derived
  key while unlocked and owns the runtime indexes. It has no terminal
  dependency.
- `ui/` formats text only. It never handles raw keys or ciphertext.

## 2. Persistent artifact

One `.vlt` file: an 88-byte authenticated header (magic `VAULTX10`, format 2)
followed by one XChaCha20-Poly1305 payload (`ciphertext || 16-byte tag`).
Header bytes `0x00..0x57` are the AEAD associated data. See
`docs/STORAGE_FORMAT.md` for offsets and bounds. No plaintext secret is written
to disk, to temporary files or to logs.

## 3. Cryptographic modules

| Module | Responsibility |
|---|---|
| `crypto/SodiumRuntime` | one-time `sodium_init`, runtime size report |
| `crypto/SecureMemory` | move-only zeroing buffers: `SecureByteBuffer`, `SecureText`, `SecretKey` |
| `crypto/KeyDerivation` | approved Argon2id profiles (exact cost table), validation, key derivation |
| `crypto/Cipher` | nonce generation and the two XChaCha20-Poly1305 operations |

Key material is never copied: `SecretKey` is move-only, allocated with
`sodium_malloc`, optionally locked with `sodium_mlock`, and zeroed with
`sodium_memzero` before release.

## 4. Storage modules

| Module | Responsibility |
|---|---|
| `storage/VaultFormat` | header and payload v1 encoding, offsets, limits, validation |
| `storage/CredentialPayload` | payload v2 record serialization, v1/v2 dispatch, strict parsing |
| `storage/FileIO` | whole-file read with size limit, atomic replace with `0600` temp file, `fsync`, `EINTR` retries, rename, directory-sync durability report |
| `storage/VaultFile` | combine header and ciphertext, exact-size check on load |

The inner payload version is independent of the outer header format version.
Payload v1 is a 16-byte counts-only body from Phase 2. Payload v2 carries
credential records and is written by every save. An empty v2 payload is also 16
bytes, so Phase 2 files and new files have the same size until records exist.
Graph bodies are still not stored; v2 requires zero graph counts.

## 5. Vault lifecycle

```text
create(path, password, profile)
  parameters = random salt + named Argon2id profile
  key        = Argon2id(password, parameters)
  payload    = payload v2 with zero records (16 bytes)
  header     = parameters + fresh nonce + lengths + record count
  ct         = AEAD-encrypt(payload, key, header as AAD)
  write      = temp file -> fsync -> rename
  session    = unlocked, empty indexes

unlock(path, password)
  read + validate header and exact file size
  key        = Argon2id(password, header parameters)
  plaintext  = AEAD-decrypt(ciphertext, header as AAD)
  parse payload v1 or v2, validate every record
  build HashTable, then Trie, recent list empty
  check header record count, install session only after every step

save()
  project every record, serialize payload v2
  fresh nonce (not equal to the stored one)
  AEAD-encrypt, atomic replace, then keep the new header

lock()
  zero key, drop session and indexes, clear header and path
```

A failed unlock leaves the manager locked. A failed save leaves the file and the
in-memory session unchanged. Creation refuses to overwrite an existing vault.

## 6. Runtime ownership (Phase 3)

| Layer | Owner | Contents | Secret? |
|---|---|---|---|
| Vault file | disk | header + encrypted payload v2 | no plaintext |
| Canonical store | `HashTable` in `VaultSession` | `RecordID -> CredentialRecord` | yes, while unlocked |
| Service index | `Trie` in `VaultSession` | normalized keys, record IDs | no secrets |
| Recent list | `DoublyLinkedList` in `VaultSession` | record IDs, display names, access time | no secrets |
| History / queue / graph | `Stack`, `CircularQueue`, `Graph` | not wired yet | later phases |

The Hash Table is the only owner of decrypted records during a session. The Trie
and the recent list are derived indexes. None of them is written to disk; the
encrypted payload is the source of truth.

A session is built into a temporary `VaultSession` and installed through a
`std::unique_ptr` only after every record passed validation and every index
insert succeeded. A failure leaves the manager locked and exposes nothing.

## 7. Transaction protocol (Phase 3)

Order of every create, update and delete in `VaultManager`:

1. Reject the call when locked (`Locked`).
2. Validate the input and build the candidate `CredentialRecord` (create) or the
   updated record with the existing ID and creation time (update).
3. Preflight the authoritative store: duplicate ID, missing ID.
4. Project the candidate record set: all records plus the new one, all records
   with one substituted, or all records except one. Only pointers are copied;
   passwords are not duplicated.
5. Serialize the projection into payload v2 in a zeroing buffer and validate
   every record again.
6. Set the header count to the projection size, generate a distinct nonce,
   encrypt with the header as AAD and atomically replace the file.
7. Only after the replace succeeds, update the Hash Table, the Trie and the
   recent list. A successful rename with a directory-sync warning is still a
   success; the `ReplaceDurability` value is passed to the caller.

Failure handling:

- Any failure in steps 2-6 leaves the file, the header and every index
  unchanged (strong guarantee).
- A post-commit index failure (allocation failure) triggers a reload of the
  committed file. If the reload succeeds, the call reports success and the
  indexes match the file. If it fails, the vault is locked and the caller gets
  `RecoveryFailed`; the committed file remains authoritative.
- Update removes the old Trie entry before inserting the new key and restores it
  when the insert fails. Delete restores the Trie entry when the Hash Table
  removal fails.

## 8. Module map

| Path | Contents |
|---|---|
| `include/app/` | `VaultManager`, `VaultSession` |
| `include/crypto/` | `Cipher`, `KeyDerivation`, `SecureMemory`, `SodiumRuntime` |
| `include/dsa/` | six manual structures |
| `include/models/` | `CredentialRecord`, IDs, service keys, undo actions, import jobs |
| `include/storage/` | `CredentialPayload`, `FileIO`, `StorageError`, `VaultFile`, `VaultFormat` |
| `include/ui/` | `CLI` |
| `tests/unit/` | one file per module |
| `tests/integration/` | vault lifecycle, credential CRUD, rollback, corruption and format-compatibility cases |
| `tools/` | `kdf_benchmark` — separate Argon2id benchmark, not part of the app |

## 9. Conventions

- One public header per module in `include/<layer>/Name.hpp`, implementation in
  `src/<layer>/Name.cpp`.
- Namespace `vaultx::<layer>`; value types stay in `vaultx`.
- Errors are returned as result flags plus a small enum; messages carry only a
  failure category, never secret data.
- `#pragma once`; ownership shown by `std::unique_ptr` or explicit raw pointers
  with documented ownership in the manual structures.
