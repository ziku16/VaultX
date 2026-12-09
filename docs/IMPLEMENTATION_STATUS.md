# Implementation Status

**Phase numbering:** this project is built in the phases given by the task
brief (Phase 0 = foundation). `PRD.md` section 13 uses a different numbering,
where Phase 1 is "Foundation and build". Mapping:

| Task brief | PRD section 13 |
|---|---|
| Phase 0 — Foundation | Phase 1 — Foundation and build |
| Phase 1 — Manual DSA + tests | Phase 2 — Manual DSA implementations and tests |
| Phase 2 — Crypto and storage | Phase 3 — Cryptography and storage |
| Phase 3 — Credential storage and CRUD | Phase 4 — Core vault logic and CRUD |
| Phase 4 — Terminal UI and import queue | Phase 5 |
| Phase 5 — Graph, password tools, backup | Phase 6 |
| Phase 6 — Integration and review | Phase 7 |

## Current phase

**Phase 3 — Credential storage and CRUD: complete.** Phase 4 has not started.

The vault can now hold real credentials. `VaultManager` creates, reads, updates,
deletes and searches records; every mutation is persisted in payload v2 before
the in-memory indexes change. The encrypted vault stays the only source of
truth. The production KDF default is unchanged (profile 1); profile 3 is still
only a proposal.

## Phase 3 — what was built

| Area | Files | Contents |
|---|---|---|
| Model | `include/models/CredentialRecord.hpp`, `src/models/CredentialRecord.cpp` | `CredentialRecord` (move-only, `SecureText` password), field limits, validation, error enum |
| IDs | `include/models/Ids.hpp`, `src/models/Ids.cpp` | `generate_record_id()` with the libsodium CSPRNG and non-null retry |
| Payload v2 | `include/storage/CredentialPayload.hpp`, `src/storage/CredentialPayload.cpp` | versioned record serialization, v1/v2 dispatch, strict parsing, duplicate-ID detection |
| Session | `include/app/VaultSession.hpp`, `src/app/VaultSession.cpp` | canonical `HashTable<CredentialRecord>`, `Trie`, `DoublyLinkedList`; build/insert/update/remove/touch |
| CRUD | `include/app/VaultManager.hpp`, `src/app/VaultManager.cpp` | create/read/update/delete/search/recent, projection before persistence, recovery after a post-commit index failure |
| Recent list | `include/dsa/DoublyLinkedList.hpp`, `src/dsa/DoublyLinkedList.cpp` | added `refresh_service_name()` (rename without reordering) |
| Tests | `tests/unit/test_credential_record.cpp`, `test_credential_payload.cpp`, `test_vault_session.cpp`, `tests/integration/test_credential_crud.cpp` | 50 new tests |

### CredentialRecord

| Field | Type | Rule |
|---|---|---|
| `id` | `RecordID` (16 bytes) | random, non-null, stable across updates |
| `service_name` | `std::string` | required, 1–256 bytes, no control characters |
| `service_key` | `std::string` | required normalized host, 1–253 bytes |
| `url` | `std::string` | optional, ≤ 2048 bytes |
| `username` | `std::string` | optional, ≤ 256 bytes |
| `password` | `SecureText` | required, ≤ 512 bytes |
| `category` | `std::string` | optional, ≤ 64 bytes |
| `notes` | `std::string` | optional, ≤ 4096 bytes |
| `created_at` | `uint64_t` | seconds, > 0, never changed |
| `modified_at` | `uint64_t` | seconds, ≥ `created_at`, set to now on update |

The record is move-only; copying is deleted because of the password. The
password is never used as a hash-table key, Trie key, graph identifier, log
message or error text.

### CRUD API

```cpp
bool add_credential(CredentialInput&&, RecordID& out_id, VaultError&,
                    storage::ReplaceDurability* = nullptr);
bool update_credential(const RecordID&, CredentialInput&&, VaultError&,
                       storage::ReplaceDurability* = nullptr);
bool delete_credential(const RecordID&, VaultError&,
                       storage::ReplaceDurability* = nullptr);
std::optional<CredentialView> get_credential(const RecordID&, VaultError&);
bool reveal_password(const RecordID&, SecureText& out, VaultError&);
std::vector<CredentialView> list_credentials(VaultError&) const;
std::vector<RecordID> find_by_service(std::string_view, VaultError&) const;
std::vector<std::string> autocomplete_service(std::string_view, std::size_t, VaultError&) const;
std::vector<RecentEntry> recent_credentials() const;
```

`CredentialView` has no password field. `reveal_password()` is the only way to
obtain one, and it copies into a caller-owned `SecureText`.

### Payload v2

- Layout: `u16 version (2)`, `u16 reserved`, `u32 record_count`, records,
  `u32 vertex_count (0)`, `u32 edge_count (0)`.
- Each record: 16-byte ID, `u64 created_at`, `u64 modified_at`, then seven
  `u32 length + bytes` fields (name, key, URL, username, password, category,
  notes). Fixed overhead 60 bytes.
- An empty v2 payload is 16 bytes, the same size as v1.
- Header `record_count` must equal the parsed count.
- Parsing rejects unknown versions, bad counts, reserved/graph values, trailing
  bytes, duplicate IDs, invalid timestamps, invalid keys, empty required fields,
  control characters and over-limit lengths.
- Payload v1 (empty only) remains readable; the next save upgrades the body to
  v2. The outer format version stays 2.

### Transaction protocol

1. Validate input and build the candidate record.
2. Preflight the store (duplicate ID on create, existing ID on update/delete).
3. Project the candidate records as borrowed pointers (no password copies).
4. Serialize payload v2 into a zeroing buffer.
5. Encrypt with a fresh distinct nonce and the header as AAD.
6. Atomically replace the file. A successful rename is the commit point.
7. Apply the change to the Hash Table, Trie and recent list.

A failure in steps 1–6 leaves the file and every index unchanged. A failure in
step 7 reloads the committed file and rebuilds the indexes; if that fails, the
vault is locked and `RecoveryFailed` is returned. `DirectorySyncFailed` is
reported as a successful replacement with uncertain crash durability.

### Index architecture

- Hash Table: `RecordID -> CredentialRecord`, the only record owner.
- Trie: normalized `service_key -> RecordID` pairs; one key can hold many IDs.
- Doubly linked list: recent views, capacity 10, move-to-front, remove on
  delete, name refreshed in place on rename.
- All three are built into a temporary `VaultSession` on unlock and installed
  only after every insert succeeds. A partial session is never exposed.

## Verified in Phase 3

- Build with `-DVX_WERROR=ON`: clean, no warnings.
- CTest: **257 of 257 passed** (207 existing + 50 new).
- ASan/UBSan build with `-DVX_WERROR=ON`: **257 of 257 passed**, no errors or
  leaks reported.
- All 88 DSA-related tests still pass; the six structures remain manual.
- Create → add → save → lock → unlock reproduces every record and rebuilds the
  Trie; the recent list starts empty after unlock.
- CRUD updates keep the record ID and `created_at`, change `modified_at`, and
  move the Trie entry when the service key changes.
- Failed create/update/delete in a read-only directory leaves the file bytes,
  record count, Hash Table, Trie and recent list unchanged; the session is still
  usable after permissions are restored.
- Malformed-but-authenticated payloads (bad version, bad counts) are rejected
  with `MalformedVault`; a valid v1 empty payload unlocks and upgrades to v2 on
  the next save.
- The raw vault file contains no service name, username or password text.
- Mutation calls report `ReplaceDurability` (`Synced` on Linux).
- Wrong password, tampered header, tampered ciphertext, truncated file and
  invalid credentials are rejected; the manager stays locked or unchanged.

## Completed earlier

### Phase 0 — Foundation

CMake build, libsodium detection, layered layout, terminal shell, GoogleTest,
initial documentation.

### Phase 1 — Manual data structures

`HashTable`, `Trie`, `DoublyLinkedList`, `Stack`, `CircularQueue`, `Graph`,
shared `models/` types and `SecureByteBuffer`.

### Phase 2 — Cryptography and secure storage

Secure memory (`SecureByteBuffer`, `SecureText`, `SecretKey`), Argon2id key
derivation with exact cost profiles, XChaCha20-Poly1305 AEAD, 88-byte versioned
header, atomic replacement with durability reporting, vault lifecycle.

Suite at the end of Phase 2: 183 tests. Phase 2.1 hardening added exact profile
validation, centralized distinct nonces, `EINTR` retries and durability
reporting, raising the suite to 207 tests.

## Remaining (later phases)

- Wire the vault and CRUD commands into the terminal UI.
- Master-password change (new salt, key and nonce), password policy and
  failed-unlock delay.
- Auto-lock and idle timer; dirty-state display.
- Stack-backed encrypted undo/redo for CRUD.
- SecretBox-style import through the Circular Queue (batch import is out of
  Phase 3 scope).
- Graph persistence and account relationships.
- Password generator and backup.
- Optional decision on KDF profile 3 (benchmark passed; not implemented).

## Known limitations of the current phase

- No terminal commands for vaults or credentials yet; the API is library-level.
- No undo, auto-lock, password change, import, export or generator.
- Duplicate service keys and duplicate usernames are allowed by design; only
  record IDs must be unique. Two accounts for one site are a normal case.
- Service keys must be ASCII DNS-style hosts; IDNA/punycode is not implemented.
- UTF-8 byte sequences are not validated, only byte limits and control
  characters.
- Timestamps have one-second resolution and come from the system clock.
- A post-commit index failure is handled by reload/lock, but allocation failure
  was not fault-injected in tests; the reload path is verified by inspection.
- Only Linux is built and tested. The Windows rename fallback is not atomic and
  is unverified.
- `sodium_mlock` may fail on restricted systems; `SecretKey::locked()` reports it.
- No Valgrind or side-channel review has been done.
