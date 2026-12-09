# VaultX: A Secure Terminal-Based Password Manager
## Product Requirements Document (PRD)

**Document version:** 2.0.0  
**Target language:** C++20  
**Cryptography:** libsodium 1.0.18 or later  
**Operating model:** Offline-first, terminal-only  
**Academic requirement:** Exactly five manually implemented data structures and one manually implemented graph  
**Status:** Implementation-ready specification

---

## Executive Summary

VaultX is an offline, terminal-based password manager written in C++20. It stores a serialized vault payload encrypted with Argon2id-derived keys and XChaCha20-Poly1305 authenticated encryption. The application has no browser extension, cloud synchronization, or network service in v1.

The academic implementation contains exactly these six DSA components:

1. Custom hash table.
2. Custom trie.
3. Custom doubly linked list.
4. Custom stack.
5. Custom circular queue.
6. Custom undirected graph using adjacency lists.

All six are written manually. STL utilities such as `std::string`, `std::fstream`, smart pointers, and temporary `std::vector` buffers are permitted, but an STL container may not replace one of the six required components.

---

## Table of Contents

1. [Project Overview and Academic Intent](#1-project-overview-and-academic-intent)  
2. [Goals, Non-Goals, and Assumptions](#2-goals-non-goals-and-assumptions)  
3. [Users and Functional Requirements](#3-users-and-functional-requirements)  
4. [Non-Functional Requirements](#4-non-functional-requirements)  
5. [Security Architecture](#5-security-architecture)  
6. [Storage Architecture](#6-storage-architecture)  
7. [Mandatory DSA Components](#7-mandatory-dsa-components)  
8. [Manual Implementation and STL Boundaries](#8-manual-implementation-and-stl-boundaries)  
9. [Terminal Interface](#9-terminal-interface)  
10. [Software Architecture](#10-software-architecture)  
11. [State, Transactions, and DSA Synchronization](#11-state-transactions-and-dsa-synchronization)  
12. [Testing Strategy](#12-testing-strategy)  
13. [Seven-Phase Development Roadmap](#13-seven-phase-development-roadmap)  
14. [Acceptance Criteria and Quality Gates](#14-acceptance-criteria-and-quality-gates)  
15. [Risks and Limitations](#15-risks-and-limitations)  
16. [Academic and Viva Preparation](#16-academic-and-viva-preparation)  
17. [Future Enhancements](#17-future-enhancements)

---

## 1. Project Overview and Academic Intent

### 1.1 Product definition

VaultX provides local credential creation, encrypted persistence, exact lookup, normalized website prefix search, password generation, reversible CRUD operations, encrypted batch import, encrypted backup/restore, and user-defined service relationships.

The product does not claim to protect secrets from a fully compromised operating system, a malicious terminal emulator, memory forensics, swap/hibernation snapshots, or an attacker who can execute code as the current user. These limitations are stated explicitly so that the semester project makes defensible security claims.

### 1.2 Academic constraints

- Language standard: ISO C++20.
- Interface: terminal/CLI only; ANSI escape sequences are optional presentation details.
- DSA count: exactly five data structures plus one graph.
- Every required DSA is manually implemented and explainable in a viva.
- Cryptographic primitives are never implemented manually; libsodium is mandatory.
- The custom structures must perform real application work, not only demonstrations.
- The project remains a feasible university semester project.

### 1.3 Personas

**Academic evaluator:** needs readable manual implementations, complexity analysis, tests, and clear ownership boundaries.

**CLI user:** needs predictable terminal commands, fast lookup, reliable save behavior, and useful import/backup workflows without network access.

---

## 2. Goals, Non-Goals, and Assumptions

### 2.1 Goals

- Keep credential secrets encrypted at rest.
- Use authenticated encryption so modified ciphertext is rejected before use.
- Keep the application usable without a network connection.
- Provide a practical responsibility for each of the six required DSA components.
- Make updates, deletes, imports, undo, backup restore, and index rebuilding consistent.
- Provide measurable acceptance criteria and tests suitable for a semester project.

### 2.2 Non-goals for v1

- Browser extensions or autofill.
- Cloud or peer-to-peer synchronization.
- GUI, mobile application, or web view.
- Hardware tokens, FIDO2, YubiKey, or PKCS#11.
- Password sharing, multi-user access, or remote access.
- Automatic inference of account relationships.
- Password rotation services or background daemons.
- A general-purpose database engine.
- Clipboard integration in the required scope; copying a revealed password to a system clipboard is deliberately excluded because the clipboard is outside VaultX's memory-lifetime control.

### 2.3 Explicit assumptions

- v1 accepts website/service identifiers as ASCII DNS names or ASCII IDNA A-labels such as `xn--...`. Display names, URLs, notes, and categories may be UTF-8 strings.
- VaultX does not implement an IDNA conversion library. Raw non-ASCII input used as a website identifier is rejected with a validation message.
- A vault is single-user and is expected to be accessed by one process at a time.
- The custom encrypted binary file is the authoritative persistent artifact; in-memory structures are runtime indexes and caches.
- A successful atomic replacement makes the new vault version authoritative even if the process crashes immediately afterward.

---

## 3. Users and Functional Requirements

### 3.1 Vault lifecycle

- **FR-AUC-01 — Initialize:** If no vault exists, request a master password twice, validate it, generate a random salt, benchmark/select the configured KDF profile, and write an empty encrypted vault.
- **FR-AUC-02 — Unlock:** Read and validate the header, derive the key with the stored Argon2id parameters, call the XChaCha20-Poly1305 decrypt API, verify the tag, parse the payload, and build all runtime structures. Any failure leaves the vault locked.
- **FR-AUC-03 — Failed authentication:** Apply a bounded per-process delay after failed unlocks. The delay is `min(30 seconds, 250 ms * 2^n)` for the current failed-attempt count. This is a speed bump, not a substitute for Argon2id and is reset when the process exits.
- **FR-AUC-04 — Manual lock:** Stop accepting commands, persist pending changes if possible, and require the user to process or explicitly discard pending import jobs before clearing them. Then clear plaintext runtime records, clear undo/import state, destroy all six DSA instances, and release the derived key before returning to the locked screen. No pending job is silently discarded.
- **FR-AUC-05 — Auto-lock:** Lock after a configurable period of inactivity, defaulting to 300 seconds. The timer does not run a background thread in v1; the command loop checks it between commands.
- **FR-AUC-06 — Change master password:** Request the current and new passwords, verify the current password, generate a new salt and KDF parameter set, derive a new key, encrypt the complete payload with a fresh nonce, and atomically replace the file. The old key is cleared after the replacement succeeds.
- **FR-AUC-07 — Exit:** Save a dirty vault, lock it, clear sensitive runtime state, and terminate. If saving fails, explain the failure and allow the user to retry or exit without silently discarding the dirty state.

### 3.2 Credential CRUD

Each `CredentialRecord` contains:

- Stable random `record_id`.
- Display service name.
- Normalized service key, normally the lower-case host/domain.
- URL.
- Username or email.
- Password.
- Category.
- Notes.
- Creation and modification timestamps.

Requirements:

- **FR-CRM-01 — Add:** Validate the record, reject duplicate `record_id`, create/update the corresponding service vertex, and persist the change through the transaction protocol in Section 11.
- **FR-CRM-02 — View:** Display passwords masked by default. Reveal requires an explicit action and is temporary; no password is written to logs or status messages.
- **FR-CRM-03 — Update:** Capture an encrypted pre-image for undo, update the record, re-index any changed service key, and update the modification timestamp.
- **FR-CRM-04 — Delete:** Delete by record ID or normalized service key. Remove all affected hash-table, trie, recently-accessed, and graph references. A service vertex remains while another saved record uses it; otherwise it and its incident edges are removed.
- **FR-CRM-05 — Search:** Use the custom trie for exact service-key lookup, prefix search, and autocomplete. A normalized service key may map to more than one record ID.
- **FR-CRM-06 — Category filter:** Filter records by scanning the canonical hash-table records; no additional category index is introduced.
- **FR-CRM-07 — Recent access:** Touch the custom doubly linked list when a record is viewed. The list has a default capacity of 10 and stores only record ID, display service name, and access time.

### 3.3 Password utilities

- **FR-PUT-01 — Generate:** Generate passwords with libsodium `randombytes_uniform()` and `randombytes_buf()`-backed entropy. Length is 8–128, default 24. At least one character class must be selected; if multiple classes are selected, the generator places at least one character from each selected class and securely shuffles the result.
- **FR-PUT-02 — Estimate strength:** Show a heuristic score based on length, character-set assumptions, repetition, common patterns, and dictionary checks. `L * log2(R)` is presented only as an estimate for generated passwords under a stated selection model; it is not a measurement of the security of a user-chosen password.
- **FR-PUT-03 — Master-password validation:** Require at least 12 characters and reject only obvious weak patterns. Do not imply that mixed character classes alone predict real-world password strength.

### 3.4 Encrypted batch import and queue

- **FR-IMP-01 — Select and parse:** The user selects a local import file. The parser validates each record and reports a line/job number for malformed input.
- **FR-IMP-02 — Protect before enqueue:** After validation, the record is serialized and encrypted in memory with the active vault key and a unique XChaCha nonce. The custom queue stores the encrypted job, nonce, job ID, and non-sensitive validation metadata, not the plaintext password.
- **FR-IMP-03 — Process sequentially:** Jobs are processed FIFO. For each job, VaultX decrypts one record into a transient object, validates it again, applies the normal transactional add/update path, and zeroes the transient plaintext.
- **FR-IMP-04 — Failure handling:** A failed job remains at the queue front until the user retries or explicitly skips it. The result summary reports processed, skipped, and failed job IDs and reasons; no job is silently lost.
- **FR-IMP-05 — Scope:** Queue jobs are import jobs only in v1. Deferred password rotation and arbitrary background operations are not part of the product.

### 3.5 User-defined service graph

- **FR-GRAPH-01 — Add relationship:** Add an undirected edge between two existing service identifiers with a user-provided relationship label.
- **FR-GRAPH-02 — Remove relationship:** Remove the undirected edge and its label; removing a missing edge is a reported no-op.
- **FR-GRAPH-03 — Explore:** Display adjacent services, BFS traversal, DFS traversal, shortest unweighted path, and connected components.
- **FR-GRAPH-04 — No inference:** Creating a credential creates an isolated service vertex when needed, but never creates an edge. Shared usernames, URLs, categories, OAuth conventions, or matching passwords must not infer a relationship.
- **FR-GRAPH-05 — No secrets:** Graph vertices and edges never contain passwords, master passwords, derived keys, usernames, or credential snapshots.

### 3.6 Backup and restore

- **FR-BKP-01 — Backup:** Copy a validated encrypted vault file to a user-selected local path only after a successful save.
- **FR-BKP-02 — Restore:** Validate the backup header, derive/decrypt/verify it, parse it, and build temporary runtime indexes before replacing the active file. If validation fails, the active file and current session remain unchanged.
- **FR-BKP-03 — Compatibility:** A backup encrypted under a different master password is rejected unless the user supplies the password needed to decrypt it. Restoration never bypasses authentication.

---

## 4. Non-Functional Requirements

### 4.1 Performance

- Hash lookup: average `O(1)`; benchmark 10,000 records and report the measured result rather than promising a universal millisecond bound.
- Trie prefix navigation: `O(K)` to reach a prefix and `O(P)` to enumerate returned matches, where `K` is prefix length and `P` is the reported result/subtree work.
- Graph traversal: `O(V + E)` for BFS, DFS, and an unweighted shortest path.
- KDF: target roughly 300–500 ms on the target development machine after benchmarking. The selected named libsodium profile and measured values are stored in the vault header.
- Default runtime memory target: under 100 MiB excluding the operating system and terminal. The selected KDF profile must fit this target; a stronger profile is allowed only after benchmarking and documenting the trade-off.

### 4.2 Security and privacy

- Secrets and graph data are never written in plaintext to the vault, temporary vault files, ordinary logs, or diagnostic output.
- Decryption output is not used unless the AEAD API returns success.
- Authentication failures do not reveal whether a record, username, or graph detail exists.
- Error messages identify a class of failure without printing plaintext payloads, passwords, keys, or ciphertext.
- Sensitive memory handling follows Section 5.5; it is explicitly best effort within C++ and the operating system's limits.

### 4.3 Reliability and portability

- Save through a same-directory temporary file and atomic replacement after successful write/close. A platform-specific replace helper may be required; `std::filesystem::rename` behavior must be tested on the supported platforms.
- Validate all lengths, counts, enum values, and integer conversions before allocation.
- Build with CMake 3.20+ on Linux, macOS, and Windows using C++20 and libsodium.
- Compile with high warning levels and test with ASan/UBSan where supported; Valgrind is an additional Linux check.

---

## 5. Security Architecture

### 5.1 Cryptographic choices

VaultX has one primary encryption construction: libsodium XChaCha20-Poly1305 IETF AEAD.

The required APIs are:

- `crypto_aead_xchacha20poly1305_ietf_encrypt`
- `crypto_aead_xchacha20poly1305_ietf_decrypt`

`crypto_secretbox_easy` and `crypto_secretbox_open_easy` are not used. They are different libsodium APIs and must not appear in the implementation or documentation as the VaultX encryption path.

### 5.2 Key derivation

Use libsodium's password-hashing API:

```cpp
crypto_pwhash(out_key, out_len,
              password_bytes, password_length,
              salt,
              opslimit, memlimit,
              crypto_pwhash_ALG_ARGON2ID13);
```

Required parameters:

- Algorithm: `crypto_pwhash_ALG_ARGON2ID13`.
- Salt: `crypto_pwhash_SALTBYTES` (16 bytes in the supported API), generated with `randombytes_buf()` for each vault initialization or master-password change.
- Derived key: `crypto_aead_xchacha20poly1305_ietf_KEYBYTES` (32 bytes).
- Operations and memory: use named libsodium baseline constants, initially `crypto_pwhash_OPSLIMIT_INTERACTIVE` and `crypto_pwhash_MEMLIMIT_INTERACTIVE`, then benchmark on the target machine. The final numeric `uint64_t` operations and memory values are recorded in the file header.
- Parallelism: the high-level libsodium `crypto_pwhash()` API does not expose an independent lane/parallelism parameter. VaultX therefore records the algorithm and ops/memory values and uses libsodium's implementation-selected parallelism; it does not invent a separate parallelism value.
- Versioning: the header stores a KDF parameter profile/version and algorithm identifier. A supported older profile may be read and migrated after successful unlock. VaultX never silently weakens a vault by rewriting it with weaker parameters.

The interactive baseline is a starting point, not a permanent security claim. A setup benchmark must confirm the 300–500 ms target and the memory budget. If the target machine can safely support a stronger named profile, the stronger measured profile is selected and persisted.

### 5.3 AEAD and nonce rules

For each encryption operation:

1. Generate a fresh 24-byte nonce with `randombytes_buf()`; this is the 192-bit nonce required by XChaCha20.
2. Include the complete canonical header as associated data so metadata tampering is authenticated.
3. Call `crypto_aead_xchacha20poly1305_ietf_encrypt` with the 32-byte derived key.
4. Store the attached output as `ciphertext || 16-byte Poly1305 tag`; the returned ciphertext length includes the tag.

Random 192-bit nonces make collision probability negligible. The implementation also compares a newly generated nonce with the previously stored nonce when saving under the same key and regenerates on equality. A new salt and new derived key are used when the master password changes. Nonce reuse is never intentional.

On decryption, call `crypto_aead_xchacha20poly1305_ietf_decrypt`. A nonzero return value is failure: discard and zero the output buffer, do not parse it, do not populate indexes, and report a generic authentication/decryption error. Invalid nonce length, truncated ciphertext, invalid header values, and modified associated data are rejected before use.

### 5.4 Security flow

```text
Master password
      |
      v
Argon2id via crypto_pwhash() + stored salt/parameters
      |
      v
32-byte derived key
      |
      v
XChaCha20-Poly1305 IETF AEAD
  fresh 24-byte nonce + authenticated header as AAD
      |
      v
Encrypted payload: ciphertext || 16-byte tag
```

### 5.5 Memory security and its limits

- Keep the master password in a mutable, move-only sensitive buffer for as much of its lifetime as possible. Terminal libraries and OS input paths may still create copies that VaultX cannot observe or erase.
- Allocate the derived key with `sodium_malloc()` where available, optionally call `sodium_mlock()` on it, and always call `sodium_memzero()` before `sodium_free()`. `sodium_mlock()` can fail or be unavailable; failure is reported as a limitation, not treated as proof of locked memory.
- Use a move-only `SecureByteBuffer` for serialized plaintext, AEAD output staging, and encrypted undo snapshots. Zero the exact mutable buffer before release.
- Keep credential passwords in a sensitive, non-copying runtime field where practical. Avoid formatting them into logs, exceptions, `std::string` temporaries, or UI status strings.
- Undo records contain encrypted pre-images, not plaintext credential snapshots. Decrypt only one snapshot into a transient object while applying undo, then clear it.
- On lock, clear credential fields, staging buffers, import jobs, undo snapshots, and graph/index memory. Non-secret record IDs and service names are also cleared to reduce privacy leakage.
- `sodium_memzero()` on one ordinary `std::string` buffer does not guarantee that every copy, small-string-optimized storage area, allocator copy, terminal buffer, or swap/pagefile copy has been erased. The PRD requires minimizing copies and zeroing owned mutable buffers, but does not make an impossible absolute erasure claim.

### 5.6 Password generation and strength analysis

For generation, validate length and selected sets, choose required characters with `randombytes_uniform()`, fill remaining positions from the union, and perform a rejection-safe Fisher–Yates shuffle. Do not use `rand()`, time-based seeds, or `byte % character_count` when the bound can introduce modulo bias.

Strength estimation is separate from protection. The estimator may report `L * log2(R)` for generated passwords where `R` is the actual selected alphabet, then reduce the score for repetition, sequences, keyboard patterns, and dictionary matches. For user-entered passwords it is a heuristic warning system, not a proof of entropy and not a replacement for Argon2id.

---

## 6. Storage Architecture

### 6.1 Chosen persistence model

VaultX uses a custom encrypted binary `.vlt` file rather than SQLite or SQLCipher. This keeps the semester project small and makes the boundary between persistent ciphertext and runtime DSA structures explicit.

The file contains a small authenticated header followed by one encrypted payload. The header reveals only format/KDF metadata, the payload length, and a record count; service names, usernames, passwords, notes, categories, and graph relationships are inside the ciphertext.

### 6.2 Versioned file format

All multi-byte integers use a documented little-endian encoding. The current fixed header is 88 bytes:

| Offset | Size | Field |
|---:|---:|---|
| `0x00` | 8 | Magic bytes `VAULTX10` |
| `0x08` | 2 | Format version, currently `2` |
| `0x0A` | 2 | Header size, currently `88` |
| `0x0C` | 1 | KDF algorithm identifier (`ARGON2ID13`) |
| `0x0D` | 1 | KDF profile/version identifier |
| `0x0E` | 2 | Reserved; must be zero |
| `0x10` | 8 | Argon2id ops limit |
| `0x18` | 8 | Argon2id memory limit in bytes |
| `0x20` | 16 | Argon2id salt |
| `0x30` | 24 | XChaCha20-Poly1305 nonce |
| `0x48` | 8 | Attached ciphertext length, including tag |
| `0x50` | 4 | Credential record count |
| `0x54` | 4 | Payload flags/reserved; must be zero in v1 |
| `0x58` | — | Attached ciphertext followed by the 16-byte tag as part of that length |

The header bytes from `0x00` through `0x57` are the AEAD associated data. The payload is serialized with bounded length-prefixed fields. It contains a payload version, credential records, user-defined graph vertices/edges, and only non-secret settings needed to restore the session. It never contains a master password or derived key.

The implementation must reject unreasonable field lengths, record counts, payload lengths, unsupported versions, unsupported KDF algorithms, and integer overflows before allocating memory.

### 6.3 Save and load

**Unlock/load:**

1. Read exactly the header and validate magic, version, header size, flags, lengths, and file size.
2. Prompt for the master password and derive the 32-byte key using the stored salt/parameters.
3. Decrypt with `crypto_aead_xchacha20poly1305_ietf_decrypt` and the header as AAD.
4. If authentication succeeds, parse into bounded temporary records and graph data.
5. Build fresh Hash Table, Trie, Doubly Linked List, Stack, Circular Queue, and Graph instances.
6. Only after all builds succeed, install the runtime state. Otherwise discard all temporary state and remain locked.

**Save/lock:**

1. Serialize the current canonical records and graph relationships into a bounded temporary plaintext buffer.
2. Generate a fresh nonce and canonical header.
3. Encrypt with `crypto_aead_xchacha20poly1305_ietf_encrypt`.
4. Write header and attached ciphertext to a same-directory temporary file, flush and close it, and perform an atomic replacement of the target.
5. Mark the session clean only after replacement succeeds.

The temp file contains ciphertext and header only. If a crash leaves it behind, it is ignored or safely replaced on the next save; it is never treated as a valid vault without full authentication.

### 6.4 Persistent, runtime, and index data

| Layer | Contents | Lifetime | Plaintext? |
|---|---|---|---|
| Persistent vault | Header plus one encrypted payload | Disk | Secrets no; only limited header metadata is visible |
| Runtime canonical store | Decrypted `CredentialRecord` objects owned by the Hash Table | Unlocked session | Yes, briefly and only while unlocked |
| Runtime DSA indexes | IDs, normalized service keys, non-secret display metadata, graph labels/edges | Unlocked session | No passwords, keys, usernames, or snapshots |
| Undo stack | Action metadata plus encrypted pre-image blobs | Until lock/clear | Snapshot plaintext no |
| Import queue | Encrypted import job blobs and non-sensitive job metadata | Until processed/cleared/lock | Password plaintext no |

The Hash Table is the canonical runtime record store. The other DSA components are indexes, caches, history, work queue, and relationship model. No database index or ordinary file contains plaintext credential secrets.

### 6.5 Backup and restore

Backups are authenticated `.vlt` snapshots, not plaintext exports. Backup creation first completes a normal save. Restoration validates and decrypts the backup, builds a complete temporary runtime state, and only then atomically replaces the active vault. If any step fails, the active file and current indexes remain unchanged. After a successful restore, the running session replaces its runtime state with the validated restored state or locks and reloads it.

---

## 7. Mandatory DSA Components

These are the only DSA components required by the project. Temporary arrays used by serialization, traversal, or cryptographic APIs are implementation utilities, not additional named DSA modules.

### DSA 1 — Custom Hash Table

**Application:** Canonical runtime store mapping stable `RecordID` to an owned `RuntimeRecord` containing one decrypted `CredentialRecord` and non-owning runtime handles. It is the only DSA that owns credential secrets while unlocked.

**Representation:** Manually allocated bucket array with separate-chaining nodes. Each node stores a key and move-only value. Use FNV-1a 64-bit, reject duplicate IDs, and rehash when `size / capacity >= 0.75`.

**Required operations:** `insert`, `search`, `update`, `remove`, `contains`, `clear`, `size`, `rehash`.

**Complexity:** Average search/insert/update/delete `O(1)`, worst case `O(n)`, rehash `O(n)`, space `O(n + m)`.

**Edge cases:** collision chains, duplicate keys, missing keys, empty table, deletion of head/middle/tail chain nodes, rehash preservation, maximum-size validation.

**Viva example:** Insert 10,000 records, force collisions with a test hash configuration, then show chaining and rehashing without `std::unordered_map`.

### DSA 2 — Custom Trie

**Application:** Exact service-key lookup, prefix search, and autocomplete.

**Normalization:** Before indexing, trim whitespace, extract a host from a URL or accept a bare host, lowercase ASCII letters, remove a trailing dot, reject raw non-ASCII host input, and preserve the normalized A-label form. The display URL/name remains in the credential record.

**Representation:** Each node owns a manually resized sorted dynamic array of `{unsigned char character, TrieNode* child}` entries rather than a fixed 128-pointer array. Binary search locates a child; capacity doubles when the node's child array fills. A terminal node owns a small `std::vector<RecordID>` result list so multiple credentials may share one service key. This vector is output/terminal metadata and does not replace the Trie.

**Required operations:** `insert(key, record_id)`, `search(key)`, `starts_with(prefix)`, `autocomplete(prefix, limit)`, `remove(key, record_id)`, `clear`.

**Behavior:** Keys are normalized before insertion and query. Empty-prefix autocomplete returns up to the configured limit from the root; an empty exact key is invalid. Duplicate `(key, record_id)` pairs are ignored. Removing one ID does not remove a shared terminal; a node is freed only when it has no terminal IDs and no children.

**Complexity:** Navigation/insertion/exact lookup `O(K log C)` with `C` children at a node; enumeration `O(K log C + P)`; deletion follows the same path. Space is proportional to stored nodes and child entries, avoiding the 128-pointer-per-node waste.

**Viva example:** Insert `github.com`, `gitlab.com`, and two credentials for `google.com`; demonstrate case normalization, empty-prefix behavior, shared prefixes, duplicate IDs, and safe deletion.

### DSA 3 — Custom Doubly Linked List

**Application:** Recently accessed LRU list with default capacity 10.

**Representation:** Manually allocated nodes with `prev`, `next`, `record_id`, normalized/display service name, and access timestamp. No password, username, note, or key is stored in a node. A runtime handle in the canonical record permits `O(1)` detachment; if a handle is unavailable, a linear lookup is permitted.

**Required operations:** `access_record`, `push_front`, `detach`, `pop_back`, `remove`, `get_recent_list`, `clear`.

**Behavior:** Accessing an existing ID moves its node to the head; a new ID is inserted at the head; inserting beyond capacity removes the tail. Deleting a credential removes its recent node. Locking clears all nodes.

**Complexity:** Access/move with a handle `O(1)`, insertion `O(1)`, tail eviction `O(1)`, fallback ID search `O(C)`, space `O(C)`.

**Viva example:** Show head/tail changes for a one-node list, a two-node list, repeated access, deletion, and capacity-10 eviction.

### DSA 4 — Custom Stack

**Application:** Bounded multi-level undo for add, update, and delete.

**Representation:** Manually managed dynamic array of move-only `UndoAction` values. An action contains operation type, record ID, prior normalized service key, and an encrypted authenticated pre-image when required. `ADD` stores no secret snapshot; `UPDATE` and `DELETE` store the prior full record encrypted in memory with a fresh nonce.

**Required operations:** `push`, `peek`, `pop`, `clear`, `is_empty`, `size`.

**Undo policy:** Default maximum history is 100 actions. When full, the next mutation is rejected before persistence; actions are never silently discarded. Undo is LIFO, consumes one action only after its reverse mutation has been persisted and indexes rebuilt, and does not create a second undo action. Locking clears the stack.

**Complexity:** `push` amortized `O(1)` during array growth, `pop`/`peek` `O(1)`, space `O(S)` plus encrypted snapshot sizes.

**Viva example:** Add, update, delete, undo three times, demonstrate underflow, full-history rejection, encrypted snapshot handling, and index synchronization.

### DSA 5 — Custom Circular Queue

**Application:** Sequential encrypted batch-import processing.

**Representation:** Manually allocated fixed-capacity array with `front`, `rear`, and `count`. Default capacity is 32. The queue does not use `std::queue` or `std::deque`.

**Required operations:** `enqueue`, `dequeue`, `front`, `is_empty`, `is_full`, `size`, `clear`.

**Overflow policy:** The queue is bounded in v1 to limit sensitive memory. `enqueue` returns false when full; the importer stops reading or processes the current batch and reports unqueued input. There is no implicit resizing. A future capacity setting may be selected at initialization, but resizing is outside v1.

**Underflow policy:** `dequeue`/`front` returns a documented error result and does not access memory when empty.

**Security:** A queued job stores encrypted serialized record bytes, a nonce, job ID, and non-sensitive validation metadata. A single job is decrypted only while being processed. A failed job remains at the front until retry or explicit skip.

**Complexity:** Enqueue, dequeue, and front `O(1)`, space `O(Q)`.

**Viva example:** Fill the queue, dequeue two items, enqueue through the wraparound boundary, test full/empty states, and process a malformed import job without losing it.

### DSA 6 — Custom Undirected Graph

**Application:** Explicit user-defined relationships between saved service identifiers.

**Vertices:** Normalized service identifiers that correspond to at least one saved credential. A vertex may be isolated.

**Edges:** Undirected, user-created relationship edges with a non-secret label. Adding a credential never adds an edge. Matching credentials, URLs, usernames, or categories never infer an edge.

**Representation:** A manually managed dynamic vertex array. Each vertex owns a manually allocated adjacency list of edge nodes containing a target vertex ID and relationship label. Vertex lookup is a linear scan of normalized labels (`O(V)`), acceptable for the semester scope. An undirected edge is stored in both endpoint lists.

**Required operations:** `add_vertex`, `remove_vertex`, `add_relationship`, `remove_relationship`, `adjacent_services`, `bfs`, `dfs`, `shortest_path`, `connected_components`, `clear`.

**Rules:** Duplicate endpoint pairs are rejected or treated as an update only when the user explicitly requests a label change; self-edges are rejected. Removing a vertex removes all incident adjacency nodes. Graph data contains no credential IDs, usernames, passwords, master passwords, or keys.

**Complexity:** Vertex lookup `O(V)`. Add/remove edge `O(V + degree)` with linear lookup. BFS, DFS, shortest unweighted path, and connected components `O(V + E)` after lookup. Space `O(V + E)`.

**Viva example:** Create GitHub–Google, Google–YouTube, GitHub–LinkedIn, and Microsoft–LinkedIn relationships; demonstrate adjacency, BFS, DFS, shortest paths, duplicate rejection, disconnected components, and vertex deletion.

---

## 8. Manual Implementation and STL Boundaries

| Component | Permitted utilities | Forbidden replacement |
|---|---|---|
| Hash Table | `std::string`, smart pointers for owned values | `std::unordered_map`, `std::map`, `std::unordered_set` |
| Trie | `std::string`, terminal result vector, temporary output vector | library Trie, fixed unexplained 128-pointer alphabet, associative container as the Trie |
| Doubly Linked List | `std::string`, smart-pointer helpers if pointer ownership remains explicit | `std::list`, `std::forward_list` |
| Stack | move-only snapshot/blob helper, strings for non-secret metadata | `std::stack`, `std::vector` used as the stack implementation |
| Circular Queue | encrypted byte buffer helper, primitive counters | `std::queue`, `std::deque` |
| Graph | temporary traversal arrays, manually managed adjacency lists | graph libraries or an adjacency-map replacement |
| Storage/crypto | `std::fstream`, `std::filesystem`, fixed-width byte buffers, libsodium | plaintext database indexes, custom cryptography |

Temporary arrays for parsing, BFS/DFS visited flags, output results, and serialization are supporting memory, not additional required DSA modules. Code review must verify that the six named components remain the actual implementations used by the application.

---

## 9. Terminal Interface

The CLI may use ANSI formatting but must remain usable on a plain terminal. Required commands are:

1. Initialize or unlock vault.
2. Add credential.
3. View credential.
4. Update credential.
5. Delete credential.
6. Search/autocomplete.
7. Filter by category.
8. Undo last action.
9. Import credentials and process the circular queue.
10. View/process pending import jobs.
11. Add/remove/explore graph relationships.
12. Generate and estimate password strength.
13. Create backup.
14. Restore backup.
15. Change master password.
16. Lock vault.
17. Exit.

The dashboard may show record count, auto-lock countdown, recent service names, undo depth, and queue count. It must never show passwords, derived keys, encrypted snapshot bytes, or sensitive exception text. View screens mask the password by default. A reveal action must clear the temporary display state when leaving the screen; terminal scrollback and screen capture remain stated limitations.

### 9.1 Required screen set

The original terminal flow is retained as these implementation screens:

| Screen | Required content |
|---|---|
| Welcome | Initialize, unlock, and exit choices |
| Initialization | Master-password and confirmation prompts, validation result, KDF benchmark/profile result |
| Authentication | Masked password prompt and generic unlock failure/success status |
| Dashboard | Locked/unlocked state, record count, auto-lock countdown, recent-list entries, undo depth, queue count, and command menu |
| Add/update | Service name, URL, username, password entry/generation, category, notes, validation result, and commit result |
| View | Record metadata with password masked by default and an explicit temporary reveal action |
| Search | Normalized prefix input, Trie autocomplete results, and selected record IDs |
| Undo | Top action type, target ID, stack depth, and confirmation; never show a plaintext snapshot |
| Import queue | File selection, validation summary, queue capacity/count, next job, retry/skip controls, and processed/failed totals |
| Graph explorer | Service target, adjacent services, BFS, DFS, shortest path, and connected-components commands; relationship labels are shown without credentials |
| Backup/restore | Local path, authentication/validation result, and atomic replacement result |

Example dashboard status:

```text
VAULTX | UNLOCKED | Records: 42 | Auto-lock: 284s
Recent: github.com, aws.amazon.com
Undo depth: 2 | Import queue: 1/32
[1] Add  [2] View  [3] Search  [4] Update  [5] Delete
[6] Undo [7] Import/Queue [8] Graph [9] Password Tools
[10] Backup/Restore [11] Change Master Password [12] Lock [13] Exit
```

Example graph flow:

```text
Target service: google.com
[1] Adjacent  [2] BFS  [3] DFS  [4] Shortest path  [5] Components
Destination: youtube.com
Result: google.com --[user label]-- youtube.com   (1 hop)
```

The UI must label graph relationships as user-defined organization data. It must never describe an edge as proof that two services share credentials.

---

## 10. Software Architecture

The intended implementation is modular but remains small enough for a semester project:

```text
VaultX/
├── CMakeLists.txt
├── PRD.md
├── include/
│   ├── app/        ApplicationContext.hpp  VaultManager.hpp
│   ├── crypto/     KeyDerivation.hpp      Cipher.hpp  SecureMemory.hpp
│   ├── dsa/        HashTable.hpp Trie.hpp DoublyLinkedList.hpp
│   │                Stack.hpp CircularQueue.hpp Graph.hpp
│   ├── models/     CredentialRecord.hpp UndoAction.hpp ImportJob.hpp
│   ├── storage/    VaultFormat.hpp VaultSerializer.hpp FileIO.hpp
│   └── ui/         CLI.hpp MenuRenderer.hpp
├── src/
│   ├── app/ crypto/ dsa/ storage/ ui/
│   └── main.cpp
└── tests/
    ├── unit/       one focused test file per DSA plus crypto tests
    └── integration/ vault lifecycle, import, backup/restore
```

`VaultManager` owns the unlocked session and transaction protocol. `VaultSerializer` knows the versioned payload format but not terminal presentation. The crypto wrapper exposes only the approved libsodium APIs. DSA modules do not perform encryption or file I/O.

---

## 11. State, Transactions, and DSA Synchronization

### 11.1 Runtime ownership and index responsibilities

| Component | Owns or references | Does not contain |
|---|---|---|
| Hash Table | Stable ID → owned runtime record, including the one unlocked password copy | Persistent ciphertext format or graph edges |
| Trie | Normalized service key → record IDs | Passwords, usernames, notes |
| Doubly Linked List | Recent record IDs, display service names, timestamps | Passwords and usernames |
| Stack | Operation metadata and encrypted pre-images | Plaintext snapshots after enqueue |
| Circular Queue | Encrypted import jobs and non-sensitive job metadata | Plaintext import passwords |
| Graph | Service vertices and user-defined relationship labels | Credential IDs, credentials, usernames, passwords, keys |

The Hash Table is the canonical in-memory record store. A temporary parsed vector may exist during load, but it is discarded and zeroed after the Hash Table and other indexes are successfully built.

### 11.2 Create/update/delete synchronization

**Create:** Validate and normalize; generate a stable ID; preflight the undo and index operations; prepare the Hash Table, Trie, and service-vertex changes; do not add graph edges; keep the recent list untouched until view/access; commit through the transaction protocol, then apply the prepared changes.

**Update:** Capture the old record as an encrypted undo pre-image; prepare the Hash Table change and, if the service key changes, removal of the old Trie ID and insertion of the new one; ensure old/new service vertices are correct; preserve user-defined edges unless their vertex becomes unused; commit through the transaction protocol, then apply the prepared changes.

**Delete:** Capture an encrypted pre-image; prepare removal of the Hash Table record, Trie ID, recent-list node, and any graph vertex that no longer represents a saved service. Removing an unused vertex also removes incident edges. Commit through the transaction protocol, then apply the prepared removals.

**Undo:** Determine the inverse from the top action, create the candidate state, persist it, rebuild/validate indexes, and only then consume the action. Undo does not push another action.

**Import:** Dequeue/process one encrypted job through the same create/update transaction path. A failed job stays at the queue front.

**Backup restore:** Build all six structures from the authenticated backup in temporary state. Install them only after the complete rebuild succeeds.

### 11.3 Transaction and failure protocol

1. Validate all input and preflight required DSA capacity/duplicate conditions.
2. Prepare the encrypted undo action, if required. If the bounded stack cannot accept it, reject the mutation before changing data or disk.
3. Construct the candidate serialized payload and encrypt/write a temporary vault file.
4. Atomically replace the active file. If this fails, discard the temporary file and undo preparation; keep current memory unchanged.
5. Apply the prepared in-memory DSA changes. Operations should be designed to return failure before partial mutation where possible.
6. If an in-memory update unexpectedly fails after disk commit, reload the newly committed file and rebuild all six structures. If rebuilding fails, clear runtime state, lock the vault, and report that the committed file remains the authoritative state.
7. Mark dirty/clean state and expose the operation to the user only after the in-memory state matches the committed file.

This protocol prefers a recoverable committed file over silently maintaining divergent indexes. It does not claim that a power cut can make a filesystem atomic on every filesystem; platform-specific atomic-replace tests are required.

### 11.4 Load invariant

An unlocked session is valid only when all of the following hold:

- Every Hash Table record has a unique stable ID.
- Every record has exactly one corresponding normalized Trie ID entry.
- Every service key used by a record has a Graph vertex.
- Every graph edge references existing service vertices and is user-defined data loaded from the payload.
- Recent-list and undo/queue entries reference valid current session state or are empty.
- No DSA component stores a master password, derived key, or plaintext password except the canonical runtime record while unlocked.

---

## 12. Testing Strategy

### 12.1 Unit tests

**Hash Table:** collision handling, separate chaining, duplicate keys, search miss, update, head/middle/tail deletion, rehash, empty table, capacity limits.

**Trie:** exact lookup, prefix matching, autocomplete limits, case normalization, URL/domain normalization, empty prefix, duplicate entries, multiple IDs for one domain, shared-prefix deletion, non-ASCII rejection.

**Doubly Linked List:** empty list, one-node head/tail, pointer integrity, repeated access movement, removal of head/tail/middle, capacity eviction, clear.

**Stack:** LIFO order, add/update/delete undo semantics, multiple consecutive undo operations, underflow, bounded overflow rejection, encrypted snapshot cleanup, clear on lock.

**Circular Queue:** FIFO order, wraparound, full and empty states, underflow/overflow, encrypted job storage, sequential processing, failed job retention and explicit skip.

**Graph:** add/remove vertices, undirected duplicate relationships, adjacency, BFS, DFS, shortest path, cycles, disconnected components, self-edge rejection, vertex deletion and incident-edge removal.

### 12.2 Cryptography and storage tests

- Same password plus same salt and parameters produces the same derived key; newly generated salts differ.
- Argon2id output length is 32 bytes and algorithm/parameters are recorded.
- Encrypt/decrypt roundtrip succeeds using the two required AEAD APIs.
- Ciphertext modification, tag modification, header/AAD modification, truncation, invalid nonce, and wrong password all fail without exposing plaintext.
- Every save produces a fresh nonce and the nonce is not reused against the same key.
- Payload length/count/version bounds reject malformed files before allocation.
- Master-password change uses a new salt/key and old-password unlock fails.
- Backup creation and authenticated restoration work; invalid backups do not replace the active vault.
- Logs, error strings, temp files, queue entries, and undo entries contain no plaintext passwords or keys.

### 12.3 Integration tests

- Initialize → unlock → add → update → delete → undo → lock → unlock.
- Change a record's normalized service key and verify Trie/Graph synchronization.
- Import a batch larger than queue capacity in chunks and verify the final summary.
- Fail one import job, confirm it remains at the front, skip it explicitly, and verify other jobs continue.
- Add explicit graph relationships, restart, and verify persistence of BFS/DFS/path/components.
- Restore a backup and verify all six structures and record counts.
- Simulate a failed temp-file write and verify the prior vault and in-memory state remain usable.

### 12.4 Memory and static analysis

- ASan and UBSan builds for unit/integration tests where supported.
- Valgrind Memcheck on Linux with zero reachable sensitive allocations after lock/exit, subject to documented third-party library allocations.
- Warning-clean build using high warning levels.
- Code inspection confirming no required DSA uses a prohibited STL replacement.
- Review sensitive paths for accidental copies, logging, exception text, and terminal output.

---

## 13. Seven-Phase Development Roadmap

The original seven sequential phases are retained, with dependencies and measurable criteria clarified.

### Phase 1 — Foundation and build

**Work:** create the CMake target, warnings, test runner, libsodium discovery, directory layout, and a minimal command entry point.

**Acceptance:** configure and build succeeds on the target platform with C++20; libsodium is linked; a test executable runs; no Phase 2–7 feature is required yet.

### Phase 2 — Manual DSA implementations and tests

**Work:** implement and unit-test the Hash Table, Trie, Doubly Linked List, Stack, Circular Queue, and Graph in isolation.

**Acceptance:** each class has tests for the cases in Section 12.1; no prohibited STL replacement appears in the DSA modules; sanitizers report no memory errors for the DSA test suite.

### Phase 3 — Cryptography and storage

**Work:** implement the Argon2id wrapper, XChaCha20-Poly1305 wrapper, versioned header/payload serializer, bounds checks, and atomic file writer.

**Acceptance:** roundtrip, wrong-password, tampering, invalid-header, fresh-salt, fresh-nonce, and atomic-write tests pass; only the two approved AEAD APIs are used.

### Phase 4 — Core vault logic and CRUD

**Work:** implement the canonical Hash Table store, normalization, create/update/delete, index synchronization, transaction protocol, and stack-backed undo.

**Acceptance:** CRUD and undo integration tests pass; a failure before commit leaves both disk and memory unchanged; a forced post-commit index failure triggers rebuild or locks safely.

### Phase 5 — Terminal UI and import queue

**Work:** implement the command loop, masked/reveal views, autocomplete, LRU dashboard, undo menu, import parser, encrypted Circular Queue jobs, and sequential processor.

**Acceptance:** a terminal walkthrough completes CRUD, autocomplete, undo, and import; full/empty/wraparound and failed-job retention are visible and tested.

### Phase 6 — Graph, password utilities, backup/restore

**Work:** add explicit relationship commands and BFS/DFS/path/components, CSPRNG generation, heuristic strength estimation, and authenticated backup/restore.

**Acceptance:** graph edges are only user-created; graph algorithms produce expected results on connected/disconnected fixtures; generated passwords pass configured rules; restore is atomic and authenticated.

### Phase 7 — Integration, security review, and viva preparation

**Work:** run the full lifecycle, sanitizer and leak checks, parameter benchmark, failure injection, portability checks, and prepare demonstrations/questions.

**Acceptance:** all required tests pass; no plaintext secret appears in reviewed logs/temp files/DSA metadata; documented limitations are present; the seven quality gates in Section 14 pass.

---

## 14. Acceptance Criteria and Quality Gates

1. **Exactly six DSA modules:** five named data structures and one graph; all manually implemented and used by real features.
2. **Cryptographic correctness:** Argon2id uses `crypto_pwhash` with `crypto_pwhash_ALG_ARGON2ID13`; encryption uses only `crypto_aead_xchacha20poly1305_ietf_encrypt/decrypt`; salts, parameters, nonces, tags, AAD, and failure handling match Section 5.
3. **Storage confidentiality:** credential payloads, graph relationships, undo pre-images, and import records are encrypted; plaintext is absent from files, indexes, ordinary logs, and queue storage.
4. **Synchronization:** create, update, delete, undo, import, backup restore, and master-password change leave the canonical store and all applicable DSA structures consistent.
5. **Functional graph:** explicit undirected relationships support add, remove, adjacency, BFS, DFS, shortest path, and connected components without secrets.
6. **Functional queue:** encrypted batch-import jobs are processed FIFO with bounded overflow, wraparound, retry/skip behavior, and a summary.
7. **Functional undo:** add/update/delete are reversible in LIFO order, bounded, encrypted where snapshots are needed, and cleared at lock.
8. **Trie correctness:** normalized website identifiers support exact search, prefix/autocomplete, duplicate service IDs, empty-prefix behavior, and safe node deletion.
9. **Reliability:** authenticated backup restore and atomic replacement reject corruption without silently losing the previous vault.
10. **Testing:** required unit, security, integration, sanitizer, and leakage tests pass; measurable performance results are recorded instead of unsupported universal timing promises.
11. **Scope:** terminal-only, offline-first, C++20, libsodium, and semester-sized feature set are preserved.

---

## 15. Risks and Limitations

| Risk | Mitigation | Remaining limitation |
|---|---|---|
| Weak master password | Argon2id, minimum length, bounded failed-login delay, strength warnings | Local attacker can still guess if the password is weak |
| Ciphertext/header tampering | XChaCha20-Poly1305 tag with authenticated header/AAD | File deletion/rollback is not prevented without external versioning |
| Power loss during save | Same-directory temp file and atomic replacement | Filesystem/platform guarantees must be tested |
| Plaintext memory exposure | Move-only buffers, sodium zeroing, optional mlock, short lifetimes | C++/OS/terminal/VM may retain copies outside VaultX control |
| Undo/import sensitivity | Encrypted pre-images and queue jobs, clear on lock | One transient plaintext record exists during processing |
| DSA pointer errors | RAII ownership boundaries, ASan/UBSan/Valgrind, invariant tests | Manual memory management remains a project risk |
| Index divergence | Commit protocol and full rebuild on post-commit failure | Rebuild failure causes a safe lock, not continued availability |
| KDF portability | Store named algorithm/profile and numeric parameters; benchmark | Memory/time security varies by hardware |
| Domain normalization | Restrict service keys to ASCII DNS/A-label input and document it | Full Unicode/IDNA conversion is out of v1 |
| Relationship misunderstanding | Explicit user-only edge commands and labels | Graph is organizational metadata, not proof of shared authentication |

---

## 16. Academic and Viva Preparation

For every component, the student must be able to explain its internal representation, ownership, operations, complexity, practical responsibility, and failure cases. The following questions are minimum preparation:

- **Hash Table:** Why separate chaining? What triggers rehashing? What happens on duplicate IDs and deletion from a chain?
- **Trie:** Why normalize domains? Why use a sorted dynamic child array instead of 128 pointers? How are shared prefixes and multiple records per service handled?
- **Doubly Linked List:** Why is a previous pointer useful for LRU movement? How are head, tail, and one-node cases maintained?
- **Stack:** Why is undo LIFO? Which operations need a pre-image? Why are snapshots encrypted and why does undo not push another action?
- **Circular Queue:** How do `front`, `rear`, and `count` distinguish full from empty? Why is bounded overflow reported rather than silently resized?
- **Graph:** Why is the graph undirected? How are user-defined edges kept separate from credentials? How do BFS, DFS, shortest path, and components handle cycles and disconnected vertices?
- **Security:** Why is `crypto_secretbox_easy` not the selected API? What does the AEAD return on authentication failure? Why can `sodium_memzero` not erase every C++ copy?
- **Architecture:** Which structure is canonical? What happens if persistence succeeds but an index update fails? How are backup restoration and undo kept transactional?

The viva demonstration should show one realistic path: import encrypted jobs, add/update/delete a credential, undo the operations, search by normalized prefix, create explicit graph relationships, run BFS/DFS/path, save, lock, unlock, and verify the restored state.

---

## 17. Future Enhancements

These remain outside v1 and must not expand the semester implementation:

1. Browser autofill/native messaging.
2. Cloud or encrypted remote synchronization.
3. Hardware-token integration.
4. Full Unicode/IDNA normalization.
5. Multi-user access control.
6. Password rotation workflows.
7. External vault versioning and rollback detection.

---

*End of PRD.md*
