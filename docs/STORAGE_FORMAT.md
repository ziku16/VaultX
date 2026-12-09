# VaultX Storage Format

This document describes the `.vlt` file produced and read by
`src/storage/` and `src/app/`. `PRD.md` section 6.2 is the requirement; this
document matches the implementation.

## 1. File layout

```text
offset 0x00            88 bytes              one XChaCha20-Poly1305 payload
+--------------------+--------------------+----------------------------+
|      header        |    ciphertext (payload || 16-byte tag)      |
+--------------------+--------------------+----------------------------+
```

The whole file is `88 + ciphertext_length` bytes. Nothing else follows the
ciphertext, and a file with extra bytes is rejected.

## 2. Header (88 bytes, little-endian)

| Offset | Size | Field | Value / rule |
|---:|---:|---|---|
| `0x00` | 8 | Magic | `VAULTX10` |
| `0x08` | 2 | Format version | `2`; anything else is unsupported |
| `0x0A` | 2 | Header size | `88` |
| `0x0C` | 1 | KDF algorithm id | `1` = Argon2id v1.3 |
| `0x0D` | 1 | KDF profile id | `1` = interactive, `2` = moderate |
| `0x0E` | 2 | Reserved | must be `0` |
| `0x10` | 8 | Argon2id ops limit | must equal the approved value for the profile |
| `0x18` | 8 | Argon2id memory limit (bytes) | must equal the approved value for the profile |
| `0x20` | 16 | Argon2id salt | random per vault and after every parameter change |
| `0x30` | 24 | XChaCha20 nonce | random per encryption |
| `0x48` | 8 | Ciphertext length (includes tag) | `16..kMaxCiphertextBytes` |
| `0x50` | 4 | Record count | `0..1,000,000`, must match the payload |
| `0x54` | 4 | Payload flags / reserved | must be `0` |

The header is public file metadata. It reveals the KDF profile and cost, the
salt, the nonce, the ciphertext length and the credential count. It never
contains service names, usernames, passwords, notes or graph labels.

### Associated data

Header bytes `0x00..0x57` are the AEAD associated data for the payload. The
implementation encodes the header once, uses those exact 88 bytes as AAD and
writes the same bytes to disk. Any change to a header field (nonce, salt,
record count, lengths) makes authentication fail.

## 3. Payload versions

The inner payload version is independent of the outer header format version
(`2`). The reader decrypts first, then dispatches on the payload version.

### 3.1 Payload version 1 (Phase 2, still readable)

The decrypted payload is 16 bytes:

| Offset | Size | Field | Value |
|---:|---:|---|---|
| `0` | 2 | Payload version | `1` |
| `2` | 2 | Reserved | `0` |
| `4` | 4 | Record count | must be `0` |
| `8` | 4 | Graph vertex count | must be `0` |
| `12` | 4 | Graph edge count | must be `0` |

A valid v1 payload is accepted as an empty record set. The first successful save
afterwards writes v2. A v1 payload with a non-zero count is rejected, because
Phase 2 never wrote record bodies.

### 3.2 Payload version 2 (current)

```text
u16  version          = 2
u16  reserved         = 0
u32  record_count     = 0 .. 1,000,000
     records          record_count times, see below
u32  vertex_count     = 0   (graph bodies are not stored yet)
u32  edge_count       = 0
```

An empty v2 payload is 16 bytes, the same size as v1. Every integer is
little-endian and there is no padding.

One record:

| Field | Encoding | Limit |
|---|---|---:|
| `id` | 16 raw bytes | non-zero, unique in the payload |
| `created_at` | u64 seconds | 1 .. 4,102,444,800 |
| `modified_at` | u64 seconds | `created_at` .. 4,102,444,800 |
| `service_name` | u32 length + UTF-8 bytes | 256 bytes |
| `service_key` | u32 length + normalized key | 253 bytes |
| `url` | u32 length + bytes | 2048 bytes |
| `username` | u32 length + bytes | 256 bytes |
| `password` | u32 length + bytes | 512 bytes |
| `category` | u32 length + bytes | 64 bytes |
| `notes` | u32 length + bytes | 4096 bytes |

Fixed overhead per record is 60 bytes (16 ID + 16 timestamps + seven 4-byte
lengths). The limits are a conservative project choice because the PRD names no
exact numbers: they exceed a realistic entry, keep one record under 8 KiB and
make hostile length fields cheap to reject. The timestamp ceiling is
2100-01-01 UTC.

Validation on write and on read:

- Every field is checked against the model rules in
  `models/CredentialRecord.cpp`; an invalid record is never serialized.
- `service_key` must equal `normalize_service_key(service_key)`, so it is
  lower-case, has no scheme, path, port or trailing dot, and is a valid host.
- Duplicate record IDs are rejected by sorting a temporary ID list and
  comparing neighbours; no record is silently dropped.
- The declared count must leave room for the record bodies and the graph
  counts, and parsing stops exactly at the end of the record region.
- Graph counts must be zero. Trailing bytes are rejected.
- All strings are UTF-8 by convention; the parser does not validate Unicode
  sequences, it validates byte limits, control characters and the model rules.

Bounds checked before allocation: payload `<= 16 MiB`, ciphertext
`<= 16 MiB + 16`, records `<= 1,000,000`. The header record count must equal the
number of parsed records or unlock fails.

## 4. Write path

1. Project the candidate records (all, all plus one, one substituted, or one
   removed) and serialize payload v2 into a zeroing buffer. Only borrowed
   pointers are used, so passwords are not copied for the projection.
2. Build the header: copy KDF parameters and salt, set the ciphertext length
   (`payload + 16`), set the record count to the projection size.
3. Generate a 24-byte random nonce. If it equals the nonce of the currently
   stored file, generate again (up to 8 attempts), then fail.
4. Encrypt with XChaCha20-Poly1305 IETF, header as AAD.
5. Concatenate the header and ciphertext in memory.
6. Write to a temporary file in the same directory, mode `0600`, retrying short
   writes and `EINTR`, then `fsync`, close and rename over the target.
7. Sync the directory (POSIX). A failure here is reported as
   `DirectorySyncFailed`, but the operation still counts as replaced because the
   rename already succeeded.
8. Only after the rename succeeds is the new header kept in memory.

On any failure before the rename the temporary file is deleted and the previous
vault file stays unchanged. The process reports `SaveFailed` (write path) or
`ReplaceFailed` (rename path).

Durability reporting: `write_file_atomic` takes an optional
`ReplaceDurability*`. On Linux it reports `Synced` or `DirectorySyncFailed`.
The latter means the new file is in place but the directory entry may not
survive a power loss. VaultX does not claim the old file is intact in that case.
`VaultManager::save` treats a successful rename as committed and updates its
header accordingly; it does not attempt a second write.

The result reaches the application caller: `VaultManager::save(error,
&durability)` passes the pointer through `store_vault_file()` to
`write_file_atomic()`. A failed save returns false and leaves the value as
`NotReported`, which means no replacement happened and the previous file is
still in place.

Windows uses `std::ofstream` and a fallback that removes the target before
renaming, because `std::filesystem::rename` does not replace an existing file
there. That fallback is not atomic, reports `NotVerified`, and is documented as
an unverified platform limitation.

Partial writes: the Linux writer continues after short writes and retries after
`EINTR`. A truly short write caused by a full disk fails the write, removes the
temporary file and leaves the old vault. This path is verified by code
inspection; a full-disk failure was not reproduced in the test suite.

## 5. Read path

1. Reject a missing file (`VaultMissing`).
2. Reject a file larger than `88 + 16 MiB + 16` before reading (`MalformedVault`).
3. Reject a file shorter than 88 bytes (`MalformedVault`).
4. Validate the header: magic, version, header size, reserved fields, approved
   KDF profile plus its exact cost values (no range tolerance), ciphertext
   length, record count.
5. Require the file size to equal `88 + ciphertext_length`; shorter is
   `TruncatedFile`, longer is `InvalidLength`.
6. Copy the ciphertext into a zeroing buffer. No decryption happens here.

The caller then derives the key and calls the AEAD decrypt. A tag failure stops
the flow before the payload parser runs. After decryption:

1. Read the payload version. `1` goes through the legacy counts-only rules;
   `2` through the record parser; any other value is
   `UnsupportedVersion` (`UnsupportedFormat`).
2. Validate every record and reject duplicate IDs.
3. Require the parsed record count to equal the authenticated header count.
4. Build the Hash Table and Trie into a temporary session. Any index failure
   leaves the manager locked with no partial session.

A malformed payload is reported as `MalformedVault`; no record is skipped, and
the previous in-memory state is never exposed.

## 6. Error mapping

| Storage error | Vault error |
|---|---|
| `NotFound` | `VaultMissing` |
| `BadMagic`, `TruncatedFile`, `InvalidHeader`, `InvalidLength`, `InvalidPayload`, `FileTooLarge` | `MalformedVault` |
| `UnsupportedVersion`, `UnsupportedKdf` | `UnsupportedFormat` |
| `ReadFailed`, `WriteFailed`, `ReplaceFailed`, `AccessDenied` | `IoFailure` |

Messages are short category names. They never contain plaintext, passwords,
keys or ciphertext.

## 7. Versioning policy

- Two versions exist: the outer format version (`2`, header layout) and the
  inner payload version (`1` or `2`, body layout). They change independently.
- Payload v1 remains readable and is upgraded to v2 by the next successful
  save. This is a content upgrade, not a header change: the format version stays
  `2`.
- An unknown payload or format version is rejected with `UnsupportedFormat`,
  never guessed or partially parsed.
- A vault is never rewritten with weaker KDF parameters.
- KDF parameters are stored numerically, so a future stronger profile can be
  read without changing the crypto code. Cost values are accepted only when
  they match the named profile in the approved table.
- Saving never rewrites a vault with weaker KDF parameters. A master-password
  change (a later phase) will generate a new salt, profile and nonce.
