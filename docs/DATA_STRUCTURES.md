# VaultX Manually Implemented Data Structures

This document describes the six required components (PRD section 7) as they are
implemented in `include/dsa/` and `src/dsa/`. Numbers and behavior here match the
code; each structure has a unit test file in `tests/unit/`.

General rules in all six modules:

- No `std::unordered_map`, `std::map`, `std::set`, `std::list`,
  `std::forward_list`, `std::stack`, `std::queue` or `std::deque`.
- Ownership is explicit. The owner calls `delete`/`delete[]`, and destructors
  release everything.
- `std::string`, `std::string_view`, `std::vector` (as a returned result or a
  temporary traversal workspace), `std::optional` and smart pointers outside the
  structures are permitted by PRD section 8.
- No module performs encryption or file I/O.

---

## 1. Hash Table (`dsa/HashTable.hpp`)

### Internal representation

- `buckets_`: a manually allocated array of `Node*` (`new Node*[capacity]`),
  initially `nullptr`.
- `Node`: `{ RecordID key; V value; Node* next; }`. A node owns one value.
- `size_`: number of entries; `capacity_`: number of buckets, always a power of
  two, at least 8.
- Hash: FNV-1a 64-bit over the 16 ID bytes (`Fnv1aHash`). The hash is a template
  parameter, so tests can force collisions with a constant hash.
- Collisions are resolved with separate chaining. New nodes go to the front of
  their chain.

### Operations

`insert(key, V&&)`, `search(key)`, `update(key, V&&)`, `remove(key)`,
`contains(key)`, `size()`, `capacity()`, `load_factor()`, `empty()`, `clear()`,
`rehash(new_capacity)`, `longest_chain()`, `for_each(fn)`.

Behavior:

- `insert` returns `false` for a duplicate key and keeps the stored value.
- `update` returns `false` for a missing key.
- `remove` unlinks head, middle or tail chain nodes and returns `false` when the
  key is absent.
- Rehashing is triggered when `size + 1 > 0.75 * capacity`; the capacity doubles.
  `rehash` keeps every node and only rebuilds the bucket array.
- `clear()` frees nodes but keeps the bucket array.

### Complexity

| Operation | Average | Worst |
|---|---|---|
| search / insert / update / remove | O(1) | O(n) |
| rehash | O(n) | O(n) |
| space | O(n + m), n entries, m buckets | |

### Why VaultX uses it

It is the canonical runtime store: `RecordID -> CredentialRecord`, the only
structure that owns the decrypted credential during an unlocked session
(PRD section 6.4). It gives constant-time lookup by stable ID.

Integration (Phase 3): `app/VaultSession` owns one `HashTable<CredentialRecord>`.
CRUD reads and replaces records through it; `for_each` feeds the serialization
projection and the record list. The table is rebuilt from the decrypted payload
on every unlock.

### Viva example

Insert 10,000 records and show growth of `capacity()` and `load_factor()`.
Then switch to the test hash that returns 0 for every key, insert five records,
show `longest_chain() == 5`, delete the head, middle and tail of the chain, and
show the remaining records are still found.

---

## 2. Trie (`dsa/Trie.hpp`)

### Internal representation

- `Node` holds a sorted dynamic array of `Child { unsigned char character;
  Node* child; }`, plus `child_count` and `child_capacity`.
- A terminal node holds `std::vector<RecordID> ids`; several credentials can
  share one normalized service key.
- Children are found by binary search and inserted in sorted order. The array
  starts at capacity 4 and doubles.
- Keys are normalized on every call with `normalize_service_key()` (trim, strip
  URL scheme/userinfo/port/path, lower-case, remove trailing dots, validate
  labels, reject non-ASCII). Prefix queries use `normalize_service_prefix()`,
  which accepts partial hosts.

### Operations

`insert(key, id)`, `search(key, out)`, `starts_with(prefix)`,
`autocomplete(prefix, limit)`, `remove(key, id)`, `clear()`, `size()`,
`node_count()`.

Behavior:

- A duplicate `(key, id)` pair is ignored and returns `false`.
- `search` fills `out` with every ID at the key.
- `autocomplete` walks the subtree in sorted child order, so results are
  lexicographic; an empty prefix starts at the root; `limit` 0 returns nothing.
- `remove` deletes one ID and prunes nodes that have no IDs and no children,
  bottom-up, freeing each node's child array. Shared prefixes stay.
- `clear()` frees the whole subtree below the root.

### Complexity

| Operation | Cost |
|---|---|
| insert / exact search / remove | O(K log C), K key length, C children at a node |
| `starts_with` | O(K log C) |
| autocomplete | O(K log C + P), P visited nodes/returned keys |
| space | O(total nodes + total child entries), no fixed 128-slot arrays |

### Why VaultX uses it

Exact service lookup, prefix search and autocomplete over normalized website
keys (PRD section 3.2, FR-CRM-05). It maps one service key to many record IDs.

Integration (Phase 3): `VaultSession` inserts every record's normalized
`service_key` and ID on unlock and after create. Update removes the old key and
inserts the new one; delete removes the pair and prunes. `VaultManager` exposes
`find_by_service()` and `autocomplete_service()`. The Trie never stores a
username, password or note.

### Viva example

Insert `github.com`, `gitlab.com` and two records for `google.com`. Show that
`GitHub.COM` and `https://github.com/login` reach the same node, that
`autocomplete("git", 10)` returns two sorted keys, that both Google IDs are
returned by one search, and that deleting one Google ID keeps the key while
deleting the last GitHub ID prunes nodes back toward the root.

---

## 3. Doubly Linked List (`dsa/DoublyLinkedList.hpp`)

### Internal representation

- `Node { Node* prev; Node* next; RecentEntry entry; }`.
- `head_`, `tail_`, `size_`, `capacity_` (default 10).
- `RecentEntry` holds only `record_id`, `service_name` and `access_time`. No
  password, username, note or key.

### Operations

`access_record(id, name, time)`, `remove(id)`, `refresh_service_name(id, name)`,
`find(id)`, `get_recent_list()` (newest first),
`get_recent_list_oldest_first()`, `size()`, `capacity()`, `empty()`, `clear()`.

Behavior:

- `access_record` moves an existing node to the head and refreshes its name and
  time; a new ID becomes the new head. When `size > capacity`, the tail node is
  removed.
- `remove` handles empty, one-node, head, tail and middle cases.
- Lookup by ID is a linear scan (`O(C)`). At the fixed capacity 10 this is
  constant work; a handle could be added later for O(1).
- `refresh_service_name` updates a display name in place without changing the
  access order. It is used when a viewed credential is renamed.

### Complexity

| Operation | Cost |
|---|---|
| `access_record` with handle | O(1); linear search fallback O(C) |
| `remove` | O(C) lookup, O(1) unlink |
| space | O(C) |

### Why VaultX uses it

The recently accessed list with capacity 10 (PRD section 3.2, FR-CRM-07). It
shows head/tail and bidirectional traversal, and it keeps only non-secret
display data.

Integration (Phase 3): `VaultSession` holds one list. `get_credential()` and
`reveal_password()` record an access, update renames an entry in place, and
delete removes it. The list is not persisted; unlock starts it empty. The
oldest entry is evicted when an 11th distinct record is viewed.

### Viva example

Access a record, show head and tail with one node; access two more and show the
newest at the head; access the oldest again and show it moves to the front
without duplication; fill to capacity 10 and show the tail is evicted; print the
list from tail to head with `get_recent_list_oldest_first()`.

---

## 4. Stack (`dsa/Stack.hpp`)

### Internal representation

- `data_`: manually allocated array of move-only `UndoAction` values
  (`new UndoAction[n]`), grown by doubling from 8 up to `max_history`
  (default 100).
- `UndoAction` holds the operation (`Add`, `Update`, `Delete`), record ID,
  previous service key, `has_snapshot`, a move-only `SecureByteBuffer` snapshot
  and a 24-byte nonce. `Add` stores no snapshot; `Update` and `Delete` will hold
  the encrypted pre-image once Phase 2 adds encryption.
- No `std::stack` and no `std::vector` as the stack implementation.

### Operations

`push(action)`, `peek()`, `pop()`, `clear()`, `is_empty()`, `is_full()`, `size()`,
`capacity()`.

Behavior:

- `push` returns `false` when the history is full, so a caller can reject the
  mutation before changing data or disk (PRD section 11.3).
- `pop` returns `std::optional<UndoAction>`; `nullopt` on underflow.
- A moved-out action is replaced by an empty action, which releases its snapshot
  buffer at once.
- `clear()` deletes the array; buffer destructors zero the snapshots.

### Complexity

| Operation | Cost |
|---|---|
| push | amortized O(1), copy-free move of the action |
| pop / peek | O(1) |
| space | O(S + encrypted snapshot bytes) |

### Why VaultX uses it

Bounded multi-level undo for add, update and delete (PRD section 3.3, DSA 4).
LIFO order matches the reverse-mutation protocol.

### Viva example

Push an add, an update and a delete; show `peek()` returns the delete; pop three
times and show LIFO order; show `pop()` on an empty stack returns nothing; fill a
stack of capacity 3 and show the fourth push is rejected; show that an encrypted
snapshot moves into the stack and out again without copying.

---

## 5. Circular Queue (`dsa/CircularQueue.hpp`)

### Internal representation

- `slots_`: fixed array of `ImportJob`, allocated once in the constructor.
- `capacity_` (default 32), `front_` index and `count_`. The rear is
  `(front_ + count_) % capacity_`.
- `ImportJob` holds `job_id`, `source_line`, a non-secret service-key hint,
  ciphertext in a `SecureByteBuffer`, and a 24-byte nonce.
- No resizing, so the memory held by queued ciphertext is bounded.

### Operations

`enqueue(job)`, `dequeue()`, `front()`, `is_empty()`, `is_full()`, `size()`,
`capacity()`, `clear()`.

Behavior:

- `enqueue` returns `false` when full; the caller reports unqueued input.
- `dequeue` returns `std::optional<ImportJob>`; `nullopt` on underflow and no
  memory is touched.
- `front()` returns `nullptr` when empty.
- A moved-out slot is replaced by an empty job, releasing its ciphertext buffer.
- `clear()` releases every queued job, resets the indices and keeps the slot array
  and capacity, so the queue can be reused after a lock/clear.

### Complexity

| Operation | Cost |
|---|---|
| enqueue / dequeue / front | O(1) |
| space | O(Q) |

### Why VaultX uses it

Sequential FIFO processing of encrypted batch-import jobs (PRD section 3.4,
DSA 5). A failed job stays at the front until retry or skip in a later phase.

### Viva example

Fill a queue of capacity 4, dequeue two jobs, enqueue two more so the rear wraps
past the end of the array, show `size()` stays correct, show the fifth enqueue is
rejected, and show `front()` keeps the oldest job until it is dequeued.

---

## 6. Graph (`dsa/Graph.hpp`)

### Internal representation

- `vertices_`: manually allocated dynamic array of `Vertex { std::string key;
  Edge* edges; }`, grown by doubling (starts at 8).
- `Edge { std::size_t target; std::string label; Edge* next; }`, a singly linked
  list per vertex, appended at the tail so neighbour order is edge insertion
  order.
- Undirected edges are stored twice, one node in each endpoint list.
- Vertex lookup is a linear scan of normalized keys.
- No credential IDs, usernames, passwords or keys are stored.

### Operations

`add_vertex`, `remove_vertex`, `has_vertex`, `add_relationship`,
`remove_relationship`, `relationship_label`, `adjacent_services`, `bfs`, `dfs`,
`shortest_path`, `connected_components`, `vertex_count`, `edge_count`, `clear`.

Behavior:

- Duplicate vertices, duplicate endpoint pairs, self-edges, empty labels and
  labels longer than 64 bytes are rejected.
- `remove_vertex` deletes incident edges in both directions, then moves the last
  vertex into the freed slot and rewrites adjacency targets that pointed at the
  moved vertex.
- `add_relationship` never infers an edge; only this call creates edges.
- BFS/DFS use a manual array as workspace, not `std::queue` or `std::stack`.
- `dfs` visits the first adjacency entry first.
- `shortest_path` is BFS with parent links; `nullopt` when unreachable or when a
  vertex is missing.

### Complexity

| Operation | Cost |
|---|---|
| vertex lookup | O(V) |
| add / remove edge | O(V + degree) |
| BFS, DFS, shortest path, components | O(V + E) |
| space | O(V + E) |

### Why VaultX uses it

Explicit, user-defined relationships between saved services (PRD section 3.5).
The graph is organizational metadata and is never used to infer shared
credentials.

### Viva example

Create GitHub–Google, Google–YouTube, GitHub–LinkedIn and Microsoft–LinkedIn
with user labels. Show `adjacent_services("google.com")`, BFS order
`github, google, linkedin, youtube, microsoft`, DFS order
`github, google, youtube, linkedin, microsoft`, the 2-hop path
`github.com -> linkedin.com -> microsoft.com`, the single connected component,
and that a duplicate or self relationship is rejected.
