# Phase 1 Implementation Plan — Manual Data Structures

Scope: implement and unit-test the six mandatory DSA components described in
`PRD.md` section 7. No cryptography, storage or UI wiring in this phase, except
the small non-secret types the structures need. The structures are built from
the start for their real responsibilities so later phases only add callers.

Hard rules from the PRD:

- No `std::unordered_map`, `std::map`, `std::unordered_set`, `std::list`,
  `std::forward_list`, `std::stack`, `std::queue`, `std::deque` inside these
  modules.
- Manual memory management with explicit ownership; RAII at module boundaries.
- Each class gets a unit test file that covers PRD section 12.1.
- Sanitizer build must be clean.

## 1. Shared types (Phase 1 prerequisite)

`include/models/Ids.hpp`

```cpp
namespace vaultx {
using RecordID = std::array<std::uint8_t, 16>;  // stable random ID
std::string record_id_to_hex(const RecordID&);
std::optional<RecordID> record_id_from_hex(std::string_view);
}
```

Rationale: `HashTable`, `Trie` and `DoublyLinkedList` all key on `RecordID`.
A fixed 16-byte value type avoids string keys and keeps hashing simple
(FNV-1a over the bytes). Hex text is only for storage and display.

## 2. DSA 1 — Hash Table

Files: `include/dsa/HashTable.hpp`, `src/dsa/HashTable.cpp`,
`tests/unit/test_hash_table.cpp`.

Interface:

```cpp
template <typename V>
class HashTable {
public:
    explicit HashTable(std::size_t initial_capacity = 16);
    bool insert(const RecordID& key, V&& value);   // false on duplicate
    V* search(const RecordID& key);                // nullptr on miss
    const V* search(const RecordID& key) const;
    bool update(const RecordID& key, V&& value);   // false on miss
    bool remove(const RecordID& key);
    bool contains(const RecordID& key) const;
    std::size_t size() const;
    std::size_t capacity() const;
    void clear();
    double load_factor() const;
private:
    void rehash(std::size_t new_capacity);
    static std::uint64_t hash_key(const RecordID&) noexcept;  // FNV-1a 64
    struct Node { RecordID key; V value; Node* next; };
    Node** buckets_;   // new[] / delete[]
    std::size_t capacity_;
    std::size_t size_;
};
```

Responsibilities: canonical store of `RecordID -> RuntimeRecord` in later
phases. Rehash when `size / capacity >= 0.75`; grow by doubling. Reject duplicate
keys without touching the stored value. `V` is expected to be move-only and
will own sensitive data; `clear()` and the destructor must not copy `V`.

Tests: empty table, insert/search, duplicate rejection, miss returns `nullptr`,
update hit and miss, removal of head/middle/tail in a chain, forced collisions
(use a test-only hash that returns a constant), rehash preservation of all
entries, load-factor threshold, `clear()` then reuse, 10,000-entry insert and
lookup.

## 3. DSA 2 — Trie

Files: `include/dsa/Trie.hpp`, `src/dsa/Trie.cpp`, `tests/unit/test_trie.cpp`.

Interface:

```cpp
class Trie {
public:
    bool insert(std::string_view normalized_key, const RecordID& id);
    bool search(std::string_view normalized_key, std::vector<RecordID>& out) const;
    bool starts_with(std::string_view prefix) const;
    std::vector<std::string> autocomplete(std::string_view prefix,
                                          std::size_t limit) const;
    bool remove(std::string_view key, const RecordID& id);
    void clear();
    std::size_t size() const;  // number of terminal IDs
private:
    struct Node;               // children: sorted dynamic array of
                               // {unsigned char ch, Node* child}
    Node* root_;
};
```

Responsibilities: exact service-key lookup, prefix test and autocomplete for
normalized hosts. Node children live in a sorted array with binary search and
capacity doubling; terminal nodes hold `std::vector<RecordID>`. Pruning removes a
node only when it has no IDs and no children. Also add
`include/models/ServiceKey.hpp` with `normalize_service_key()`: trim, extract
host from URL, lowercase ASCII, drop one trailing dot, reject non-ASCII. That
function is tested here because the Trie depends on its contract.

Tests: exact match, multiple IDs per key, duplicate insert ignored, prefix miss,
empty prefix autocomplete up to limit, case/URL normalization, shared-prefix
deletion, deletion of one ID keeps shared terminal, non-ASCII rejection,
`clear()` then reuse.

## 4. DSA 3 — Doubly Linked List

Files: `include/dsa/DoublyLinkedList.hpp`, `src/dsa/DoublyLinkedList.cpp`,
`tests/unit/test_doubly_linked_list.cpp`.

Interface:

```cpp
class DoublyLinkedList {
public:
    explicit DoublyLinkedList(std::size_t capacity = 10);
    void access_record(const RecordID& id, std::string display_name,
                       std::uint64_t access_time);
    void remove(const RecordID& id);
    std::vector<RecentEntry> get_recent_list() const;  // head first
    std::size_t size() const;
    bool empty() const;
    void clear();
private:
    struct Node { Node* prev; Node* next; RecordID id; std::string name;
                  std::uint64_t time; };
    Node* head_; Node* tail_; std::size_t size_; std::size_t capacity_;
};
```

Responsibilities: recently accessed list only, no secrets. `access_record`
moves an existing node to the head, or inserts at the head and evicts the tail
when over capacity. Later phases may add an opaque handle for `O(1)` detach; in
this phase the fallback linear search is used.

Tests: empty list, one node head==tail, two nodes, repeated access reordering,
removal of head/tail/middle, capacity-10 eviction, `clear()` frees all nodes
(checked under ASan).

## 5. DSA 4 — Stack

Files: `include/dsa/Stack.hpp`, `src/dsa/Stack.cpp`,
`tests/unit/test_stack.cpp`.

`include/models/UndoAction.hpp` defines the move-only action:

```cpp
enum class UndoOperation { Add, Update, Delete };
struct UndoAction {
    UndoOperation operation;
    RecordID record_id;
    std::string previous_service_key;
    SecureByteBuffer snapshot;   // encrypted pre-image, empty for Add
    std::array<std::uint8_t, 24> nonce;
};
```

Interface: `push(UndoAction&&)`, `peek()`, `pop()`, `clear()`, `is_empty()`,
`size()`, `capacity()` with default maximum 100. Manually managed array of
move-only values (raw `new[]` storage with explicit size and capacity, doubling
growth), not `std::vector`. `push` returns false when full, so the caller can
reject the mutation before any change.

Note: `SecureByteBuffer` belongs to Phase 2 (`include/crypto/SecureMemory.hpp`).
Phase 1 needs a minimal version for the snapshot field; implement the move-only
zeroing buffer in Phase 1 and keep the crypto work for Phase 2.

Tests: LIFO order, peek does not change size, pop on empty returns an error
value, bounded overflow rejection, clear releases snapshots, move semantics
(snapshot data transferred, not copied).

## 6. DSA 5 — Circular Queue

Files: `include/dsa/CircularQueue.hpp`, `src/dsa/CircularQueue.cpp`,
`tests/unit/test_circular_queue.cpp`.

`include/models/ImportJob.hpp`:

```cpp
struct ImportJob {
    std::uint64_t job_id;
    std::uint32_t source_line;
    std::string service_key_hint;  // non-secret metadata
    SecureByteBuffer ciphertext;
    std::array<std::uint8_t, 24> nonce;
};
```

Interface: fixed capacity (default 32), `enqueue(ImportJob&&)`, `dequeue()`
returning a result type, `front()`, `is_empty()`, `is_full()`, `size()`,
`capacity()`, `clear()`. No resizing. Underflow returns an error, never
touches memory.

Tests: FIFO order, wraparound after several cycles, full rejection, empty
dequeue/front error, `size()` accuracy through wraparound, `clear()` frees all
buffers.

## 7. DSA 6 — Undirected Graph

Files: `include/dsa/Graph.hpp`, `src/dsa/Graph.cpp`,
`tests/unit/test_graph.cpp`.

Interface:

```cpp
class Graph {
public:
    bool add_vertex(std::string_view service_key);
    bool remove_vertex(std::string_view service_key);
    bool has_vertex(std::string_view service_key) const;
    bool add_relationship(std::string_view a, std::string_view b,
                          std::string label);          // rejects self, duplicates
    bool remove_relationship(std::string_view a, std::string_view b);
    std::vector<std::string> adjacent_services(std::string_view key) const;
    std::vector<std::string> bfs(std::string_view start) const;
    std::vector<std::string> dfs(std::string_view start) const;
    std::optional<std::vector<std::string>> shortest_path(
        std::string_view from, std::string_view to) const;
    std::vector<std::vector<std::string>> connected_components() const;
    std::size_t vertex_count() const; std::size_t edge_count() const;
    void clear();
};
```

Manual vertex array (doubling, `new[]`) with linear lookup, and per-vertex
manually allocated adjacency lists. No credential IDs, usernames or secrets.
Traversal uses caller-owned temporary arrays; PRD allows those as supporting
memory.

Tests: add/remove vertices, vertex removal deletes incident edges, duplicate
edge rejection, self-edge rejection, adjacency lists, BFS/DFS order on a known
fixture (GitHub–Google, Google–YouTube, GitHub–LinkedIn, Microsoft–LinkedIn),
shortest path with and without a route, cycle handling, disconnected
components, `clear()` reuse.

## 8. Order of work

1. `models/Ids.hpp`, `models/ServiceKey.hpp`, minimal `crypto/SecureMemory.hpp`.
2. HashTable + tests.
3. DoublyLinkedList + tests (needs IDs only).
4. Stack + tests (needs UndoAction and the secure buffer).
5. CircularQueue + tests (needs ImportJob).
6. Trie + tests (needs ServiceKey).
7. Graph + tests.
8. Sanitizer run: `cmake -B build-asan -DVX_ENABLE_SANITIZERS=ON`, then CTest.
9. Code inspection: no prohibited STL container in `dsa/`.

## 9. Security considerations

- HashTable owns move-only values, so sensitive records are never copied inside
  the table; `clear()` and the destructor must not read a value after moving it.
- The secure buffer zeroes its memory on move-out, on clear and on destruction
  with `sodium_memzero()`.
- Stack snapshots and queue jobs contain ciphertext only in later phases; the
  container must not log or format them.
- Graph and list store non-secret identifiers only.
- No structure prints diagnostics.

## 10. Acceptance criteria

- All six modules are real implementations, with no prohibited STL replacement.
- Each has a test file covering every case listed in PRD section 12.1 and the
  tests in this plan.
- CTest passes on the normal build and on the ASan/UBSan build.
- Warning-clean with `-Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion`.
- `docs/IMPLEMENTATION_STATUS.md` updated with the new modules and results.

## 11. Dependencies and prerequisites

- Phase 0 complete (done).
- GoogleTest present for tests (done).
- No new third-party dependency.
- `SecureByteBuffer` is introduced here as a minimal move-only, zeroing buffer;
  Phase 2 extends the crypto module around it.
