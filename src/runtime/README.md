# Runtime ownership

The registry supplies codecs and factories under the
[protocol-independent host ABI](../consensus/README.md#host-abi).

## Scheduling and ownership

The coordinator owns admission, speculative state and the finalized cursor.
Proposal, validation and delivery capture immutable inputs asynchronously,
compute on CPU workers, then check generation and authorization on completion.
These workers also run Default state-index reads and writes; they never wait
on coordinator or ledger queues. Snapshot/SYNC materialization uses bounded
blocking work.

Accepted finalization tasks continue through storage response and coordinator
completion even if the caller cancels its waiter. The optional restart-projection
port serializes reloads and writes and orders actions after projection persistence.
Guppy and Goldfish disable this port and retain their live engines through sleep;
neither restores private state after process restart. Task ownership guarantees
in-process cancellation handling, not crash consistency or durable action replay.

SQLite has one writer. Default adds one query-only WAL connection, serviced by
a separate bounded read lane. Every logical query pins all of its statements to
one read transaction, closed before returning. Large responses retain their
byte reservation until dropped. Debug/Performance use one process-local SQLite
connection with fair priority/read scheduling. Oneshot responses let async
callers wait without occupying blocking workers.

Finalization commits verified public protocol objects to the object table in
the same transaction as the contiguous ledger batch. Finality records retain
decision evidence and the finality bundle; earlier public-node attachments are
stored separately, avoiding their duplication during receipt decoding.
On-demand receipts reuse one block's validated finality evidence, while every
lookup still reads the current compact ledger projection and signs its receipt.
Sidecars retain one prepared block to avoid decoding and preparing it again for
validation; execution still checks the captured parent and resulting state root.
Both optional caches share a byte budget derived from the genesis content bounds.
TLS writers reuse a bounded encoding buffer and flush each complete frame before
reporting send completion.

Action spool queues break a dependency cycle: a host turn may need every
broadcast slot before publishing, while worker completion needs another host
turn. Host reference guards, live work and content ownership bound reclamation
and speculative execution.

Default uses a binary Merkle Patricia tree with content-addressed SQLite nodes and
a decoded-node LRU; Debug/Performance keep the tree in memory. Roots and account
iterators pin reachable nodes against collection. The index is disposable public
data, separate from engine restart projections; failed writes leave earlier
roots readable. Admission rechecks the finalized cursor after reading an immutable
version outside the coordinator.
Admission queries finalized transaction IDs after capturing this version, then
rechecks the cursor before installation. State-index misses pin their nodes and
release the database/cache lock before hashing and decoding them.

State commitments use SHA-256 through `crypto::domain_hash`: the empty state is
`H("state/empty", [])`; an explicit account leaf is
`H("state/account-leaf", Borsh(address, balance, next_nonce))`; a branch is
`H("state/branch", Borsh(depth: u16, prefix: Address32, left: Hash32, right: Hash32))`.
Addresses are ordered by their most significant bit first. Branch depth is the
first differing bit (0..255); prefix retains exactly the preceding bits, with
the rest zeroed. Both children are nonempty, deeper than the branch, and lie on
the zero and one sides respectively. Leaves commit the full address. Explicit
zero accounts differ from absence. The root is the node hash without unary
empty-path expansion. A full rebuild of N > 0 accounts hashes N leaves and N-1
branches; incremental batches only rebuild affected nodes and reuse other roots.
`crypto::state_root` independently rebuilds the root used to check runtime updates.

This commitment changes genesis hashes, block IDs and snapshot roots. Build a
fresh genesis and use a fresh data directory for experiments; existing ledgers
must be preserved. Old canonical genesis and snapshots fail current root checks.
There is no fallback commitment, data conversion or database replacement. Human
genesis account input and the 32-byte API/wire root fields retain their shape.

Proposal construction and block validation split large in-memory state updates
into disjoint Patricia subtrees on the existing consensus execution pool. Jobs
share sorted input and retain their immutable parent; their number is capped at
twice the worker count, with batches below 512 updates remaining serial. Results
are bound to one plan and merged in address order before producing a snapshot.
Backed state updates remain serial and persist once after computation. Coordinator
generation, authorization and parent checks still govern installation.

Proposal packing orders only the alternatives at each sender's currently
executable nonce and the ready transaction frontier. Future nonce buckets are
activated as execution advances; consumed nonces are omitted from the local
proposal index without removing them from the host's retained pool. Candidate
capabilities, byte limits, balance dependencies and parent validation still apply.
The proposal reuses the sender accounts read from its immutable parent when
filtering nonce buckets. This lookup is bounded by captured senders and lives
only for that build; executed account changes always take precedence. Recipients
outside the lookup still use the parent state, and peer-block validation replays
against its own captured parent.

Run `cargo run --release -p execution --example state_commitment_bench --locked --offline`
for state-update and verified-candidate block-build timings (one/two CPU workers,
11 samples after warmup). This component benchmark excludes admission signature
verification, networking, consensus and durable commit; it is not an AWS latency
measurement. Block cases use 250-byte self-transfers and a four-block candidate pool.

## Snapshots and installation

Snapshots consist of a small `ExecutionSnapshotManifest` and content-addressed
`ExecutionSnapshotPage` objects. Each page commits the next page; accounts are
strictly ascending within and across pages. The manifest binds chain, genesis,
anchor, height, state root, account count and page capacity. Pages contain at
most 1024 accounts and adapt down to the genesis object-byte limit. Export
and download archive writes are capped at 256 KiB of
canonical bytes and 64 pages. Import checks every page ID, range, successor,
total count and the reconstructed root. Reading a stored descriptor validates
its identity, domain and anchor without rebuilding the tree; external import
and installation still reconstruct and verify the complete state.
The protocol descriptor controls snapshot and historical-state retention.

A download acknowledges and drops each bounded response before opening its
next page session. Verified page bytes await one bounded archive batch; the
final batch is committed before the last acknowledgement. Requests retain the
original action, lifecycle, subject and work authorization. An authenticated
peer may hold one source chain for a 60-second idle interval, renewed by an
expected page or retry. Its final page releases the active chain slot;
one last page per peer remains retryable under
the original authorization for the idle interval while a new transfer starts.
Empty snapshots occupy no chain slot. Source pins, content owners, in-progress
stages and the ledger checkpoint catalog protect archive objects from collection.
Expired/interrupted stages can be reclaimed;
only a complete verified state reaches the install authorization gate.
Catalog refresh and page pinning serialize with collection; validation and
publication retain the page-chain lease.

Checkpoint installation streams accounts into an inactive SQLite table. The
final transaction rechecks the expected cursor, swaps account tables, drops the
old account table and commits the checkpoint/catalog/cursor together. Existing
WAL readers retain their old revision. Freed pages can be reused; the database
file does not immediately shrink. Failed installation leaves active accounts
and the cursor unchanged. Installation never synthesizes or persists private
protocol state, actions, inboxes or timers.

## Storage limits

`resources.state_storage` configures `max_cache_nodes` (8192 by default),
`max_database_bytes` (4 GiB for the disposable Default index), and
`max_snapshot_archive_bytes` (128 MiB for the public archive). Each database
requires at least 1 MiB. These are local resource limits, separate from consensus
validation and the per-object transport limit. They bound database pages, not
total filesystem usage: journals, WAL and SQLite temporary work need additional
space, and an abrupt process exit may leave an orphan temporary state-index file.
The durable ledger itself is not pruned by these bounds. Live roots/catalogs can
exhaust available storage; collection never deletes reachable safety/public data
to force progress. Snapshot account counts have no separate admission limit.
