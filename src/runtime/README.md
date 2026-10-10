# Runtime ownership

The registry supplies codecs and factories under the
[protocol-independent host ABI](../consensus/README.md#host-abi).

## Scheduling and ownership

The coordinator owns admission, speculative state and the finalized cursor.
Proposal, validation and delivery capture immutable inputs asynchronously,
compute on CPU workers, then check generation and authorization on completion.
These workers also run Default state-index reads and writes; they never wait
on coordinator or ledger queues. Snapshot/SYNC materialization uses bounded
blocking work. SYNC completions register their logical delivery time before
entering the host mailbox and retain that registration across capacity retries
and caller cancellation. Timed engines cannot close an input prefix while a
registered result still awaits dispatch. Other completion kinds keep their
existing scheduling semantics.

Admission has two bounded preparation slots using the existing ingress verification
pool. Its installation queue is separate from consensus work; eight priority
commands yield to a waiting admission command. Finalized-ID queries wait
asynchronously, and sender nonces are read in a deduplicated batch before the
owner rechecks the captured cursor. Delivery proof preparation overlaps the
preceding commit through a one-slot queue; there remains one ordered committer.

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
Sidecar preparation runs outside peer protocol dispatch, with four bounded jobs.
Identical bytes share work within a generation/block ID; different bytes use separate
slots until validated. Each job retains its ingress registration until completion;
validation joins pending jobs for the block before checking content availability.
Up to eight prepared blocks avoid repeated decoding and signature preparation;
execution still checks the captured parent and resulting state root.
Both optional caches share a byte budget derived from the genesis content bounds.

After authentication and decoding, concurrent identical relay payloads share
one admission attempt. Successful admissions suppress later copies with the same
bytes and consensus position; earlier receipts, sidecars and directed messages
bypass suppression. The cache retains at most `8n` payloads and
`n * max_protocol_payload_bytes` bytes; failed admissions remain retryable.
Debug reports `protocol_ingress_duplicates` by kind/slot with cumulative
received, suppressed and logical byte counts at powers of two. Sum only
`complete=true` segments, emitted on slot/capacity eviction or teardown.
Performance allocates no counter entries.

TLS writers run independently of the reader's codec work. Large protocol bodies
and transaction results use the data/SYNC lane; small protocol/control messages
retain their reserved lane. Bodies above 16 KiB and exact repeated non-priority
protocol payloads of at least 1 KiB use `SessionFrame.fragment` (tag 14),
interleaving chunks of at most `min(16 KiB, max_sync_chunk_bytes)` on the same
mTLS stream. Each chunk has the exact next session sequence. Reassembly retains
at most one body per lane, each bounded by the configured frame limit; offsets,
total length, lane identity and final semantic validation are checked. Nested
fragments are rejected. Writers retain one deadline for the entire fragmented
message and complete its lane-specific receipt only after its final chunk flush.
All peers must use this wire contract. Protocol payloads and canonical consensus
objects retain their encodings; no fallback transport parser is provided.

Each session direction and lane retains up to 256 preceding bodies: full content
for large fragmented bodies, and payload bytes for ordinary protocol bodies of
at most 16 KiB with payloads of at least 1 KiB. Small repeats copy the exact retained
payload and send the current envelope literally; cold small messages stay ordinary
frames without FrameContent encoding or the large byte index. A bounded sparse
lookup uses length/prefix/suffix candidates and checks every payload byte before
reuse; the receiver owns a bounded payload copy rather than larger wire buffers.
Each dictionary retains at most `min(2 * max_frame_bytes, 16 MiB)`; reconnect
clears it. Delta output is bounded by
the frame limit, reconstructed exactly, and subjected to ordinary canonical,
membership, hash and signature checks. The bounded index adds only each newly
retained body; references to evicted dictionary IDs cannot produce COPY commands.
Sampling skips the full delta scan when cold bodies have no matching retained
data. Only the selected lane prepares its body; protocol forwarding is unchanged.

Large broadcasts share a compressed recipe when recipients retain the same
canonical body allocations. Each recipient remaps COPY IDs to its own live
dictionary; divergent histories and reconnects run ordinary encoding. Recipes
retain only weak history references and cannot extend dictionary lifetimes.

Broadcast recipients share canonical core/payload allocations, one asynchronous
sidecar lookup and lazily encoded Ed25519 FrameContent. Pairwise authenticated
bodies retain per-recipient encoding. Writers combine already-ready frames
in batches of at most 16 frames (stopping at 64 KiB), without a batching timer.
After a priority frame they collect only small ready priority frames with existing
byte credit; exact write receipts complete only after flush.
Codec metadata reserves SEND capacity and independent FIFO write
turns for Guppy VOTE/READY and Goldfish VOTE; consensus coordinates are unchanged.
When a codec declares a payload relayable, the peer pipeline omits an exact
echo to a peer that already supplied its authenticated payload in that session.
A per-session FIFO retains at most four times the resident SEND bound in hashes,
is cleared on reconnect, and never suppresses a send carrying a sidecar. Skipped
echoes retire their own SEND and FIFO reservation without fabricating a wire ACK.
For tasks without sidecars or content attachments, current live registration
knowledge is checked before resident admission, reservation and worker creation;
these early hits bypass full resident queues and blocked SEND classes, completing
the same action without allocating FIFO/ACK capacity. Unknown payloads that cannot
enter the bounded queue return retryable feedback to the retained engine outbox.
Sender, auth-kind and message-ID checks still precede completion.
Guppy and Goldfish publish protocol evidence without eagerly attaching application
blocks. Validation first reuses locally built candidates and cached public data.
Missing application blocks use verified SYNC; concurrent validations of the same
block share one generation-bound fetch lock and reuse prepared content. Cancellation
releases that lock, and bounded caches may evict only optional data. Content leases,
parent checks and full block execution remain mandatory.
Execution has a separate generation/block lock: concurrent validators recheck the
installed result after waiting and reuse its execution. Each action retains its
own authorization and completion; network fetches cannot hold this execution lock.

Global SEND pressure retains the exact action until capacity becomes available;
worker completion continues while admission waits. Each peer's resident bound
includes waiting and active SENDs. Peer saturation returns correlated retryable
feedback so a disconnected peer cannot consume other peers' resident shares.
A round-robin ready-peer index skips capacity-blocked peers; per-class FIFO heads
avoid scanning queued data to find control work. Local sends retain combined FIFO order.
Control headroom uses at most
one quarter of each peer's resident/active slots. Guppy and Goldfish retain sends
rejected locally or remotely and retry with bounded exponential backoff, preserving message
identity and the live engine through sleep.

Established-session authentication, codec work and large outbound preparation
run on blocking workers behind one node-wide CPU budget, limited by
`resources.runtime_workers` (or available CPUs). When the budget exceeds one,
bulky decoding, candidate decoding and encoding leave one slot for frames of at
most 16 KiB. A one-worker budget remains supported without a reserved slot.
Each session awaits one frame at a time; running jobs retain their permits even
when a session is cancelled. A complete protocol frame (or final fragment) reserves
its host arrival timestamp before waiting for CPU. That exact host/generation
reservation survives dispatch and sidecar preparation; rejected or cancelled
inputs release it. Consensus engines, timers and TLS I/O stay on Tokio.
Writer batches never prepare another large body inline. Each receiver owns at
most one background preparation, so later priority frames can pass while it
waits for CPU or encodes; its lane remains blocked until its dictionary returns.
Protocol lanes use the complete protobuf body size, including core,
authentication tag and sidecar metadata, for the 16 KiB boundary.
Cancelling a receive preserves preparation; dropping the receiver aborts queued
work, and graceful shutdown drains completed preparation in lane order.
Incomplete fragments of at most 16 KiB validate framing and append inline, avoiding
a semaphore wait and blocking-worker handoff for every chunk. The final fragment
still performs full decoding and authentication on the bounded worker path.

Debug diagnostics report cumulative protocol SEND action attempts, logical
payload/body bytes, omitted echo counts/bytes, local capacity waits and remote admission retries once per second. These are
pre-framing counters, not NIC byte measurements or reconnect retransmission counts.
Goldfish reports per-slot support, confirmation heads, ancestry rejection reasons and
missed phase deadlines without changing fork choice. Default and Performance
omit these counters, stage clock reads and the periodic SEND report timer.

`resources.network` accepts `gossip_window` (default 4), `gossip_batch_bytes`
(131072), and `gossip_flush_micros` (1000; zero flushes immediately). Window size
is capped at the shared transport receive window (4), the outbound queue and
pending item bounds. The receiver buffers a full window while admission is busy.
Batch targets are capped
by genesis/pending byte limits and still admit any single legal transaction.
Each batch owns its write receipt and ACK deadline; out-of-order results release
only matching batches, and session replacement retries only that session's flights.
Per-peer delivery knowledge remains with each resident transaction until pool
retirement. Overflow rescans select only requested, undelivered transactions;
enqueue batches obey both item and byte limits. Identical ordered transaction
allocations share one validated batch encoding and lazy FrameContent. A bounded
weak index references the shared encoding and ordered transaction identities,
retaining no extra transaction payloads. Any remaining peer keeps the encoding
reusable; each peer keeps its own sequence, ACK state and completion. Encoding
starts only after outbound admission succeeds.
Tune the window from bandwidth-delay product and observed admission pressure;
larger queues do not increase the admission worker's capacity.

Action spool queues break a dependency cycle: a host turn may need every
broadcast slot before publishing, while worker completion needs another host
turn. Host reference guards, live work and content ownership bound reclamation
and speculative execution. Lane dequeues, published host turns and released
attachment leases wake backpressure retries without reserving completion headroom.
A 100-millisecond fallback covers raw lane consumers and engine-private pressure;
rolling back a failed reservation does not wake its own retry.

Default uses a binary Merkle Patricia tree with content-addressed SQLite nodes and
a decoded-node LRU; Debug/Performance keep the tree in memory. Roots and account
iterators pin reachable nodes against collection. The index is disposable public
data, separate from engine restart projections; failed writes leave earlier
roots readable. Admission rechecks the finalized cursor after reading an immutable
version outside the coordinator.
Admission queries finalized transaction IDs after capturing this version, then
rechecks the cursor before installation. State-index misses pin their nodes and
release the database/cache lock before hashing and decoding them.
Committed nodes populate the bounded decoded cache directly, with descriptor-only
children so cached branches cannot retain whole resident trees. SQLite reuses read
and insert statements, inserts at most 128 nodes per statement, and has an 8 MiB
page-cache target for this disposable index. Duplicate nodes do not increase the
collection byte charge; the whole snapshot still commits in one transaction.
Repeated node commitments reuse their cached allocations rather than rebuilding
descriptor children or refreshing write-only entries in the read LRU.
An already persisted version skips write-cache scanning and loads evicted nodes
on demand; its root lease still protects the complete version during collection.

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

Proposal construction and block validation split large state updates
into disjoint Patricia subtrees on the existing consensus execution pool. Jobs
share sorted input and retain their immutable parent; their number is capped at
twice the worker count, with batches below 512 in-memory or 1024 backed updates
remaining serial. Results are bound to one plan and merged in address order before
producing a snapshot.
Backed plans resolve only their partition frontier and persist once after computation.
Coordinator generation, authorization and parent checks still govern installation.

Admission incrementally maintains persistent transaction and sender/nonce indexes.
Proposal capture shares both snapshots without walking the resident pool. The
execution worker reads its own parent's accounts and seeks each sender's current
nonce, refreshing affected senders as execution advances. It does not copy retained
transaction bodies or rebuild a full-pool lookup table. Future and consumed nonce
entries remain available to other parents. Admission item/byte limits bound the
snapshots; capability, lifetime, block-byte and parent checks still apply. Exhausted
candidates wait for admission/finalization progress instead of rescanning windows.
Batch account reads traverse shared Patricia prefixes once. Proposals capture sender
accounts into contiguous slots and batch new recipients only from each selected wave.
Validation captures all accessed accounts into the same slots for its own parent;
workers read immutable waves and account deltas update these slots between waves.
Ready-candidate checks reuse the sender value captured for their current nonce.
Conflict indexes use hash lookups; input order determines waves and transaction
order, independent of hash-table iteration order.
Transfer deltas and result hashing use fixed-capacity stack storage. Canonical
block preparation retains the original shared bytes and borrows transaction ranges
for cache lookup; misses still undergo full validation and signature verification.
Independent transfer waves of at most 256 transactions execute inline;
larger waves use the existing bounded pool and retain deterministic result order.

Run `cargo run --release -p execution --example state_commitment_bench --locked --offline`
for state-update and verified-candidate block-build timings (one/two CPU workers,
11 samples after warmup). This component benchmark excludes admission signature
verification, networking, consensus and durable commit; it is not an AWS latency
measurement. Block cases use 250-byte self-transfers and a four-block candidate pool.
`cargo run --release -p execution --example proposal_cost --locked --offline -- 1000 5000`
measures the indexed proposal path and prepared validation. Index maintenance is
reported separately, outside the proposal timer; the example also supports ring
transfers and disposable SQLite state backing through its documented environment variables.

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

`resources.state_storage` configures `max_cache_nodes` (32768 by default),
`max_database_bytes` (4 GiB for the disposable Default index), and
`max_snapshot_archive_bytes` (128 MiB for the public archive). Each database
requires at least 1 MiB. These are local resource limits, separate from consensus
validation and the per-object transport limit. They bound database pages, not
total filesystem usage: journals, WAL and SQLite temporary work need additional
space, and an abrupt process exit may leave an orphan temporary state-index file.
The durable ledger itself is not pruned by these bounds. Live roots/catalogs can
exhaust available storage; collection never deletes reachable safety/public data
to force progress. Snapshot account counts have no separate admission limit.
