# Runtime ownership

The runtime consumes codecs and factories through the
[protocol-independent host ABI](../consensus/README.md#host-abi).
[Run modes](../../README.md#run-modes) define storage and diagnostic policy.

| Package | Owns |
|---|---|
| `state-tree` | Immutable state versions, Patricia nodes and collection leases |
| `execution` | Deterministic proposal construction and block validation |
| `store` | Ordered finalized batches and public objects |
| `dataplane` | Admission, speculative state, ledger and peer pipelines |
| `runtime-host` | Action lanes, timers, lifecycle and work authorization |
| `node-api` | Batch-first HTTP contract |
| `runtime-transport` | Authenticated sessions, framing and SYNC |

## Scheduling and ownership

The coordinator owns admission, speculative state and the finalized cursor.
Proposal, validation and delivery capture immutable inputs, compute on CPU workers,
then recheck generation, authorization and parent/cursor before installation.
Workers never wait on coordinator or ledger queues. Admission has two preparation
slots and a separate installation queue; eight priority commands yield to waiting
admission. One delivery-proof preparation may overlap commit, with one ordered
committer. Accepted finalizations finish through storage/coordinator completion
even when their caller cancels.

Execution pools use fixed-width Rayon workers with a shared queue bounded to four
tasks per worker; external batches may overlap and nested batches run inline.
Each batch finishes before ordered results return, and releasing the last pool
reference joins its worker threads. Verification caches share one FIFO entry/byte
budget behind a read-write lock; state-node caching uses `hashlink` LRU eviction.
These optional caches still check canonical bytes/descriptors and retain collection leases.

A complete protocol frame or final fragment registers its host/generation arrival
before CPU work. Sidecar preparation and mailbox retries retain this registration;
rejected/cancelled inputs release it. SYNC results likewise register logical
delivery time before mailbox entry and retain it across retries/caller cancellation.
Timed engines cannot close an ingress prefix ahead of registered pending dispatch.

Action spools break the cycle between broadcast admission and worker completion.
Host references, live work and content leases bound reclamation/speculation.
Lane dequeues, admitted host turns and released leases wake capacity retries;
a 100 ms fallback covers raw lane consumers and engine-private pressure.
Rolling back a reservation does not wake its own retry.

Authentication, codec work and large outbound preparation share a node-wide CPU
budget from `resources.runtime_workers` or available CPUs. With multiple workers,
bulky jobs leave one slot for frames up to 16 KiB; one-worker budgets are supported.
Each session awaits one frame at a time and running jobs retain permits through
cancellation. Engines, timers and TLS I/O stay on Tokio. A receiver owns at most
one background outbound preparation, allowing priority traffic to pass; receive
cancellation preserves it, receiver drop aborts queued work, and graceful shutdown
drains completed preparation in lane order.

Guppy and Goldfish retain their live engine and inbox through sleep in every mode.
The runtime rejects private restart projections and execution-snapshot requests;
it provides no private crash recovery or durable action replay.

## Ledger and execution

SQLite has one writer. Default adds a bounded query-only WAL read lane; each logical
query uses one read transaction. Debug/Performance use one process-local connection
with fair priority/read scheduling. Async callers use oneshots and large responses
keep their byte reservation until dropped.

Finalization commits verified public protocol objects and the contiguous ledger
batch atomically. Records retain decision evidence/finality bundles; earlier public
attachments are stored separately. Receipts reuse validated block evidence but
still read the current ledger projection and sign each response.

Four bounded sidecar jobs share identical bytes by generation/block ID; different
bytes remain separate until validated. Jobs retain ingress registrations and
validation joins pending preparation. Up to eight prepared blocks avoid repeated
decoding/signature preparation within a genesis-derived byte budget. Parent and
resulting state-root checks remain mandatory.

Missing application content uses verified SYNC. Generation/block fetch locks share
downloads; separate execution locks share installed results after waiting.
Network fetches cannot hold execution locks. Each action retains its own authorization
and completion; cancellation releases fetch ownership. Cache eviction removes only
optional data, while content leases and full execution checks remain required.

Admission maintains persistent transaction and sender/nonce indexes. Proposal
capture shares snapshots; workers select against their own parent's nonce without
copying the resident pool. Future/consumed entries remain available to other parents.
Admission limits bound snapshots, and cursor/capability/lifetime/block-byte checks
govern installation. Exhausted candidates wait for admission/finalization progress.
Admission rejects transactions expired at the finalized height or whose remaining
lifetime for the next block exceeds the genesis horizon.

Account batches traverse shared Patricia prefixes. Proposal/validation waves use
immutable account slots, updated between waves; input order determines conflicts
and transaction order independently of hash iteration. Waves up to 256 transfers
run inline; larger waves use the bounded execution pool with deterministic ordering.
Large state updates partition disjoint subtrees, capped at twice the worker count;
batches below 512 in-memory or 1024 backed updates remain serial. Results merge in
address order under one plan and persist once.

## Protocol messages and backpressure

After authentication/decoding, identical relay payloads share one admission attempt.
Successful admission suppresses later copies at the same consensus position;
earlier receipts, sidecars and directed traffic bypass suppression. Failed admission
remains retryable. The cache holds at most `8n` payloads and
`n * max_protocol_payload_bytes` bytes.

Relayable payloads also omit exact echoes to the supplying peer in that session.
A FIFO holds at most four times the resident SEND bound in hashes and clears on
reconnect; sidecars are never suppressed. Skipped sends retire their reservations
without fabricating wire ACKs. Sender/auth-kind/message-ID checks precede completion.

Global SEND pressure retains the exact action while workers continue completing.
Per-peer limits include waiting and active sends; saturation returns correlated
retry feedback without consuming other peers' shares. Ready-peer scheduling skips
blocked peers, preserves per-class FIFO and local combined order, and reserves at
most one quarter of resident/active slots for control traffic. Protocols retry with
bounded exponential backoff, preserving message identity and sleep-retained outboxes.

Transaction gossip config is `resources.network`: `gossip_window=4`,
`gossip_batch_bytes=131072`, `gossip_flush_micros=1000` (zero flushes immediately).
The window is capped by the receive window (4), outbound and pending limits.
Batches obey item/byte bounds while permitting every single legal transaction.
Each owns its receipt/ACK deadline; out-of-order results release only matching
flights and session replacement retries only that session. Shared weak encoding
indexes retain no extra transaction bodies; each peer keeps its own ACK state.
Tune from bandwidth-delay product and admission pressure; queues do not increase
worker capacity.

## Transport framing

TLS writers run independently of reader codec work. Lane selection uses the complete
protobuf body, including core, authentication and sidecar metadata, at the 16 KiB
boundary. Large protocol bodies and transaction results use data/SYNC lanes;
small protocol/control messages retain reserved lanes.

Bodies above 16 KiB and repeated non-priority payloads of at least 1 KiB use
`SessionFrame.fragment` (tag 14), with chunks up to
`min(16 KiB, max_sync_chunk_bytes)`. Each chunk advances the exact session sequence.
One bounded body per lane may be reassembled; offsets, length, lane and final
semantics are checked, nested fragments rejected. One deadline covers the complete
message; receipts complete after final flush. Small incomplete fragments append
inline; final fragments undergo full worker decoding/authentication.

Each direction/lane retains up to 256 bodies within
`min(2 * max_frame_bytes, 16 MiB)`. Large fragments retain full content; ordinary
bodies up to 16 KiB retain payloads of at least 1 KiB. Small repeats reuse exact
payload bytes with a literal current envelope. Only protocol frames build substring
indexes; transaction batches, SYNC and control bodies use literal fragmentation.
Literal bodies still advance history IDs for mixed-lane decoding. Reconnect clears dictionaries.
Delta reconstruction is frame-bounded and still checks canonical encoding,
membership, hashes and signatures; evicted IDs cannot be referenced.

Broadcasts share canonical allocations, sidecar lookup and lazy Ed25519 encoding.
Compressed recipes use weak history references and remap COPY IDs per recipient;
divergent histories encode normally. Protocol messages require Ed25519; pairwise
HMAC and authenticated-channel discriminators are retained and explicitly rejected.
Writers batch ready frames up to 16 frames/64 KiB without a batching timer; after
priority traffic they collect only small priority frames with existing byte credit.
Receipts complete after flush. All peers must use this wire contract.

## State commitments and storage limits

Default uses content-addressed SQLite Patricia nodes with a decoded-node LRU;
Debug/Performance keep the tree in memory. Roots/iterators pin reachable nodes.
The disposable index is separate from the durable ledger;
failed writes preserve earlier roots. Cache misses release locks before hashing/
decoding, and cached branches retain descriptor-only children. Committed nodes
populate bounded caches; duplicate nodes do not increase collection charges.
Committed block bodies leave the resident history after ledger acknowledgement.
Their ancestry metadata remains available; cold historical parent replay reads
one ledger block at a time and repeats content, linkage and state-root validation.
A snapshot persists in one transaction, with inserts of at most 128 nodes and an
8 MiB SQLite page-cache target.

SHA-256 commitments use `crypto::domain_hash`:

| Node | Commitment |
|---|---|
| Empty | `H("state/empty", [])` |
| Account | `H("state/account-leaf", Borsh(address, balance, next_nonce))` |
| Branch | `H("state/branch", Borsh(depth: u16, prefix: Address32, left: Hash32, right: Hash32))` |

Addresses use most-significant-bit order. Branch depth is the first differing
bit (0..255); prefix keeps preceding bits and zeros the rest. Both children are
nonempty, deeper, and on their respective zero/one sides. Leaves commit full
addresses; explicit zero accounts differ from absence. Roots omit unary empty-path
expansion. Full rebuilds hash N leaves and N-1 branches; incremental updates reuse
unaffected nodes. `crypto::state_root` independently checks runtime updates.
Genesis and blocks must match this commitment. Preserve existing ledgers
and use fresh genesis/directories for new experiments; no conversion or replacement
is performed.

`resources.state_storage` defaults to `max_cache_nodes=32768`,
`max_database_bytes=4 GiB` for the disposable index. Databases require at least
1 MiB. Limits bound pages, excluding WAL/journals/temporary files and total filesystem
usage. Live roots may exhaust storage; collection never removes reachable
data to force progress and never prunes the durable ledger.

## Unsupported snapshot requests

The ABI retains snapshot discriminators and validation, but neither registered
protocol uses execution snapshots. The host rejects snapshot work before candidate
commit or action publication; it does not schedule snapshot completions. The runtime
rejects export, installation, snapshot content and snapshot SYNC requests. Transport
rejects snapshot manifests and pages before reserving reassembly bytes.
Historical public blocks use verified
block SYNC and replay. Existing ledger/checkpoint rows are preserved; private
restart projections are rejected at startup without modifying their data.

## Diagnostics and component benchmarks

Debug reports SEND attempts, logical bytes, omitted echoes, local waits and remote
retries once per second. These are pre-framing counters, not NIC/retransmission
measurements. Ingress duplicate counts are cumulative per kind/slot; sum only
`complete=true` segments from eviction/teardown. Default/Performance omit these
counters and the report timer. See [logging](../apps/logging/README.md).

```text
cargo run --release -p execution --example state_commitment_bench --locked --offline
cargo run --release -p execution --example proposal_cost --locked --offline -- 1000 5000
```

The first measures state updates and verified-candidate block builds with one/two
workers and 11 post-warmup samples. The second separates index maintenance from
proposal/prepared-validation time and supports ring transfers/SQLite backing through
its documented environment variables. Component timings exclude networking,
consensus and durable commit; they do not establish AWS or end-to-end performance.
