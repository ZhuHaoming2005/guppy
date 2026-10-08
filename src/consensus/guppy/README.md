# Guppy

`consensus-guppy` implements [the checked-in pseudocode](../../../docs/consensus/guppy.md)
and Algorithms 3–4 of *Guppy: Sleepy Consensus with Short Proposal Interval*.
Protocol ID is `7`; the registry exposes `consensus-guppy` and
`verifier-only-guppy`, included in its aggregate features.

`protocol.rs` owns the deterministic state machine. Its explicit time, block
validation and proposal-building inputs make deadline and dependency ordering
testable without a wall clock. `engine.rs` adapts those inputs to the ordinary
GUPPY SEND, TIMER, LOCAL_WORK, SYNC and DELIVERY lanes. The host fences work
completions by action and lifecycle, and the adapter additionally checks the
current request, value, subject and authorization. Failed output admission rolls
back the entire candidate, including its clock and forwarding markers.
Historical collections use the shared candidate containers; the adapter creates
one candidate per admitted event. Slot indexes avoid rescanning old votes and
blocks. GHOST computes weights and the best positive-weight child of each parent
once, propagating non-equivocating support along each shared ancestor edge once
and preserving ID tie order. Confirmation walks only the new suffix after
checking compatibility with the finalized head. Protocol history remains
retained without a chain cap.
SYNC publication and retries use bounded batches, with oldest-due retries
first through a persistent deadline index; missing dependencies remain pending
across batches without a chain cap.
Each attempt keeps its authorization for a full request/response budget of
`2 * delta_ms`, both endpoint clock errors and the clock guard. Rotation occurs
after that final millisecond closes (`2 * delta_ms + 4` ms under the current
timing contract); an unresponsive peer is then replaced by the next member.
Proposals exceeding one payload use `PROPOSAL_PART` transport frames, each
binding its block, complete proposal signature, total vote count and aligned
offset. Frames use the same bounded publication batches as other messages.
The receiver retains only received partitions, tolerates reordering and
duplicates, and verifies the complete proposal signature and evidence before
submitting it to the protocol. Incomplete, invalid or late assemblies cannot
become eligible; their blocks still follow independent block validation.
The same separation applies to complete PROPOSE and READY messages: an invalid
enclosing statement cannot hide an independently authenticated block, and never
contributes proposal eligibility, votes or READY counts. Frame bounds, canonical
encoding and authenticated envelope checks still apply.
Expired assemblies are released after the voting deadline. This is transport
partitioning of the pseudocode's complete proposal, not a change to its vote set.

## Protocol rules

- Slots last `2 * delta_ms`. Every awake member proposes; the largest VRF
  evaluation wins. Equivocation by the winning proposer removes uniqueness.
- Buffer contains externally validated blocks. Only accepted votes add their
  ancestor chains to the fork-choice tree. GHOST-Eph counts distinct senders
  from the requested voting slot and removes all votes by equivocating senders.
- Proposals need both arrival and verification/dependency completion by the
  voting deadline. A late block can still enter Buffer and affect WINNERS.
- `Q = ceil((n + f + 1) / 2)` is independent of the declared sleep bound.
  `n > 2f + s` checks a configured experiment envelope; the paper additionally
  requires the actual awake honest population to exceed the Byzantine population
  at every instant. The implementation cannot observe or prove that assumption.
- Finalization follows the depth rule, current-even-slot certificate rule, and
  odd-slot READY majority rule. READY counts senders in the locally observed set,
  including bottom statements; it does not use Q as its denominator.
- Application height is independent of protocol slot. A signed protocol block
  commits to the application block plus slot, proposer, VRF and protocol parent.
  Finalized application delivery remains a contiguous prefix.

## Cryptography and client acceptance

The existing BLS12-381 identity shares authenticate nested blocks, proposals,
votes and READY statements. Election uses a hash of the unique BLS signature
over a domain-separated `(genesis, protocol, member, slot)` input. Including the
member in the input prevents interpolation from other members' evaluations at
that slot. The proposer cannot vary transactions or signature randomness to
grind this output. This is a concrete unique-signature/hash instantiation of the
paper's abstract VRF, not an RFC 9381 implementation or a new cryptographic proof.
The existing Ed25519 envelope authenticates the sending/forwarding peer.
Transport validation shares one canonical decode for projection and object
references. Each immutable authentication context shares a bounded cache of
successful BLS checks across transport, engine candidates and forwarded copies.
Entries bind the member, domain-separated digest and exact signature bytes;
different genesis/key contexts have separate caches. The budget is 64 entries
per committee member. Eviction only causes re-verification. Failed signatures,
structural predicates and protocol eligibility are never cached or bypassed.

Canonical payload decoding is also shared across forwarding envelopes, with the
same `4 * n` entry and `n * max_protocol_payload_bytes` encoded-byte budget as
Goldfish. Each envelope still checks its signature, domain and slot. Engine
publication reserves six of eight turns for VOTE/READY when ordinary evidence
is also ready; ordinary work keeps two turns and proposal publication gates.
Retries retain their class and alternate with fresh work. Sleeping engines
retain both classes without publishing them.

Inbound messages commit without reserving SEND capacity. Forwarding and retries
share one coalesced continuation timer; validation, building and delivery are
queued independently. Stale continuation callbacks do nothing, and rejected
admission preserves timer ownership. Sleep retains pending publication and
deduplicates suspended native messages while preserving their earliest arrival
time and all distinct statements, including equivocations.

The common peer pipeline skips echoing an identical BLOCK/VOTE back to a peer
that already supplied its authenticated payload in the same session. Proposals,
partitions and READY remain author-only; sidecars are always delivered. Session
knowledge is bounded and resets on reconnect. Quorums and protocol transitions
are unchanged.

The native proof catalog is empty. The depth and READY rules depend on local
timing and participation observations; a subset of signed READY messages cannot
prove the complete denominator to a remote client. Clients therefore use the
repository's `f+1` matching post-finalization receipts. A local Guppy finalization,
a matching receipt set and a transferable native proof remain distinct claims.

## Sleep and timing

In every run mode Guppy sleep suspends one live engine and retains its private
state, pending dependency handlers and received messages. Wake schedules the
next complete odd slot. The host continues to receive and queue protocol input
during sleep; no protocol sends, validations or new deliveries are published by
the sleeping engine. Public application work already issued before sleep can
complete.

At every slot entry and voting deadline, the host closes the ingress prefix
through that boundary before the timed protocol actions.
Registrations cover sidecar work, both mailboxes and backpressure retries; a
queued command retains its registration even if its submitting task is cancelled.
The current millisecond remains open until the next millisecond. The adapter processes
the current input before accepting that prefix, and continuation timers recheck
closure when no other event arrives. Confirmation and fork choice then wait for enabled validations of buffered
blocks, including children enabled by a validated parent. Handlers whose parents
or application inputs are still unavailable remain suspended without blocking
entry. Opt-in, nonterminal validation availability notifications retain the exact
action ticket and authorization while an attempt is executing or fetching.
An unsuccessful attempt then returns an unavailable completion and retires its
host ticket; unavailable input is never an invalid-block verdict. Guppy retains
the dependency in its own deferred queue, alternates fresh work with oldest-due
retries, and publishes at most eight active validations. A retry gets a fresh
authorization, so late completions of the retired attempt cannot change it.
Retained dependencies have no lifetime count cap. Each refetch attempt contacts
peers sequentially, trying each member once before deferral; a new ticket cannot
restart an endless sequence against the same unavailable first peer. Execution
and local parent replay remain part of the barrier. Messages arriving
after the cutoff are held until the timed actions finish. If entry processing
exceeds the slot's voting deadline, or voting processing reaches the next slot,
the adapter retains work and input and retries wake at a future odd slot without
performing the expired actions. The same expiry check applies before starting
a timed handler after a delayed callback. Arrival and validation timestamps are never
backdated when draining a queue.

The API reports `ready: false` between a wake request and completion of the odd
slot entry, including its ingress and validation barrier. Benchmark recovery
timing therefore includes this wait; an `AWAKE` lifecycle alone is insufficient.

The paper does not specify amnesia or crash recovery. Closing the runtime loses
its Guppy state and inbox. Reopening a non-genesis Default ledger is rejected;
it is never silently erased or used to reconstruct votes.

Host ingress carries its arrival timestamp across mailbox/backpressure retries.
Dependency completion is observed in the serialized engine turn. The explicit
protocol API expects arrivals and dependency completions at a deadline to run
before that deadline's handler. The adapter closes a millisecond before running
its voting or continuing-slot handler, scheduling publication at the following
millisecond; wake begins at its boundary and finishes after its ingress prefix
and enabled validations drain. This prevents the first
callback in a deadline millisecond from excluding later callbacks in that same
millisecond. A work completion dispatched later is late. Synchronous engine
verification runs atomically at the turn's observed time; this is a modeling
boundary, not a measurement of cryptographic execution latency.
Runtime clock reads stay outside the engine.
Absolute timers use the existing validated boot clock mapping. Missing timing
reports suspend this same engine; a valid report resumes at a future odd slot.

Complete proposals and their partitions wait until 15 ms after the local slot
boundary before publication, including on wake. This covers two 5 ms endpoint
clock errors and a 5 ms guard, preventing an honest fast sender's proposal from
arriving before a slow receiver's slot begins. An absolute continuation timer
releases queued proposals at that boundary; block processing can proceed earlier.
The protocol's arrival window remains unchanged.

The operational timing contract reserves 30 ms from delta: the 15 ms publication
delay (which also covers closing the slot-entry millisecond), plus two 5 ms
endpoint clock errors and a 5 ms guard for arrival. It splits the remaining
budget between network delay and local processing (rounding the local share up).
The publication wait does not consume that processing budget. Delta must be at
least 45 ms to satisfy the shared timing gate's consistency checks.
These are deployment declarations checked by that
gate. They do not measure cross-node synchronization or establish the paper's
ideal shared-clock assumption. A backwards observed clock fails closed.

If a voting round is missed, paper GHOST-Eph can return genesis because it
prunes subtrees with no votes for that round. The adapter requests that exact
parent even after confirmation. The host retains public block bodies and replays
historical parent state from trusted genesis when its resident execution was
evicted. This builds and validates historical branches without changing the
finalized cursor, ledger rows or application state. A previous-slot vote
can still enter the vote set through the current voting deadline, allowing
later fork choice to return to the finalized branch. No substitute proposal
parent or finalized-head fork-choice lock is introduced. A genuinely conflicting
finalization still fails closed. This preserves the paper's late-vote behavior;
it cannot guarantee progress after arbitrary violations of synchrony or participation.

## Configuration

For example, a four-member `f=1, s=1` configuration uses Q=3. Generate identity
shares using `guppy-node --generate-threshold-keys` command with
`--threshold-members 4 --threshold-quorum 3`; install each share in its matching
node identity. Human genesis selects protocol 7 and these protocol-owned fields:

```json
{
  "delta_ms": "2000",
  "confirmation_depth": "64",
  "schedule_origin_unix_ms": "1",
  "threshold_public_keys": "<hex public commitment from the key setup>"
}
```

All nodes use the same origin, delta and genesis. Their node configurations need
the normal `[absolute_timing]` report and monitor interval, just as other absolute
scheduler protocols do. At delta=2000, the report must declare network/local-path
bounds no larger than 985 ms, clock error no larger than 5 ms, and uncertainty
plus timer resolution no larger than 5 ms. Refresh its observation and expiry.
The protocol-owned `experiment.json` supplies the common demo and performance
scripts with a four-node `f=1, s=1` preset, delta=2000 ms (four-second slots), depth=64, origin=1,
Q=3 identity key setup, and a fresh timing declaration. It declares 100 ms
network/local processing bounds and 5 ms clock error with 1 ms timer resolution.
These are local experiment assumptions, not measured guarantees. Performance committees use
`n=2f+s+1`; a larger `--committee-size` uses its actual n when provisioning Q.

```text
python scripts/demo.py --protocol guppy --prepare-only
python scripts/demo.py --protocol guppy --skip-build --force --launch silent
python scripts/performance_benchmark.py --protocol guppy
```

The demo exposes transactions, receipts, chain graphs and sleep/wake controls.
The benchmark's `--protocol all` includes Guppy.
Guppy's primary `latency_*` measurements run from the proposal slot's nominal
start to the proposing node's authoritative ledger commit, using its immutable
boot clock mapping. They include slot-entry processing, proposal construction
and publication waits. Missing slot timestamps invalidate latency coverage rather than
falling back to SEND dispatch. Blocks whose slot starts before the measurement
window are excluded from latency statistics.
Process tests exercise retained-state sleep with the same processes and live engines.

`max_protocol_payload_bytes` must fit one proposal partition containing one
vote: currently 589 bytes. Genesis validation derives this floor from the Borsh
wire types. A complete proposal carrying one vote per member occupies
`441 + 140 * n` bytes (1001 bytes for four members); larger proposals use as many
bounded frames as needed. Equivocation evidence can contain additional targets
per sender, and all votes are retained. The total proposal and dependency
processing must still fit the declared synchronous timing budget.

## Evidence

The engine uses the shared `consensus_console` channel for PROPOSE, VOTE, READY,
BLOCK and PROPOSAL_PART send/receive lines, with canonical `(view=-, slot=...)`
coordinates. It also reports slot entry, scheduled wake, inbox processing,
completed wake, sleep and local block confirmation with its rule. These lines
are emitted only after engine output admission; a bounded display cache suppresses
duplicate received frames and sends to the same peer. A received frame does not imply
proposal eligibility, and a sending line records an admitted SEND action rather
than transport acknowledgement. Local confirmation is separate from the existing
`ledger_console` finalization output and client receipt acceptance. Debug enables
both channels by default; other logging modes retain the common node policy.
The node uses separate `tracing-appender` workers with 1024-entry lossy queues.
Queue capacity bounds record count, not bytes; dropped-record counts are not
reported. Shutdown draining is best effort. See the
[logging guide](../../apps/logging/README.md) for filters and writer lifetimes.

`tests/protocol.rs` covers all three finalization paths, participation below Q,
quorum rounding, VRF/domain binding, equivocation, duplicate statements,
deadline/readiness boundaries, missing ancestry, queued sleep traffic and
transactional output admission. Adapter regressions cover complete equivocation
evidence across bounded frames, reordered/duplicate/incomplete/forged partitions,
deadline assembly, rollback and full declared timing budgets. Slot-entry and
voting regressions also cover queued READY denominators, enabled validation,
post-cutoff arrivals, and deferring an over-budget turn to a later odd slot.
The node's `multi_node_api` Guppy process test
uses Debug mode, real authenticated peers and public application SYNC. It checks
two-member `f=0,s=1` and four-member `f=1,s=1` clusters with `delta_ms=1500`
and a 589-byte payload
limit that forces multipart proposals, ordinary signed transfers,
sleep/wake catch-up, readiness only after odd-slot entry, rejection of wake with
an invalid timing report, consensus-console messages and lifecycle output, and client
receipt acceptance. The single awake member in
the first cluster progresses below Q through the depth rule.
An additional four-member Debug case uses delta=500 ms and depth=64,
leaves all console pipes unread, verifies two signed transfers with matching
receipts while output is blocked, then resumes readers and verifies a third.
Logging unit tests check independent filters and append-only file output. An adapter
regression builds on genesis after a missing post-finalization even round,
accepts late votes and a peer proposal, resumes voting/building, and preserves
failure on conflicting finalization. Codec regressions compare fused validation
with the generic path; cache tests cover exact bindings, eviction and invalid inputs.
Neither test suite proves arbitrary network schedules, crash consistency,
production readiness or the paper's probabilistic security theorem.
