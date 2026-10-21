# Guppy

`consensus-guppy` implements [the normative pseudocode](../../../docs/consensus/guppy.md)
and Algorithms 3–4 of *Guppy: Sleepy Consensus with Short Proposal Interval*.
Protocol ID is `7`; registry features are `consensus-guppy` and `verifier-only-guppy`.
[Protocol integration](../README.md) and [runtime ownership](../../runtime/README.md)
describe the shared contracts.

## Protocol rules

- Slots last `2 * delta_ms`. Every awake member proposes; the largest VRF
  evaluation wins. Equivocation by the winning proposer removes uniqueness.
- Buffer contains externally validated blocks. Accepted votes add their ancestor
  chains to the fork-choice tree. GHOST-Eph counts distinct voters for the requested
  slot and removes all support from equivocators; ties retain block-ID order.
- Proposal arrival and verification/dependency completion must meet the voting
  deadline. A late block can still enter Buffer and affect WINNERS.
- `Q = ceil((n + f + 1) / 2)` is independent of the sleep bound. Configuration checks
  `n > 2f + s`; the paper also requires an actual awake honest majority, which the
  implementation cannot observe or prove.
- Finalization uses the depth, current-even-slot certificate and odd-slot READY
  rules. READY's denominator is the locally observed sender set, including bottom
  statements. Application height and protocol slot are distinct; delivery is a
  contiguous prefix.

`protocol.rs` owns the deterministic state machine; `engine.rs` adapts it to host
actions. Failed admission rolls back the whole candidate, including clock and
forwarding markers. Historical blocks and dependencies have no chain-length cap.
New pending inputs use a `32n` admission threshold per signing member across
suspended receptions and sleep queues. Full quotas backpressure new inputs before state
mutation; duplicates, ready vote targets and blocks resolving accepted dependencies
can still progress. Dependency ancestors can arrive during timed turns or sleep.
Protocol fetches retain ownership from active receptions and queues beyond a timed
cutoff. Unneeded fetches retire their retries and authorizations even without a
response; unneeded SYNC results never enter the pending queue. Already accepted
sleep traffic is retained when waking.
Slot indexes and shared candidate containers avoid full-history copies; GHOST
propagates support along shared ancestry once and confirmation emits the new suffix.

## Cryptography and client acceptance

BLS12-381 identity shares authenticate blocks, proposals, votes and READY.
Election hashes a unique BLS signature over `(genesis, protocol, member, slot)`;
member binding prevents interpolation from other members' evaluations. This
instantiates the paper's abstract VRF, without an RFC 9381 or new proof claim.
Ed25519 envelopes authenticate sending/forwarding peers.

Successful BLS checks are cached by member, digest and exact signature in an
immutable genesis/key context, with `64n` entries. Canonical decoding retains at
most `4n` entries and `n * max_protocol_payload_bytes` encoded bytes. Eviction causes
re-verification; every envelope still checks signature, domain and slot. Structural
validation and mutable eligibility are never replaced by cached checks.

`PROPOSAL_PART` frames bind the block, complete proposal signature, total vote count
and aligned offset. Reordered or duplicate partitions become eligible only after
complete signature/evidence validation before the deadline. Invalid PROPOSE/READY
statements cannot contribute eligibility or counts, but independently authenticated
blocks still follow their own validation path. Each signing proposer owns at most
one unfinished commitment and one frame with unresolved vote targets. Further frames
receive backpressure until those targets validate; duplicates preserve the earliest
receipt. The unresolved frame budget is at most `n * max_protocol_payload_bytes`.
Verified ranges can grow with valid evidence without a total evidence-length cap.
Repeated evidence across offsets is rejected before storage. A complete signed
proposal follows normal dependency validation, including the final frame's targets.
Expired assemblies release their dependency ownership and unused fetches.
The minimum payload capacity is 589 bytes; a proposal with one vote per member
uses `441 + 140 * n` bytes. Partitioning never truncates equivocation evidence.

Ingress commits without reserving SEND capacity. Forwarding/retries share one
continuation timer; validation, building and delivery proceed independently.
Publication gives VOTE/READY six of eight turns when ordinary work is also ready;
retries retain their class. BLOCK/VOTE permit relay echo suppression; PROPOSE,
partitions and READY remain author-only. Sidecars are always delivered.

Guppy exports no native finality proof: READY subsets cannot establish the
complete local denominator remotely. Client acceptance requires `f+1` matching
post-finalization receipts, distinct from local confirmation.

## Sleep and timing

Every mode retains the live engine, pending work and sleep traffic. Sleep publishes
no new protocol sends, validations or deliveries; previously issued public work
may complete. Wake enters the next complete odd slot. `ready` remains false until
entry, its closed ingress prefix and enabled validations finish.

At slot entry and voting deadlines, the adapter drains registered input and enabled
validations through the cutoff. The current millisecond closes in the next
millisecond; later arrivals wait until timed actions finish. Missing dependencies
remain suspended. Unavailable validation is distinct from invalid input: at most
eight validations run concurrently, retries receive fresh authorizations, and each
refetch tries committee peers sequentially before deferral. SYNC uses bounded,
oldest-due batches; peer rotation waits for the full request/response timing budget.
Late completions cannot mutate replacement attempts. Arrival/validation times are
never backdated; synchronous verification is modeled atomically at observed time.

Expired entry/voting work is retained for a future odd-slot wake. Missing timing
reports suspend the same engine; backwards observed clocks fail closed. Proposals
wait 15 ms after the slot boundary before publication. The operational contract
reserves 30 ms from delta for publication and clock allowances, splits the remainder
between network/local processing, and requires delta >= 45 ms. Reports declare
bounds; they do not measure synchronization or cryptographic execution latency.

A missed voting round can make GHOST-Eph choose genesis. The host replays public
historical parent state from trusted genesis without changing finalized ledger data.
Late votes can restore fork choice to the finalized branch; conflicting finalization
still fails closed. Progress is not guaranteed outside synchrony/participation assumptions.
Process restart loses private engine state; reopening a non-genesis Default ledger
is rejected rather than erasing it or reconstructing votes.

## Configuration

For four members with `f=1, s=1`, Q=3. Provision identity shares with
`guppy-node --generate-threshold-keys --threshold-members 4 --threshold-quorum 3`.
Human genesis selects protocol 7 and these fields:

```json
{
  "delta_ms": "2000",
  "confirmation_depth": "64",
  "schedule_origin_unix_ms": "1",
  "threshold_public_keys": "<hex public commitment from the key setup>"
}
```

All nodes share genesis, delta and origin, and require `[absolute_timing]` reports
with refreshed observation/expiry. At delta=2000, network/local-path bounds must be
at most 985 ms, clock error at most 5 ms, and uncertainty plus timer resolution at
most 5 ms. [The preset](experiment.json) declares 100 ms network/local bounds,
5 ms clock error and 1 ms resolution. Its committee formula is `n=2f+s+1`; larger
committees provision Q from actual n. These are experiment assumptions.

Use the [local experiment commands](../../../README.md#local-experiments) with
`--protocol guppy`. Benchmark latency runs from nominal proposal slot start to the
proposing node's authoritative ledger commit, including entry, build and publication
waits. Missing slot timestamps invalidate coverage; slots starting before the
measurement window are excluded from latency statistics.

## Evidence

[Protocol tests](tests/protocol.rs) and [adapter regressions](src/tests/) cover
finalization rules, quorum rounding, VRF/domain binding, equivocation, deadlines,
missing ancestry, transactional admission, multipart proposals and retained sleep.
[Debug process tests](../../apps/bin/node/tests/multi_node_api.rs) exercise signed
transfers, real peer SYNC, 589-byte multipart payloads, wake readiness and matching
receipts, including progress with unread console pipes.

Admitted `consensus_console` events record actions and local confirmation; SEND
lines do not establish transport acknowledgement or client acceptance. See
[logging](../../apps/logging/README.md) for filters and loss limits. Tests provide
executable evidence, not arbitrary-schedule coverage, crash consistency or a proof.
