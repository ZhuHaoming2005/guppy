# Goldfish

`consensus-goldfish` implements the optimistic fast confirmation variant in
[the normative pseudocode](../../../docs/consensus/goldfish.md) and
[FC 2024 Algorithms 1–4](https://fc24.ifca.ai/preproceedings/7.pdf), with the vote
projection/equivocation rules of [§5 and Appendix E](https://arxiv.org/html/2209.03255v4).
Protocol ID is `8`; registry features are `consensus-goldfish` and
`verifier-only-goldfish`. Shared contracts are in the [integration](../README.md)
and [runtime](../../runtime/README.md) guides.

## Protocol rules

Slots last `4 * delta_ms`:

| Offset | Action |
|---|---|
| 0 | Winning proposers select a parent from T merged with Buffer and propose with previous-slot signed votes |
| delta | Merge the minimum-VRF proposal; eligible voters vote using previous-slot support |
| 2 delta | Merge Buffer and advance the fast head at `ceil(n * (3/4 + epsilon/2) * p_v)` distinct subtree supporters |
| 3 delta | Merge Buffer and confirm the longer compatible prefix of the fast and slot-depth heads |

Voters with distinct targets contribute zero to every subtree, including fast
confirmation. Zero-weight children remain eligible under GHOST. Generated views
contain previous-slot votes with at most two targets per voter; Confirm(q) removes
votes older than q. Historical blocks remain available without a chain cap.
This is the paper's view projection, without a claim of identical adversarial
internal state to a full-history implementation.

Confirmation never rolls back. An incompatible ADVANCE ends its handler, preserving
heads and future timers; non-contiguous application delivery fails closed.
Application height is independent of protocol slot.

## Validation and proposal transport

`protocol.rs` owns the state machine and `engine.rs` adapts it to host actions.
Blocks require application validation against their parent. Future pieces and
missing dependencies wait; unavailable input is distinct from invalid input.
New waiting votes share a `32n` admission threshold per signing member across
active receptions and sleep queues. Duplicates and immediately processable votes
can progress at capacity, and waking preserves accepted traffic. Vote slots must
map to representable schedule boundaries.
Bounded validations and SYNC retries use correlated tickets and fresh authorizations.
Timed handlers close their ingress prefix and drain enabled validations; later
arrivals wait. Expired phases are skipped through DREAMY without replaying votes.
Ingress commits independently of SEND publication. Sends/retries share a continuation
timer and give votes six of eight publication places when ordinary evidence is ready.

Wire proposals carry `(voter, vote_hash)` references. Their signatures bind the
complete canonical view, count and hash. The engine resolves exact verified votes,
reconstructs the view and checks nested evidence before admission. Vote-only proposals
use `441 + 269 * vote_count` logical bytes and `473 + 37 * vote_count` wire bytes,
excluding envelopes, application content, partitions, SYNC and retries. Optional
inline blocks remain fully validated and may grow with history.

The reference vote pool is independent of Buffer's two-target quota. Extra votes
are retained only for accepted references or verified views; invalid references
release their ownership. Missing votes use SYNC, starting with the forwarder.
Unresolved references cannot enter T or hold a timed phase open. Logical receipt
time is the latest of the frame's earliest receipt and required votes' earliest
verified receipts; fetching after the Vote cutoff cannot backdate eligibility.

`PROPOSAL_PART` binds the block, piece count and canonical view hash. Each authenticated
forwarder/proposer pair owns at most one unfinished commitment and one unverified
frame: at most `n²` assemblies and `n² * max_protocol_payload_bytes` pending unverified
bytes. Verified ranges/dependencies can grow with valid history; these bounds do
not bound protocol history or process RSS. The minimum payload capacity is 822 bytes.
All participating nodes must use the reference encoding.

Partitions remain quarantined until the whole view, parent/target closure and
application blocks validate. They cannot affect Buffer, T, leader selection or
forwarding; incomplete quarantine does not hold phases open. Independently fetched
BLOCK messages follow normal reception. Signed coordinates and reference slots
are checked before ancestry expansion. Invalid branches retire without removing
valid shared dependencies; frame limits never truncate valid evidence or ancestry.

Overload returns sender retry feedback without evicting accepted fragments. Ordinary
selection views retire after Vote and unresolved handlers at Confirm or the next
awake slot. Sleep-retained references/ranges finish reception across slots without
becoming old-slot candidates or acquiring repeated commitments. Duplicates preserve
earliest receipt; retirement releases orphaned validation, fetch and shared-piece
ownership together. Immutable views share storage, and validated parents enable
only their waiting children; full application validation remains mandatory.

## Sleep and timing

Every mode retains the same live engine and sleep traffic. Wake and startup use
DREAMY: reception and forwarding continue, but proposal, vote and fast confirmation
wait until Confirm completes. Readiness reflects that transition. Retained phase
timers cannot schedule a phase twice. Non-genesis ledger reopening without the
retained engine is rejected; no private restart projection is provided.

Nodes share origin and absolute timing reports. Publication waits 15 ms after the
boundary; the timing contract reserves 30 ms of delta for publication/clock
allowances, divides the remainder between network/local processing and requires
delta >= 45 ms. Reports declare bounds rather than measuring synchronization.
Benchmark latency runs from nominal proposal slot start to the proposing node's
fast confirmation, including construction/publication waits. Missing timestamps
or fast confirmations invalidate latency coverage.

## Authentication and configuration

BLS12-381 shares authenticate blocks, votes and complete proposals; Ed25519
authenticates forwarding peers. Separate BLOCK/VOTE lotteries hash unique signatures
binding genesis, protocol, member, tag and slot. This is an abstract-VRF instantiation,
without an RFC 9381 or new proof claim. Identity setup uses threshold `f+1` to prevent
the declared faulty set interpolating another member's key.

Decoded payloads are cached by kind and exact canonical bytes within a genesis
context, with `8n` entries and `n * max_protocol_payload_bytes` encoded bytes.
Successful piece verdicts have a `128n` FIFO bound; weak view-hash entries cannot
retain view buffers. Envelopes still check signature, domain and slot, and static
checks enforce canonical order, coordinates, previous-slot/two-target constraints
and the full commitment. Eviction adds verification work; caches cannot establish
application validity or mutable eligibility. All four wire kinds permit relay;
the [peer pipeline](../../runtime/README.md#protocol-messages-and-backpressure)
preserves earlier receipts, sidecars and directed traffic during deduplication.

Client acceptance requires `f+1` matching post-finalization receipts. The native
proof catalog is empty; local fast/depth confirmation is a separate claim.

Probabilities and epsilon use integer ppm. Lottery eligibility compares exact
256-bit integers; the fast threshold uses integer ceiling arithmetic. Genesis
requires full participation in both lotteries or
`epsilon^2 * min_awake * min(p_b, p_v) >= 3 * ln(6 * L / 2^-depth)`.
Full voting does not exempt sampled proposers. The bound uses f64 for its logarithm;
votes and thresholds do not. `min_awake` and `analysis_horizon_slots` declare
assumptions, without measuring participation or limiting runtime history. The
Byzantine set is fixed; no adaptive-corruption/key-evolution claim is made.

Example for `n=5, f=1, s=1` (fast threshold 4, key setup threshold 2):

```json
{
  "delta_ms": "2000",
  "confirmation_depth": "64",
  "schedule_origin_unix_ms": "1",
  "epsilon_ppm": "100000",
  "proposal_probability_ppm": "1000000",
  "vote_probability_ppm": "1000000",
  "analysis_horizon_slots": "1000000",
  "min_awake": "4",
  "threshold_public_keys": "<hex public commitment>"
}
```

[The preset](experiment.json) uses eight-second slots, `n=3f+s+1`, `min_awake=n-s`
and full participation in both lotteries. Use the
[local experiment commands](../../../README.md#local-experiments) with `--protocol goldfish`.

## Evidence

[Protocol tests](src/protocol/tests.rs) and [adapter regressions](src/tests.rs)
exercise phases, minimum-VRF selection, equivocation discount, view projection,
missing dependencies, lottery boundaries, deadline closure, authenticated partitions
and retained sleep/rejoin. [Debug process tests](../../apps/bin/node/tests/multi_node_api.rs)
exercise signed transfers, real peer SYNC, 822-byte frames, readiness and matching
receipts. These are executable checks, not a security proof, coverage measurement
or crash-consistency result.
