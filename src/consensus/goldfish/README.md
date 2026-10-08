# Goldfish

Protocol ID **8**, name `goldfish`. This implements the optimistic fast
confirmation variant in [the checked-in pseudocode](../../../docs/consensus/goldfish.md)
and [Goldfish, FC 2024, Algorithms 1–4](https://fc24.ifca.ai/preproceedings/7.pdf).
Fork choice retains zero-weight children and counts each voter once per
subtree, including a voter who also voted on another branch.

## Protocol and host

Slots last `4 * delta_ms`. At the boundary a winning proposer temporarily
merges T and Buffer and proposes a full historical block-vote tree. At delta,
replicas merge the minimum-VRF proposal and eligible voters vote using the
previous slot's votes. At 2 delta they merge Buffer and advance the fast head
using `ceil(n * (3/4 + epsilon/2) * p_v)` distinct subtree supporters. At
3 delta they merge again and output the longer compatible prefix of the fast
head and the slot-depth head. Confirmation never rolls back; incompatible
ADVANCE candidates terminate only that handler. Non-contiguous application
delivery still fails closed. Application height is independent of protocol slot.

Incoming blocks require application validation relative to their parent.
Future pieces, missing dependencies and incomplete proposals wait without
changing T. Validation availability uses the host's existing correlated work
tickets, bounded concurrent validations and fresh retry authorizations. A
persistent deadline index selects only the oldest due fetch batch; retiring a
request removes its deadline in the same candidate transition. A
temporarily unavailable block is not an invalid block. Timed handlers close
their ingress prefix and drain enabled validations; later arrivals wait until
that handler finishes. Expired phases are skipped and the engine rejoins through
DREAMY. No votes or proposals are replayed for missed deadlines.
Peer reception commits without publishing sends, so outbound congestion cannot
block its transport acknowledgement. Local validation is queued independently;
pending sends and ingress polling share one outstanding continuation timer.
SEND completions release their worker without publishing further sends; retryable
peer/message pairs use that same timer. Sleep retains it until its matching
completion, and rejected admission preserves its ownership for retry.
Votes and their retries have a separate publication queue: when both classes
remain ready, each eight-publication batch gives six places to votes and two
to ordinary evidence. Remote SEND admission prioritizes control traffic with
at most three consecutive selections while ordinary traffic is eligible;
each class retains FIFO order and proposals retain their publication gate.
The last scheduled phase is retained across sleep, so waking before its boundary
reuses the host timer and late callbacks cannot schedule that phase again.

Full proposal views are self-contained, canonically ordered and signed. Proposal
views share one immutable allocation across candidate snapshots, signing and forwarding;
the Borsh view encoding remains the canonical sequence. An incremental index
orders admitted Buffer pieces by their exact encoding, avoiding repeated
historical encoding and sorting when constructing a view. This index grows
with retained history; it does not shorten the signed view. Proposal fork choice
reads the eligible buffered tree and votes directly without rebuilding a temporary
protocol state or rehashing its historical blocks. Large
views use bounded `PROPOSAL_PART` frames. The proposer signs the block,
piece count and canonical view hash; this commitment is verified before assembly.
A forwarding peer cannot allocate assemblies with invented signature/count pairs.
Received fragments are retained until completion or a detected inconsistency;
the transport has no missing-fragment acknowledgement or automatic replay after
receiver-side eviction. Silently evicting an incomplete view can lose a proposal
even when all of its valid frames are delivered.
Received ranges must preserve strict canonical order, including across gaps.
Parts remain isolated per forwarder until their complete view matches the signed
hash and passes structural validation. A complete copy queued beyond a phase
cutoff retains other copies and each part's earliest receipt time. Reception or
rejection releases that proposal's assemblies by committee member. Unrelated
events inspect only committee-bounded pending fragments. Repeated parts cannot
recreate an already received proposal. Genesis is implicit in the view. Individual
frame limits never truncate a chain, view or quorum. Historical and future
partitions have no slot-age cutoff. The payload minimum is
822 bytes, enough for a partition containing one block. Complete history is
retained as required by the pseudocode. Full proposal views are released after
their slot's vote; their distinct blocks/votes and forwarding identities remain.
Subtree support is computed once per phase using only that slot's votes, and
confirmation emits only the new suffix. Complete history remains unbounded with
run duration, as required by the pseudocode; assembly and verification must fit
the declared timing budget.

Each authenticated forwarder/proposer pair owns at most one unfinished commitment,
so a committee of `n` members admits at most `n²` assemblies. Each assembly retains
at most one unverified bounded frame. Unknown block dependencies undergo external
validation in quarantine: neither those pieces nor their votes enter Buffer, T,
leader selection or forwarding before whole-view validation. Incomplete quarantine
does not hold a timed phase open. A complete signed view transfers to the ordinary
atomic proposal handler, preserving receipt cutoffs and its validation drain.
Fetched dependencies are checked against signed parent/child coordinates and
fragment reference slots before their ancestry is expanded. Invalid references
retire only their dependent branches; a valid shared parent or target remains
usable by other handlers. Future targets cannot bypass reception's slot wait.
Verified historical pieces share immutable allocations across assemblies; retained
range references can still grow with valid history. The pending unverified frame
payload budget is at most `n² * max_protocol_payload_bytes`; verified ranges and
their dependencies can grow with valid history. This is not a bound on protocol
history, host queues or process RSS. Overloaded admission returns explicit sender
retry feedback and releases its ingress slot without evicting accepted fragments.
The sender retains the exact frame and retries behind other queued frames. A
stalled proposer cannot consume another proposer's quota. Sleep retains both the
accepted ranges and pending frame. Duplicates retain
their earliest receipt time, and invalid canonical ranges release only their source.
All assembly retirement paths release shared-piece index references in the current
candidate, including when an older snapshot still owns the immutable payload.

Pending proposals share their immutable payloads. Their unvalidated block
dependencies are registered once, and each validated parent enables only its
waiting children. Successful block validation does not rescan the entire
historical proposal; the complete view enters Buffer only after all its blocks
pass application validation. Rejection still traces descendants across pending
messages. This does not remove the cost of retaining and transmitting the full
historical view.

In Default, Debug and Performance, sleep retains the same engine and queued
messages. Wake processes input in DREAMY mode, including forwarding, but cannot
propose, vote or fast-confirm until Confirm completes. Readiness reflects that
transition. Process startup also uses this join procedure. Reopening a
non-genesis ledger without the retained engine is rejected; no private restart
projection is provided.

## Authentication and configuration

BLS12-381 identity shares authenticate blocks, votes and complete proposals;
Ed25519 authenticates forwarding peers. The existing unique-signature/hash
construction instantiates separate BLOCK and VOTE lotteries, binding genesis,
protocol, member, tag and slot. It is not RFC 9381 or a new cryptographic proof.
Identity provisioning uses threshold **f+1** so the declared faulty set cannot
interpolate another member's signing key. There is no threshold finality proof.

Successful payload decoding is shared across forwarders within one immutable
genesis context. The cache checks kind and exact canonical bytes, retains at most
`4 * n` entries and `n * max_protocol_payload_bytes` encoded bytes, and evicts
oldest entries. Envelope signatures, domain and slot projections are still
checked for each distinct authenticated frame; eviction only adds verification work.

The common peer pipeline skips echoing an identical authenticated relay payload
back to the peer that supplied it in the same session. All four Goldfish wire
kinds permit forwarding; sidecars are always delivered. Session knowledge is
bounded and resets on reconnect. The engine reserves six of eight publication
turns for votes when ordinary evidence is ready, retaining two for that evidence;
fresh work and retries alternate within these classes. Proposal gates, complete
historical views and DREAMY forwarding through Confirm are preserved.

Exact authenticated frames reuse the shared message verification cache. A
separate bounded cache retains successful whole-proposal verification verdicts,
and the latest complete view per fixed member retains exact authenticated piece
hashes. New views reuse those historical signature verdicts while rechecking
canonical order, every parent and vote target, and the new signed commitment.
Piece hashes grow with retained valid history; old proposals cannot replace a
newer member's view. These verdicts never substitute for application validation
or mutable protocol eligibility. A failed ADVANCE ancestry requirement ends only
its phase handler, preserving fast and confirmed heads and future timers.
Client acceptance uses **f+1 matching post-finalization receipts**, distinct
from a local fast or depth confirmation. The native proof catalog is empty.

Probabilities and epsilon are integers in parts per million. Eligibility uses
an exact 256-bit integer comparison, and the fast threshold uses integer ceiling
arithmetic. Genesis validation requires either full proposer and voter
participation, or the pseudocode's joint sampling budget
`epsilon^2 * min_awake * min(p_b, p_v) >= 3 * ln(6 * L / 2^-depth)`.
Sampling either lottery must satisfy that bound; full voting does not exempt
sampled proposers. `min_awake` and `analysis_horizon_slots`
declare the assumed participation and analysis horizon; they do not measure
participation or limit runtime history. The sampling check evaluates its
logarithmic bound with f64; protocol votes and thresholds do not use floating
point. The fixed Byzantine-set model has no adaptive-corruption/key-evolution
claim.

Example for `n=5, f=1, s=1` (fast threshold 4, BLS setup threshold 2):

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

The protocol-owned experiment preset uses `delta_ms=2000` (eight-second slots), a minimum committee
of `n=3f+s+1`, `min_awake=n-s`, full voter participation and proposer probability
one (`1000000` ppm). For `n=21,f=1,s=1`, `min_awake=20` and the fast threshold
remains 17.
The awake bound is an assumed model envelope, not measured participation.
The generic demo/performance scripts discover it through the registry:

```text
python scripts/demo.py --protocol goldfish --prepare-only
python scripts/demo.py --protocol goldfish --skip-build --force --launch silent
python scripts/performance_benchmark.py --protocol goldfish
```

Nodes need the shared absolute timing monitor and the same origin. The adapter
reserves 30 ms of delta for publication/clock allowances, divides the remainder
between network and local processing, and requires delta >= 45 ms. Proposal
publication waits 15 ms after its boundary, covering two 5 ms endpoint clock
errors and a 5 ms combined uncertainty/resolution guard. Reports declare timing bounds;
they do not establish synchronization or measure actual network latency.

Performance `latency` runs from the proposal slot's nominal start to the
proposing node's fast confirmation. It includes proposal construction
and publication waits; missing slot timestamps or fast confirmations invalidate
latency coverage.

## Evidence

Protocol tests exercise the four phases, minimum-VRF selection, buffer isolation,
vote expiry, subtree support, full-view validation, exact lottery boundaries,
fast and depth paths, transactional admission and retained sleep/rejoin.
Adapter tests cover deadline closure, DREAMY readiness, unavailable/stale work
completion, bounded/reordered/duplicate partitions and authentication.
The shared `multi_node_api` process scenario exercises Debug-mode two-node
`f=0,s=1` and four-node `f=1,s=1` clusters, signed transfers, real peer SYNC,
822-byte frames, sleep/wake readiness, console output and matching receipts.
These checks are executable evidence, not a probabilistic security proof,
coverage measurement, crash-consistency result or production-readiness claim.
