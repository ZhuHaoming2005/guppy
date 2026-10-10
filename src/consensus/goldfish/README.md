# Goldfish

Protocol ID **8**, name `goldfish`. This implements the optimistic fast
confirmation variant in [the checked-in pseudocode](../../../docs/consensus/goldfish.md)
and [Goldfish, FC 2024, Algorithms 1–4](https://fc24.ifca.ai/preproceedings/7.pdf).
It also uses the [paper §5 and Appendix E](https://arxiv.org/html/2209.03255v4):
proposals carry previous-slot votes and referenced block ancestry, and a voter
with two different targets contributes zero to every subtree. Zero-weight
children remain eligible under GHOST.

## Protocol and host

Slots last `4 * delta_ms`. At the boundary a winning proposer temporarily
merges T and Buffer for parent selection, then proposes a new block with only
the previous slot's signed votes. Missing targets, ancestors and referenced
votes resolve through existing BLOCK/VOTE objects and SYNC; no message kinds
are added. At delta, replicas merge the minimum-VRF proposal and eligible voters vote using the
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

Locally generated proposal views contain only previous-slot signed votes, with
at most two distinct targets per voter. Construction canonically sorts the live
votes merged from T and Buffer; encoding and view hashing do not traverse
historical blocks. At Confirm(q), votes older than q are removed; pending
handlers recheck expiry and the two-target limit before admission. Every equivocal voter is
excluded from subtree support, including optimistic fast confirmation. Historical
blocks and zero-weight branches remain available locally; this is the paper §5
view projection, not a claim of identical internal state for every adversarial
input to a full-history implementation.

Vote-only proposals use `441 + 269 * vote_count` logical bytes and
`473 + 37 * vote_count` wire bytes, excluding envelopes, application content,
partitions, SYNC and retries. Wire votes are tagged `(voter, vote_hash)` references;
optional inline blocks remain fully validated and may grow with valid history.

The proposer signature binds the complete canonical U, its count and hash. The
codec checks the signed commitment, membership and canonical references; the
engine resolves exact verified votes, reconstructs U, and checks the complete
hash and nested evidence before ordinary proposal admission.

The reference vote pool is independent of Buffer's two-target quota, so Buffer
refusal cannot prevent a referenced vote from being fetched. Ordinary gossip
retains at most two targets per voter in the current and previous slots; extra
votes are retained only for accepted references or verified proposal views and
are released with an invalid reference. Missing votes use SYNC, first to the
supplying forwarder and then the existing peer retry schedule. An unresolved
reference never enters T or holds a timed phase open. Its logical receipt time
is the latest of the frame's earliest receipt and each required vote's earliest
verified receipt, so a vote fetched after the Vote cutoff cannot backdate the
proposal into leader selection. All participating nodes must use this encoding.

Proposal snapshots, signing and forwarding share one immutable view. Existing
`PROPOSAL_PART` frames sign the block, piece count and canonical view hash.
Canonical ranges remain isolated per forwarder until the entire commitment and
static evidence verify. Parent/target closure and external application validation
must complete before leader selection, Buffer admission or proposal forwarding.
Cached static verdicts cannot establish block availability or application validity.
Genesis is implicit; frame limits never truncate valid ancestry or evidence.
The four wire kinds and 822-byte minimum payload capacity are unchanged.
Assemblies retain accepted fragments through sleep and retry overloaded admission;
views needed for selection are released after Vote; ordinary unresolved assemblies
and proposal handlers retire at Confirm or the next awake slot. Sleep-retained
references, ranges and handlers instead complete their reception and validation
across slot boundaries, without becoming old-slot leader candidates. Reference
replay keeps its forwarder/proposer ownership until reception finishes, so waiting
sleep traffic cannot accumulate new commitments through repeated slot changes.
Retired waiters and orphaned validation/fetch ownership release together, retaining
shared dependencies and sleep traffic. Unknown dependencies use public-object SYNC.
Subtree support is computed once per phase using that slot's discounted votes,
and confirmation emits only the newly confirmed suffix.

Each authenticated forwarder/proposer pair owns at most one unfinished commitment,
so a committee of `n` members admits at most `n²` assemblies. Each assembly retains
at most one unverified bounded frame. Fragment block dependencies undergo external
validation in quarantine: neither those pieces nor their votes enter Buffer, T,
leader selection or forwarding before whole-view validation. Independently fetched
valid BLOCK messages follow their own normal reception path. Incomplete quarantine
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
messages. Optional inline history still incurs its own validation and retention
cost; ordinary outgoing proposals do not serialize it.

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
`8 * n` entries and `n * max_protocol_payload_bytes` encoded bytes, and evicts
oldest entries. Envelope signatures, domain and slot projections are still
checked for each distinct authenticated frame; eviction only adds verification work.

All four Goldfish wire kinds permit forwarding. The
[shared peer pipeline](../../runtime/README.md#scheduling-and-ownership) suppresses
session-known echoes and successfully admitted relay duplicates. Earlier receipts,
sidecars and directed payloads still reach the engine.

Exact authenticated frames reuse the shared message verification cache. A bounded
FIFO retains at most `128n` successful piece verdicts without retaining whole
views; eviction only adds verification work. Static checks still recheck
canonical order, coordinates, previous-slot/two-target constraints and the complete
commitment. Weak view-hash entries remain bounded and cannot retain vector buffers.
These verdicts never substitute for application validation or mutable eligibility.
A failed ADVANCE ancestry requirement ends only its phase handler, preserving fast
and confirmed heads and future timers.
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
vote expiry, global equivocation discount, constant-sized generated evidence,
missing target/ancestor validation, optional inline views, exact lottery boundaries,
fast and depth paths, transactional admission and retained sleep/rejoin.
Adapter tests cover deadline closure, DREAMY readiness, unavailable/stale work
completion, bounded/reordered/duplicate partitions and authentication.
The shared `multi_node_api` process scenario exercises Debug-mode two-node
`f=0,s=1` and four-node `f=1,s=1` clusters, signed transfers, real peer SYNC,
822-byte frames, sleep/wake readiness, console output and matching receipts.
These checks are executable evidence, not a probabilistic security proof,
coverage measurement, crash-consistency result or production-readiness claim.
