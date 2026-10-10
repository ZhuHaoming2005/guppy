# Consensus integration guide

`src/consensus/` is GUPPY's concrete-protocol extension boundary. Runtime code
uses `consensus-api`; applications select registered engines or verifiers only
through `consensus-registry`. Neither layer decodes protocol-private data.

| Path | Package | Responsibility |
|---|---|---|
| `api/` | `consensus-api` | Events, actions, descriptors, codecs, factories, verifier contracts |
| `registry/` | `consensus-registry` | Sole `ProtocolId -> ProtocolRegistration` selector |
| `<protocol>/` | `consensus-<protocol>` | Protocol engine, codec and verifier |

The workspace glob `src/consensus/*` discovers protocol crates. The registry
has no default protocol; node and client expose only the aggregate
`all-protocols` and `all-verifiers` features.

The [pseudocode](../../docs/consensus/) defines protocol behavior; Rust traits
define the host ABI, and [manifests](../../manifests/) freeze public catalogs.

## Host ABI

`ConsensusEngine::on_event_with_admission` is transactional: an error leaves
state unchanged; success returns optional restart projection data, canonical
attachments, and protocol-independent action intents.
The admission callback also receives the candidate's complete active work
authorizations. The host indexes these authorizations and pending SYNC actions,
discounts revoked tickets when reserving capacity, and retires them only after
admission succeeds. Publication and completion checks reuse the admitted index;
rejected candidates leave existing requests and authorizations intact.

Engines are deterministic and host-neutral. They request `SEND`, `TIMER`,
`SYNC`, `LOCAL_WORK`, or `DELIVERY`, then wait for the exact completion event.
Asynchronous work is bound to its action and lifecycle generation; recovery
also binds its session and request digest. Stale completions are no-ops.
`consensus-api` shares regular-block references, canonical absolute timer scopes
and the four-SYNC per-turn publication budget. Timer construction and publication
helpers require `engine-support`; verifier-only builds omit them.
Retry adapters select at most four oldest-due requests before sorting the batch;
remaining dependencies stay retained for subsequent turns.

Generic host work uses
`WorkAuthorization { class, subject, authorization_digest }`. Snapshot work is
named `ExportSnapshot` / `SnapshotExported` and `InstallSnapshot` /
`SnapshotInstalled`; protocol certificates and view-change fields stay private
to the engine. The descriptor's `execution_snapshots` flag enables public
account snapshots and historical state retention; protocols that do not use
them leave it disabled. Add a host operation only when several protocols need it.

`ProtocolCodec` owns live payload/proof descriptors, strict canonical decoding,
authenticated projections, signer extraction, and public object references.
`ProtocolRegistration` owns the static payload/proof specs reused by the codec;
the codec applies genesis-derived bounds, genesis binds the complete catalogs
by hash, and registry tests compare public fields with the frozen manifest.

Received messages use `validate_received_message` after session authentication
and the actual payload-hash check. Ed25519 verification produces an opaque
capability bound to the exact key, message ID and signature.
Protocol codecs validate payloads and nested evidence after session authentication.
`HashedProtocolPayload` binds the computed digest to borrowed immutable bytes;
codecs return the authenticated message with interned canonical payload bytes.
Payload and statement misses coordinate by exact cache key within fixed bounds.
Failures, eviction, poisoning and saturated coordination still verify inputs;
dynamic engine eligibility and application validity remain outside these caches.

Protocol-specific evidence caches and dependency validation are described in
the [Goldfish authentication contract](goldfish/README.md#authentication-and-configuration).

Guppy and Goldfish verifier bundles use the shared `MatchingBlockReceiptPolicy`
for adapter-only slot-block receipts. It binds the validated genesis domain,
delivery ancestry and Ed25519 signatures, then requires `f+1` distinct matching
signers. The SDK applies the same `validate_receipt_protocol_context` checks
using the selected bundle's trusted semantics; crypto checks the transaction
index against the delivered header's transaction count. Local confirmation
remains distinct from client acceptance.
Evidence validation retains the computed ancestry block IDs for borrowed
delivery/receipt checks. Each receipt still checks its path digest, bindings,
signature and protocol constraints. Retaining these IDs does not make structural
validation authoritative or change the client native-proof policy.

`RestartStateCodec` is an optional host surface; neither registered protocol
restores private state after process restart. Human JSON/TOML projection is
behind `human-config`. Outside the chosen protocol, configuration remains
bounded opaque bytes.


## Build surfaces

Protocol features separate `engine` and `human-config`. Registry dependencies
disable defaults: `consensus-<name>` selects
a full protocol, `verifier-only-<name>` its codec/verifier, and `all-protocols` /
`all-verifiers` the corresponding aggregate.

Cargo unifies package features within one invocation. Workspace and
`--all-features` builds therefore check aggregate compatibility, not an
isolated verifier-only release artifact. Build release clients separately from
node artifacts.

```text
cargo check -p guppy-node --no-default-features --locked --offline
cargo check -p consensus-registry --no-default-features --features verifier-only-guppy --locked --offline
cargo test -p consensus-registry --all-features --locked --offline
```

Repeat the single-verifier check for every registered protocol. Protocol tests include codec validation.

## Add or remove a protocol

1. Add `docs/consensus/<name>.md` and one unused non-zero `ProtocolId`; name and
   ID are the complete identity.
2. Create `src/consensus/<name>/` as `consensus-<name>`. Keep parameters,
   semantics, payloads, proofs, codec, engine, verifier, and tests inside it.
3. Export one static `REGISTRATION`; define payload/proof specs once and reuse
   them in the registration and codec.
4. Add `manifests/<name>.json` conforming to `manifests/schema.json`.
5. Add the registry dependency, full/verifier-only features, aggregate feature
   entries, and one feature-gated `REGISTRATIONS` item.
6. Add an optional `experiment.json` preset to the protocol directory and export
   it through `REGISTRATION.experiment_json` with `human-config`. Generic demo
   and performance tools discover these presets through registry dependencies;
   `guppy-node --protocol-catalog` reports exactly the compiled set. Presets
   construct human inputs; the protocol's parser and factory validate them.
   Absolute schedulers also provide an `absolute_timing` declaration in the
   preset; shared setup stamps it and enables the node timing monitor. Key
   setup evaluates `threshold_quorum` against the actual committee, including
   integer ceiling division when needed. Optional `max_sleepers` bounds the
   benchmark's sleep group independently of its measurement agreement count.
7. Add protocol-owned unit, codec, evidence, and simulation regressions; run
   the composition and workspace checks.

The host supports a fixed committee and a single-instance linear ledger with
the declared receipt acceptance contract. A different host capability requires
an explicit ABI design.

Absolute engines can consume `EngineEventTiming` through
`on_event_with_timing`: receipt time survives queueing, and observation time is
supplied by the host rather than read by deterministic engines. The host also
reports the closed ingress prefix, holding it behind registered inputs across
mailbox queueing and backpressure retries. The default
implementation preserves the existing untimed event contract. A factory may
declare `preserves_engine_on_sleep` for protocols whose model retains live
state and sleep traffic; Guppy and Goldfish use it. This suspends the same opened engine
and does not create a durable restart projection.

Do not add a node/client protocol feature, application match arm, generic
configuration parser, or runtime payload decoder. Removal is the inverse;
retain its pseudocode only when it remains an explicit research document.

Reviews follow the [repository protocol and verification rules](../../AGENTS.md).
Isolated verifier builds must omit `engine`, `human-config` and restart state.
