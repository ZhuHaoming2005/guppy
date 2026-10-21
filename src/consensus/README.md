# Consensus integration guide

Runtime code uses `consensus-api`; applications select engines and verifiers
through `consensus-registry`, the sole concrete-protocol selector. Neither
runtime nor applications decode protocol-private data.

| Path | Package | Responsibility |
|---|---|---|
| `api/` | `consensus-api` | Events, actions, descriptors, codecs, factories and verifier contracts |
| `registry/` | `consensus-registry` | `ProtocolId -> ProtocolRegistration` selection |
| `guppy/`, `goldfish/` | `consensus-<name>` | Protocol engine, codec, configuration, verifier and tests |

[Pseudocode](../../docs/consensus/) defines protocol behavior, Rust traits define
the host ABI, and [manifests](../../manifests/) freeze public catalogs. Protocol
details belong in the [Guppy](guppy/README.md) and [Goldfish](goldfish/README.md)
guides; scheduling and storage belong in the [runtime guide](../runtime/README.md).

## Host ABI

Engines are deterministic, host-neutral event-to-action machines. They request
`SEND`, `TIMER`, `SYNC`, `LOCAL_WORK` or `DELIVERY` and wait for the exact completion.
`ConsensusEngine::on_event_with_admission` is transactional: errors and rejected
admission leave the candidate unapplied; success publishes canonical attachments
and action intents. The host validates transitions before reserving capacity or
allowing candidate commit, including rejecting private restart and snapshot work.

Admission includes the candidate's complete active work authorizations. The host
indexes them and pending SYNC actions, discounts revoked tickets for capacity,
and retires them only after successful admission. Async work binds action ID,
lifecycle generation and `WorkAuthorization { class, subject, authorization_digest }`
as applicable;
recovery also binds session and request digest. Stale completions are no-ops.
SYNC publication is limited to four requests per turn; retries select the oldest
due requests while retaining remaining dependencies.

Absolute engines receive host-supplied arrival and observation times through
`EngineEventTiming`. Arrival time survives queueing and retries; registered input
holds the closed ingress prefix behind pending dispatch. Engines never read the
wall clock. Guppy and Goldfish declare `preserves_engine_on_sleep`, retaining the
same opened engine and queued traffic across sleep.

`ProtocolCodec` owns strict canonical decoding, payload/proof descriptors,
authenticated projections, signer extraction and public object references.
`ProtocolRegistration` supplies shared static specs; codecs apply genesis-derived
bounds, genesis binds catalogs by hash, and registry tests compare manifests.
Received messages undergo session authentication and payload-hash validation.
Opaque Ed25519 capabilities bind the exact key, message ID and signature;
`HashedProtocolPayload` binds the digest to immutable payload bytes. Bounded caches
share exact successful checks; failures or unavailable cache capacity still verify
inputs. Mutable eligibility and application validity remain outside these caches.

The ABI retains generic `ExportSnapshot` / `SnapshotExported` and
`InstallSnapshot` / `SnapshotInstalled` discriminators. Both registered descriptors
declare `execution_snapshots=false` and `state_retention=None`; the runtime rejects
these optional features and exposes no private restart codec interface.
Human JSON/TOML configuration is behind `human-config`; other layers handle bounded
opaque bytes. Adding snapshot or private restart support requires a complete runtime
implementation and its validation, rather than enabling a descriptor flag.

## Client acceptance

Both protocols have an empty native proof catalog and use
`MatchingBlockReceiptPolicy`: `f+1` distinct matching post-finalization Ed25519
receipts, bound to the trusted genesis domain and delivery ancestry. The SDK checks
the selected bundle's protocol context; crypto checks the transaction index
against the delivered header. Cached ancestry IDs do not replace receipt path,
binding, signature or protocol checks. Local confirmation is separate from client
acceptance.

## Build surfaces

The registry defaults to no protocols and disables dependency defaults.
`consensus-<name>` enables engine and human configuration;
`verifier-only-<name>` enables only the codec/verifier. Applications expose the
aggregate `all-protocols` / `all-verifiers` features. Timer/publication helpers
require `engine-support` and are absent from verifier-only builds.

Cargo unifies features within an invocation. Check verifier-only surfaces
separately; workspace or all-feature checks do not establish that isolation:

```text
cargo check -p guppy-node --no-default-features --locked --offline
cargo check -p consensus-registry --no-default-features --features verifier-only-guppy --locked --offline
cargo check -p consensus-registry --no-default-features --features verifier-only-goldfish --locked --offline
cargo test -p consensus-registry --all-features --locked --offline
```

## Add or remove a protocol

1. Add `docs/consensus/<name>.md` and an unused non-zero `ProtocolId`.
2. Create `src/consensus/<name>/` as `consensus-<name>` with its parameters,
   semantics, payloads, proofs, codec, engine, verifier and tests. The workspace
   glob discovers the crate.
3. Export one static `REGISTRATION`, reusing its payload/proof specs in the codec.
4. Add `manifests/<name>.json` conforming to `manifests/schema.json`.
5. Add the registry dependency, full/verifier-only and aggregate feature entries,
   and a feature-gated `REGISTRATIONS` item.
6. Optionally expose an `experiment.json` preset through
   `REGISTRATION.experiment_json` with `human-config`. Generic scripts discover
   presets and `guppy-node --protocol-catalog` reports the compiled set. Presets
   construct inputs validated by the protocol parser/factory; absolute schedulers
   declare timing bounds. Key setup evaluates `threshold_quorum` against the
   actual committee, including ceiling division.
7. Add protocol, codec, evidence, simulation and composition regressions; run the
   applicable [verification checks](../../README.md#verification).

Do not add application match arms, runtime payload decoders, generic configuration
parsers or per-protocol node/client features. The host supports a fixed committee
and single-instance linear ledger; new shared capabilities require an explicit
ABI design. Removal reverses these steps; keep pseudocode only for an
explicit research document. Follow [AGENTS.md](../../AGENTS.md) for review rules.
