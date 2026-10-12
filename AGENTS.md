# guppy repository guide

## Scope and protocol contracts

This Rust research/demo workspace contains exactly `guppy` and `goldfish`.
It is not a production implementation, formal proof, or complete artifact-evaluation claim.

- Guppy follows `docs/consensus/guppy.md` and paper Algorithms 3–4. Its quorum
  is `ceil((n + f + 1) / 2)` with an awake honest majority. Wake occurs at odd-slot boundaries.
- Goldfish follows `docs/consensus/goldfish.md` and original Algorithms 1–4,
  with distinct proposal/vote lotteries, subtree support and optimistic fast confirmation.
  DREAMY reception and forwarding continue until Confirm.
- Both protocols retain the live engine and messages received during sleep in
  every run mode. Neither supports amnesia or private-state crash restoration.
- Ledger data, application state, blocks, finalized cursors and checkpoints are
  host data. Never erase stable state to manufacture a fork.
- Conflicting certificates, observed forks, verified safety violations,
  matching receipts for both branches and application double spends are distinct claims.

## Sources of truth

1. `docs/consensus/<protocol>.md`: normative messages, thresholds and transitions.
2. `src/consensus/<protocol>/`: engine, codec and verifier.
3. `manifests/<protocol>.json`: frozen public catalogs.
4. Tests: executable evidence, not proof.

Keep pseudocode concise; host/storage/API details belong in code, tests and README.

## Architecture

All 19 Cargo packages and their ownership boundaries:

```text
.
├─ docs/consensus/                      normative pseudocode + research drafts
├─ manifests/                           frozen protocol catalogs
├─ api/                                 OpenAPI and response schemas
├─ tests/fixtures/                      canonical config/identity/genesis data
└─ src/
   ├─ core/
   │  ├─ types/          [types]         canonical Borsh domain/host contracts
   │  ├─ crypto/         [crypto]        hashes, signatures, pairwise auth, roots
   │  └─ wire/           [wire]          bounded Prost transport frames
   ├─ consensus/
   │  ├─ api/            [consensus-api] protocol-independent host ABI/codecs
   │  ├─ registry/       [consensus-registry] sole concrete selector
   │  ├─ guppy/          [consensus-guppy]
   │  └─ goldfish/       [consensus-goldfish]
   ├─ runtime/
   │  ├─ state-tree/     [state-tree]    incremental sparse state versions
   │  ├─ execution/      [execution]     prepared deterministic execution
   │  ├─ store/          [store]         finalized batches + public objects
   │  ├─ dataplane/      [dataplane]     bounded admission/ledger/peer pipeline
   │  ├─ host/           [runtime-host]  action lanes, timers, authorization
   │  ├─ node-api/       [node-api]      batch-first HTTP/OpenAPI contract
   │  └─ transport/      [runtime-transport] mTLS sessions and SYNC framing
   └─ apps/
      ├─ logging/        [app-logging]   executable diagnostic output setup
      ├─ client-sdk/     [client-sdk]    trusted genesis + receipt acceptance
      ├─ simulator/      [simulator]     deterministic schedules/safety oracle
      ├─ bin/node/       [guppy-node]    composition, config, HTTP, timing
      └─ bin/client/     [guppy-client]  account/tx/admin/graph CLI
```

Dependency direction is `core -> consensus-api -> protocols ->
consensus-registry`; runtime remains protocol-opaque and the node performs final
assembly. Test fixtures may add test-only edges.

The registry is the only production code that depends on concrete protocols.
It defaults to an empty set and exposes each protocol's full and verifier-only
features plus `all-protocols`/`all-verifiers`. Adding a protocol changes only
its pseudocode, crate, manifest, and registry entries—not runtime/application
match arms, payload decoders, or generic config parsers. See
`src/consensus/README.md` for the extension steps.

## Engine and runtime invariants

- `src/core/` owns only bounded opaque protocol configuration, never concrete
  protocol IDs or parameters.
- Engines are deterministic event-to-action machines. They request `SEND`,
  `TIMER`, `SYNC`, `LOCAL_WORK`, or `DELIVERY` and wait for the exact completion.
- Bind async work to action ID, lifecycle generation, recovery session, request
  digest, and `WorkAuthorization { class, subject, authorization_digest }` as
  applicable. Stale completions are no-ops; errors leave no partial transition.
- Snapshot work uses generic Export/Install names and exposes no private
  certificate or view-change fields.
- Concrete engines stay host-neutral: no Tokio, Axum, Tonic, SQLite, transport,
  or graph logic.
- Pipelines may contain bounded concurrent slots; application delivery remains
  a contiguous ordered prefix.
- State transfer installs verified public data and never synthesizes votes,
  locks, or certificates.
- `ProtocolCodec` owns live payload/proof behavior; human configuration is separately
  compiled. The runtime rejects private restart state and execution snapshots;
  adding either requires implementation and validation across the owning layers.

## Protocol changes

Map changes to the exact pseudocode rule. Review authentication, quorum arithmetic,
coordinates, replay, duplication, reordering, partition and retained sleep together.
Validate blocks before voting; fully validate nested evidence, membership,
canonical encoding and signer uniqueness. Bound collections from trusted genesis
without truncating valid evidence or chain length. Preserve the client acceptance
rule: local confirmation is not automatically client finality.
Add a focused regression at the owning layer and run the protocol/runtime suites.
Do not add private crash-safe logs, durable actions, inboxes or timers.

## Run modes and evidence

Default uses file SQLite with WAL and `synchronous=FULL`; Debug uses process-local
SQLite; Performance omits auxiliary work. All modes use identical validation and
voting rules and retain the live engine/inbox through sleep. Name the mode in results.
Absolute timing reports are checked declarations, not cross-node measurements.
Never delete ledger rows to simulate state loss or silently replace an active ledger.
Use separate fresh directories for new demo runs.

## Verification

Use locked, offline commands when dependencies are present:

```text
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked --offline -- -D warnings
cargo test --workspace --all-targets --locked --offline
cargo clippy --workspace --all-targets --all-features --locked --offline -- -D warnings
cargo test --workspace --all-targets --all-features --locked --offline
cargo check -p guppy-node --no-default-features --locked --offline
cargo check -p consensus-registry --no-default-features --features verifier-only-guppy --locked --offline
cargo check -p consensus-registry --no-default-features --features verifier-only-goldfish --locked --offline
git diff --check
```

Verifier-only builds must omit engine and human-config; Cargo
unifies features within a single invocation. Process tests exercise signed transfers,
peer SYNC and retained sleep in Debug; they are not crash-consistency evidence.
Never claim full coverage from green tests; report measured revision, command and metric.

## Contract maintenance

- Maintain one current API, codec and configuration path. Remove superseded
  implementations and update callers, fixtures, schemas, manifests and documentation
  together; do not add aliases, fallback parsers or automatic data conversions.
- Use ordinary schema initialization and current query/codec validation. Do not
  add layout fingerprints or version gates. Never silently replace a database or
  erase an active Default ledger.
- Preserve required protocol/API/wire discriminators, standards version fields,
  ancestry checks and certificate compatibility checks. These validate current
  contracts and consensus safety.

## Documentation and Git

- Use direct semantic names; remove obsolete aliases and historical narratives.
- Update README, manifests/catalog tests, registry selection, verifier gates,
  and composition tests together when a public contract changes.
- Work in the current checkout. Do not create worktrees or delegate unless the
  user explicitly asks.
- Preserve unrelated/untracked user work. Before committing, inspect status,
  staged diff, and recent history; commit only the requested scope.
- Keep protocol, tests, and unrelated runtime changes in separate commits when
  requested. Do not push unless explicitly requested.
