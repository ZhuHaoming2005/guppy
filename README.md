# guppy

guppy is a Rust research workspace implementing the Guppy and Goldfish sleepy
consensus protocols. It includes deterministic engines, authenticated peer
transport, a batch ledger, a node, a client and local experiment scripts.

## Protocols

| Protocol | Specification | Sleep and confirmation |
|---|---|---|
| Guppy | [Pseudocode](docs/consensus/guppy.md), paper Algorithms 3–4 | Odd-slot wake; quorum `ceil((n + f + 1) / 2)` |
| Goldfish | [Pseudocode](docs/consensus/goldfish.md), original Algorithms 1–4, §5 and Appendix E | DREAMY reception/forwarding until Confirm; fast threshold `ceil(n * (3/4 + epsilon/2) * p_v)` |

Both protocols require their declared synchrony and participation assumptions.
Local confirmation and client receipt acceptance are separate checks. Neither
protocol restores private consensus state after process restart. This workspace
is an executable research implementation, not a formal proof or production system.

## Build

Use Rust 1.99 or newer. The node enables both protocols by default. The client
needs `all-verifiers` to verify receipts for both protocols.

```text
cargo build -p guppy-node --locked --offline
cargo build -p guppy-client --features all-verifiers --locked --offline
cargo run -p guppy-node --locked --offline -- --list-protocols
cargo run -p guppy-client --features all-verifiers --locked --offline -- --help
```

`--offline` requires dependencies in the local Cargo cache. Cargo options precede
`--`; executable arguments follow it. Add `--release` for optimized binaries.
Node Performance mode additionally requires `--features performance`.
Debug measurements use `--features benchmark`. The builds expose mutually
exclusive `--performance` and `--debug` controls; switching modes recompiles.

## Local experiments

Python 3.11+ and `cryptography` are required.
The demo builds release binaries, generates genesis, identities, TLS material and
node configurations, then prepares a local run directory.

```text
python scripts/demo.py --protocol guppy --prepare-only
python scripts/demo.py --protocol guppy --skip-build --force --launch silent
python scripts/performance_benchmark.py --protocol guppy --block-sizes 100 500 1000
python scripts/performance_benchmark.py --protocol guppy --mode debug
```

Select `goldfish` for the other protocol; benchmark `--protocol all` runs both.
Local and AWS benchmarks default to block capacities `100 500 1000`, preserving
explicit list order. Use `--help` for committee, timing, output and workload options.
Benchmarks default to `--mode performance`; `--mode debug` rebuilds with diagnostics.
The selected mode and measurement endpoint are checked before case preparation and
recorded in results. `--skip-build` requires a binary with the selected feature.
Benchmark `--resume <output>` requires matching arguments, effective batch sizes,
Genesis limits and node binary hash; incomplete configuration records are rejected.
The [AWS workflow](docs/experiments/aws.md) covers fleet setup, pilot/formal runs,
detached jobs, collection, recovery and termination using the same measurement code.
`--force` replaces an existing demo run directory. Keep experiment outputs separate
from ledger data you need to preserve. Process cleanup uses Windows process handles,
Linux pidfds, or macOS 15+ libproc audit-token signaling.

Start a prepared node with `guppy-node --config <node.toml>`. Useful node options:

| Option | Purpose |
|---|---|
| `--check-config` | Validate configuration without starting |
| `--list-protocols` / `--protocol-catalog` | Inspect compiled protocols and experiment presets |
| `--build-genesis <json> --genesis-output <path>` | Produce canonical Borsh genesis |
| `--debug` | Select Debug mode |
| `--performance` | Select compiled Performance support |

Use `guppy-client <command> --help` for account creation, transaction building,
signing, submission, status and waiting, node queries, and chain graphs.
Node-reading and mutating commands require `--genesis <genesis.borsh>` containing
an out-of-band trusted genesis. The [OpenAPI contract](api/openapi.yaml) describes
the HTTP surface; [logging](src/apps/logging/README.md) describes outputs and filters.

## Run modes

| Mode | Storage | Diagnostics |
|---|---|---|
| Default | File SQLite, WAL, `synchronous=FULL` | Console and file logging |
| Debug | Process-local SQLite | Consensus and ledger console output plus file logging |
| Performance | Process-local SQLite | Auxiliary work omitted; bounded nonblocking ERROR output on stderr |

All modes use the same validation and voting rules and retain the live engine and
queued traffic through sleep. File-backed application data does not provide private
consensus crash recovery. Never erase ledger state to manufacture a fork.
Timing reports declare bounds; they do not measure cross-node synchronization.

## Repository layout

| Path | Responsibility |
|---|---|
| `docs/consensus/` | Normative protocol pseudocode |
| `manifests/` | Public protocol, payload and proof catalogs |
| `api/` | HTTP and response schemas |
| `src/core/` | Canonical types, cryptography and wire frames |
| `src/consensus/` | Host ABI, registry, protocol engines and verifiers |
| `src/runtime/` | State, execution, persistence, scheduling, API and transport |
| `src/apps/` | Node, client, SDK, logging and simulator |
| `scripts/` | Demo and performance orchestration |
| `tests/fixtures/` | Canonical configuration, genesis and transaction inputs |

The registry alone imports concrete protocols; runtime uses opaque contracts.
Detailed guides:

| Topic | Document |
|---|---|
| Protocol ABI, registry features and extension steps | [Consensus integration](src/consensus/README.md) |
| Scheduling, backpressure, transport, state and snapshots | [Runtime ownership](src/runtime/README.md) |
| Guppy rules, timing, configuration and tests | [Guppy implementation](src/consensus/guppy/README.md) |
| Goldfish rules, proposal validation and configuration | [Goldfish implementation](src/consensus/goldfish/README.md) |
| Filters, outputs and diagnostic loss limits | [Logging](src/apps/logging/README.md) |
| AWS commands and measurement validity | [AWS experiments](docs/experiments/aws.md) |

## Verification

Run the following checks from the repository root:

```text
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked --offline -- -D warnings
cargo test --workspace --all-targets --locked --offline
cargo clippy --workspace --all-targets --all-features --locked --offline -- -D warnings
cargo test --workspace --all-targets --all-features --locked --offline
cargo check -p guppy-node --no-default-features --locked --offline
cargo check -p consensus-registry --no-default-features --features verifier-only-guppy --locked --offline
cargo check -p consensus-registry --no-default-features --features verifier-only-goldfish --locked --offline
python -m unittest discover -s scripts/tests
git diff --check
```

Run verifier-only checks separately because Cargo unifies features within each
invocation. Process tests exercise signed transfers, peer SYNC and retained sleep
in Debug mode. The simulator oracle checks overlapping public ancestry by block
height across decision positions; disjoint retained suffixes provide no comparison.
Passing tests are executable evidence, not full coverage, formal
safety or crash-consistency evidence. Record revision, run mode, command and metric
when reporting experiments. See [AGENTS.md](AGENTS.md) for contribution rules.
