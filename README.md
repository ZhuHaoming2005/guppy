# guppy

guppy is a Rust research workspace implementing the Guppy and Goldfish sleepy
consensus protocols. It includes deterministic engines, authenticated peer
transport, a batch ledger, a node, a client and local experiment scripts.

## Protocols

| Protocol | Specification | Sleep and confirmation |
|---|---|---|
| Guppy | [Pseudocode](docs/consensus/guppy.md), paper Algorithms 3–4 | Retains engine and inbox; wakes at odd-slot boundaries; quorum `ceil((n + f + 1) / 2)` |
| Goldfish | [Pseudocode](docs/consensus/goldfish.md), original Algorithms 1–4, §5 and Appendix E | Previous-slot signed votes with resolved ancestry; equivocal voters have zero support; retains engine and inbox; DREAMY reception and forwarding continue until Confirm; fast threshold `ceil(n * (3/4 + epsilon/2) * p_v)` |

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
Local and AWS benchmarks use `--block-sizes` with the shared default
`100 500 1000`; explicit lists preserve the supplied order.
Use each script's `--help` for committee sizes, timing, output and workload options.
Performance scripts default to `--mode performance`; `--mode debug` rebuilds
with diagnostics and records the mode in results. With `--skip-build`, supply
a binary compiled with the selected feature above.
Scripts verify both the selected mode and the compiled measurement endpoint
before preparing cases. CSV results retain the mode, including aggregates.
Benchmark `--resume <output>` requires matching arguments, effective batch sizes,
Genesis limits and node binary hash; incomplete configuration records are rejected.
For a single-AZ AWS experiment with five validators and a separate controller,
see the [AWS experiment workflow](docs/experiments/aws.md). The controller reuses
the same load and measurement code. `experiment` builds before creating the
fleet, deploys, submits a controller systemd job, collects a packed archive and
requests EC2 termination on success. Failed or detached experiments retain the fleet.
`run --detach`, `status` and `collect` support reconnecting without rerunning
cases; these separately managed runs require explicit EC2 termination.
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

The registry is the only production component importing concrete protocols.
Runtime code uses opaque protocol contracts. Read the
[consensus guide](src/consensus/README.md), [runtime guide](src/runtime/README.md),
[Guppy implementation notes](src/consensus/guppy/README.md), and
[Goldfish implementation notes](src/consensus/goldfish/README.md) for ownership,
timing and evidence boundaries.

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
