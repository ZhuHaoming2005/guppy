# Guppy

A Rust research workspace for the Guppy and Goldfish sleepy consensus protocols,
with deterministic engines, authenticated transport, a batch ledger, node/client
tools and experiment scripts. This is not a production system or a formal proof.

| Protocol | Specification | Implementation guide |
|---|---|---|
| Guppy | [Algorithms 3–4](docs/consensus/guppy.md) | [Rules, configuration and tests](src/consensus/guppy/README.md) |
| Goldfish | [Algorithms 1–4 with optimistic fast confirmation](docs/consensus/goldfish.md) | [Rules, configuration and tests](src/consensus/goldfish/README.md) |

Both protocols rely on their declared synchrony and participation assumptions.
Local confirmation is separate from client receipt acceptance.

## Build

Requires Rust 1.99+. The node enables both protocols by default; the client needs
`all-verifiers` to verify both protocols' receipts. Run commands from the repository root:

```text
cargo build -p guppy-node --locked --offline
cargo build -p guppy-client --features all-verifiers --locked --offline
cargo run -p guppy-node --locked --offline -- --list-protocols
cargo run -p guppy-client --features all-verifiers --locked --offline -- --help
```

`--offline` requires cached dependencies; run `cargo fetch --locked` if needed.
Add `--release` for optimized binaries. Cargo options precede `--`; CLI arguments follow it.

## Local experiments

Requires Python 3.11+ and `cryptography`. The demo builds release binaries,
prepares genesis, identities, TLS and configuration under `run/`, then starts Debug nodes:

```text
python scripts/demo.py --protocol guppy --launch console
```

Use `--protocol goldfish` for Goldfish. An existing `run/` requires confirmation
before replacement; `--force` skips that prompt. Preserve any data you need first.
See [local experiments](docs/experiments/local.md) for preparation, client use and
benchmarks, or [AWS experiments](docs/experiments/aws.md) for fleet runs and cleanup.

## Run modes

| Mode | Storage | Diagnostics | Node build / flag |
|---|---|---|---|
| Default | File SQLite, WAL, `synchronous=FULL` | Console and file logs | Default build / no mode flag |
| Debug | Process-local SQLite | Consensus and ledger output plus file logs | Default build / `--debug` |
| Performance | Process-local SQLite | Auxiliary work omitted; bounded nonblocking ERROR stderr | `--features performance` / `--performance` |

Debug measurements additionally require `--features benchmark`. Switching between
Performance and the other modes requires rebuilding; experiment scripts select the build.
All modes use identical validation/voting rules and retain the live engine and
queued traffic through sleep. File-backed data does not provide private consensus
crash recovery. Never erase ledger state to manufacture a fork. Timing reports
declare bounds; they do not measure cross-node synchronization.

## Repository and documentation

The registry alone imports concrete protocols; runtime uses opaque contracts.
Protocol pseudocode is normative; tests provide executable evidence, not proof.

| Path / guide | Contents |
|---|---|
| [Consensus integration](src/consensus/README.md) | Host ABI, registry features, protocol extension and client acceptance |
| [Runtime ownership](src/runtime/README.md) | Scheduling, execution, storage, transport and component benchmarks |
| [Logging](src/apps/logging/README.md) | Outputs, filters and diagnostic loss limits |
| [Local experiments](docs/experiments/local.md) / [AWS experiments](docs/experiments/aws.md) | Demo, benchmarks, results and cleanup |
| [API](api/openapi.yaml) | HTTP contract; response schemas in `api/` |
| [Manifests](manifests/) | Frozen protocol, payload and proof catalogs |
| `src/core/` / `src/apps/` | Canonical types, crypto, wire / node, client, SDK, logging, simulator |
| [Test fixtures](tests/fixtures/) | Canonical configuration, genesis and transaction inputs |
| [Repository guide](AGENTS.md) | Ownership boundaries, contribution rules and [verification commands](AGENTS.md#verification) |
