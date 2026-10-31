# Local experiments

Run from the repository root with Rust 1.99+, Python 3.11+ and `cryptography`.
See [build instructions and run modes](../../README.md#build) and the
[AWS workflow](aws.md) for remote experiments.

## Demo and client

Choose one workflow:

```text
python scripts/demo.py
python scripts/demo.py --protocol guppy --launch console
python scripts/demo.py --protocol guppy --prepare-only
```

The first opens interactive setup and a client menu; exiting the menu offers to
stop the validators. The second prepares and launches Debug nodes without opening
the client menu. The third only prepares `run/`. Each preparation builds release
binaries and generates genesis, identities, TLS material and node configuration.
Select `goldfish` for the other protocol; `--launch silent` runs without console output.

`--skip-build` reuses compatible release binaries. Preparation replaces an existing
`run/` only after confirmation, or with `--force`; it is not a resume operation.
Preserve needed data before replacement. Process cleanup uses Windows process
handles, Linux pidfds, or macOS 15+ libproc audit-token signaling.

Start an individual prepared node with `guppy-node --config <node.toml> --debug`.
Use `--check-config` instead of `--debug` to validate without starting.
`guppy-node --help` lists genesis/key generation and protocol-catalog options.
Use `guppy-client <command> --help` for accounts, transactions and node queries.
Node-reading and mutating client commands require `--genesis <genesis.borsh>`
containing an out-of-band trusted genesis. See the [HTTP contract](../../api/openapi.yaml)
and [logging guide](../../src/apps/logging/README.md).

## Benchmarks

```text
python scripts/performance_benchmark.py --protocol guppy --block-sizes 100 500 1000
python scripts/performance_benchmark.py --protocol all --mode debug
```

Benchmarks default to Performance; `--mode debug` rebuilds with diagnostics.
Both local and AWS benchmarks default to block capacities `100 500 1000`,
preserving list order. Use `--help` for committee, timing, workload and output options.
Case preparation checks the selected mode and measurement endpoint; results record
the mode. `--skip-build` requires the corresponding feature build.

Use a fresh output directory for a new series. `--resume <output>` requires matching
arguments, effective batch sizes, genesis limits and node binary hash; incomplete
records are rejected. Keep experiment outputs separate from ledger data you need
to preserve. Timing reports are declarations, not synchronization measurements;
local results do not establish AWS or production performance.
