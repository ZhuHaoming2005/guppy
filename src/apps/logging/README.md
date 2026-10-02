# Diagnostic logging

`app-logging` owns file opening, output formatting, and independent console/file
filters. Executables own run-mode policy and writer lifetimes; protocols own
message metadata. `consensus-api` shares message formatting and bounded display
deduplication. Broadcasts emit one `broadcast` line; unicasts retain `sending`
and the recipient. Ledger finalization reports block height, not ledger revision.
Diagnostic logs are not protocol state or proof of finality.

## Outputs and filters

Console diagnostics go to stderr; CLI results use stdout. Files are appended
without ANSI colors or automatic rotation:

- Node: `logs/node.log` beside the node configuration file.
- Client: `logs/client.log` beside the supplied genesis file, or under the
  working directory when no genesis file is supplied.

Each variable accepts a `tracing_subscriber::EnvFilter` expression. An unset or
invalid value falls back to the executable's default. `RUST_LOG` is not read.

| Environment variable | Default |
|---|---|
| `GUPPY_CONSOLE_LOG` | Default mode: `off,guppy_node=info,dataplane=info,ledger_console=info`; Debug: `off,consensus_console=info,ledger_console=info` |
| `GUPPY_FILE_LOG` | Default mode: `info,consensus_console=off`; Debug: INFO globally, DEBUG for consensus, node, runtime host/transport, execution, dataplane, and store |
| `GUPPY_CLIENT_CONSOLE_LOG` | `warn` |
| `GUPPY_CLIENT_FILE_LOG` | `warn,guppy_client=debug,client_sdk=debug` |

Node Performance mode disables logging entirely, ignores filter overrides, and
creates no log directory, file, or worker. Node file-opening errors fail startup;
the client warns and continues with stderr when its file cannot be opened.

Targets follow their owning crates: `guppy_node`, `dataplane::runtime`,
`dataplane::peers`, `runtime_host`, and `runtime_transport`. The separate
`consensus_console` and `ledger_console` targets select human-readable displays.
For example, in PowerShell:

```powershell
$env:GUPPY_FILE_LOG = 'info,dataplane=debug,consensus_console=off'
$env:GUPPY_CONSOLE_LOG = 'off,consensus_console=info,ledger_console=info'
```

## Writing and shutdown

The node uses separate `tracing-appender` workers for stderr and its file, each
with a 1024-entry lossy queue. A full queue drops new records without blocking
consensus or the other output. This bounds queued record count, not byte size;
formatting and enqueueing still run on the caller. Drop counts are not currently
reported by the application.

The main function retains both `WorkerGuard`s until the runtime ends. Normal
shutdown attempts to drain pending logs within the library's bounded shutdown
waits; blocked outputs and forced termination can lose records. Logs are
best-effort diagnostics, not a durable audit trail. The short-lived client uses
synchronous writers and needs no background shutdown guard.
