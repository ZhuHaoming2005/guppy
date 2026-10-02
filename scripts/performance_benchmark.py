#!/usr/bin/env python3
"""Run low-overhead GUPPY throughput, latency, and recovery experiments."""

from __future__ import annotations

import os
import platform
import sys
from datetime import datetime, timezone

from common import performance as perf
from common.artifact_io import file_sha256, write_csv, write_json


def main(arguments: list[str] | None = None) -> int:
    args = perf.parse_args(arguments)
    protocols, sizes = perf.validate_args(args)
    configuration = perf.benchmark_configuration(args, protocols, sizes)
    perf.validate_manifests()
    binary = perf.performance_binary(args.skip_build, args.node_binary)
    binary_sha256 = file_sha256(binary)
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    output = (args.resume or args.output or perf.ROOT / "out" / timestamp).resolve()
    metadata_path = output / "metadata.json"
    if args.resume:
        if not metadata_path.is_file():
            raise perf.BenchmarkError(f"resume metadata is missing: {metadata_path}")
        try:
            metadata = perf.read_json(metadata_path)
        except (OSError, ValueError) as error:
            raise perf.BenchmarkError(f"cannot read resume metadata: {error}") from error
        perf.validate_resume(metadata, args, protocols, sizes, binary_sha256)
        summaries, blocks, timeline, completed = perf.completed_results(output)
        history = metadata.setdefault("resume_history", [])
        resume_event = {
            "resumed_at": datetime.now(timezone.utc).isoformat(),
            "command": sys.argv,
        }
        if metadata.get("failure"):
            resume_event["previous_failure"] = metadata["failure"]
            resume_event["previous_failed_at"] = metadata.get("failed_at")
        history.append(resume_event)
        for key in ("completed_at", "failed_at", "failure"):
            metadata.pop(key, None)
        print(f"resuming {output}: {len(completed)} valid cases already complete")
    else:
        output.mkdir(parents=True, exist_ok=False)
        metadata = {
            "started_at": datetime.now(timezone.utc).isoformat(),
            "command": sys.argv,
            "configuration": vars(args)
            | configuration
            | {"node_binary": str(binary)},
            "method": {
                "transaction_bytes": args.transaction_bytes,
                "load": "signed and JSON-encoded before validator startup; one funded sender per block position keeps queued nonce chains contiguous; fixed prepared bodies replayed by persistent connections; exact bodies retried on backpressure",
                "window": "warmup and measurement use committed block counts; per-node end is the exact Nth authoritative commit, excluding polling overshoot",
                "protocol_parameters": "protocol-owned experiment.json presets; no timeout or checkpoint overrides",
                "throughput": "median awake non-ingress validator committed transaction rate over per-node process-monotonic windows",
                "latency": "same-node slot start to authoritative ledger commit return",
                "recovery": "optional mid-window admin sleep/wake using each protocol's lifecycle contract; one-second node throughput retained",
                "agreement": "at least the protocol progress quorum of awake validators must remain within two committed blocks of the median non-ingress reference; outliers remain reported",
            },
            "environment": {
                "platform": platform.platform(),
                "processor": platform.processor(),
                "cpu_count": os.cpu_count(),
                "node_binary_sha256": binary_sha256,
            },
            "git": perf.git_metadata(),
        }
        summaries = []
        blocks = []
        timeline = []
        completed = set()
    write_json(metadata_path, metadata, default=str)
    try:
        for protocol in protocols:
            sleeps = args.sleep_bound if perf.PROTOCOLS[protocol].sleepy else 0
            sleep_nodes = perf.selected_sleep_nodes(args, protocol)
            for block_size in sizes:
                for repeat in range(1, args.repeats + 1):
                    name = f"{protocol}-f{args.faults}-s{sleeps}-tx{block_size}-r{repeat}"
                    key = (protocol, args.faults, sleeps, block_size, repeat)
                    if key in completed:
                        print(f"[skip] {name}")
                        continue
                    print(f"[{datetime.now().isoformat(timespec='seconds')}] {name}")

                    def attempt(_: int) -> perf.CaseResult:
                        case_root, attempt_number = perf.next_case_root(output, name)
                        return perf.run_case(
                            args,
                            binary,
                            protocol,
                            sleeps,
                            block_size,
                            repeat,
                            name,
                            sleep_nodes,
                            case_root,
                            attempt_number,
                        )

                    summary, case_blocks, case_timeline = perf.retry_case(
                        name, args.case_retries, attempt
                    )
                    summaries.append(summary)
                    blocks += case_blocks
                    timeline += case_timeline
                    completed.add(key)
                    write_csv(output / "summary.csv", summaries)
                    write_csv(output / "aggregate.csv", perf.aggregate(summaries))
                    write_csv(output / "blocks.csv", blocks)
                    write_csv(output / "timeline.csv", timeline)
                    print(
                        f"  throughput={summary['throughput_tps']:.2f} tx/s "
                        f"latency_mean={summary['latency_mean_ms']:.2f} ms "
                        f"latency_boundary={summary['latency_boundary']} "
                        f"supply={summary['supply_tps']:.2f} tx/s"
                    )
                    if summary["outlier_nodes"] != "[]":
                        print(f"  awake outliers={summary['outlier_nodes']}")
    except BaseException as error:
        metadata["failed_at"] = datetime.now(timezone.utc).isoformat()
        metadata["failure"] = str(error)
        write_json(metadata_path, metadata, default=str)
        raise
    metadata["completed_at"] = datetime.now(timezone.utc).isoformat()
    metadata["case_count"] = len(completed)
    write_json(metadata_path, metadata, default=str)
    print(f"results: {output}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (perf.BenchmarkError, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        raise SystemExit(2) from error
