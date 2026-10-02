"""Shared setup, process and log mechanics; schedules stay in their scripts."""

from __future__ import annotations

import json
import os
import shlex
import socket
import subprocess
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from common.artifact_io import read_json, write_json
from common.experiment_setup import local_worker_budget
from common.process_identity import stop_record

PROCESS_STOP_TIMEOUT_SECONDS = 10
DEFAULT_PUBLIC_PORT = 18000
DEFAULT_ADMIN_PORT = 18100
DEFAULT_P2P_PORT = 19000


def run_captured_command(
    arguments: list[str],
    *,
    cwd: Path,
    capture_json: bool,
    error_type: type[Exception],
    show_command: bool = False,
) -> Any:
    display = subprocess.list2cmdline(arguments) if os.name == "nt" else shlex.join(arguments)
    if show_command:
        print(f"\n> {display}")
    completed = subprocess.run(
        arguments,
        cwd=cwd,
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=capture_json or not show_command,
        check=False,
    )
    if completed.returncode != 0:
        details = ((completed.stderr or completed.stdout) or "").strip()
        raise error_type(
            f"Command failed with exit code {completed.returncode}: {display}\n{details}"
        )
    if not capture_json:
        return None
    try:
        return json.loads(completed.stdout)
    except json.JSONDecodeError as error:
        raise error_type(
            f"Command did not return valid JSON: {display}\n{completed.stdout}"
        ) from error


def occupied_node_ports(node_count: int) -> list[int]:
    occupied = []
    for base in (DEFAULT_PUBLIC_PORT, DEFAULT_ADMIN_PORT, DEFAULT_P2P_PORT):
        for node_id in range(1, node_count + 1):
            port = base + node_id
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                probe.settimeout(0.1)
                if probe.connect_ex(("127.0.0.1", port)) == 0:
                    occupied.append(port)
    return occupied


def ensure_release_binaries(
    skip_build: bool,
    repository_root: Path,
    run_command: Callable[..., Any],
    error_type: type[Exception],
) -> None:
    release_root = repository_root / "target" / "release"
    suffix = ".exe" if os.name == "nt" else ""
    node = release_root / f"guppy-node{suffix}"
    client = release_root / f"guppy-client{suffix}"
    if not skip_build:
        run_command(
            [
                "cargo", "build", "-p", "guppy-node", "--release",
                "--locked",
            ],
            cwd=repository_root,
        )
        run_command(
            [
                "cargo", "build", "-p", "guppy-client", "--release", "--all-features",
                "--locked",
            ],
            cwd=repository_root,
        )
    if not node.is_file() or not client.is_file():
        raise error_type(f"target/release does not contain {node.name} or {client.name}")
    completed = subprocess.run(
        [str(node), "--help"],
        cwd=repository_root,
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=True,
        check=False,
    )
    if completed.returncode != 0 or "--debug" not in completed.stdout:
        raise error_type(
            f"{node} is not the ordinary debug-capable node build; "
            "rerun without --skip-build"
        )


def node_config(
    node_id: int,
    node_count: int,
    max_chain_items: int,
    tls_fingerprints: dict[int, str],
    *,
    absolute_timing: bool = False,
) -> str:
    execution_workers, runtime_workers = local_worker_budget(node_count)
    lines = [
        'mode = "validator"',
        f"node_id = {node_id}",
        'genesis = "../genesis.json"',
        'data_dir = "data"',
        'identity_key = "identity.json"',
        f'public_listen = "127.0.0.1:{DEFAULT_PUBLIC_PORT + node_id}"',
        f'admin_listen = "127.0.0.1:{DEFAULT_ADMIN_PORT + node_id}"',
        f'p2p_listen = "127.0.0.1:{DEFAULT_P2P_PORT + node_id}"',
    ]
    if absolute_timing:
        lines.extend([
            "", "[absolute_timing]", 'report = "../timing.json"',
            "monitor_interval_ms = 1000",
        ])
    lines.extend([
        "", "[transport]",
        'trust_anchor = "tls/ca.pem"',
        'certificate_chain = "tls/node-cert.pem"',
        'private_key = "tls/node-key.pem"',
    ])
    for peer_id in range(1, node_count + 1):
        if peer_id == node_id:
            continue
        lines.extend([
            "", "[[peers]]", f"node_id = {peer_id}",
            f'endpoint = "https://127.0.0.1:{DEFAULT_P2P_PORT + peer_id}"',
            'tls_server_name = "localhost"',
            f'tls_leaf_sha256 = "{tls_fingerprints[peer_id]}"',
        ])
    lines.extend([
        "", "[resources]",
        f"execution_workers = {execution_workers}", f"runtime_workers = {runtime_workers}",
        "max_pending_transactions = 100",
        "max_candidates_per_spend_key = 4", "max_delivery_items_per_batch = 8",
        "max_pending_protocol_sends_per_peer = 128", "p2p_outbound_queue_bound = 128",
        "p2p_inbound_connection_limit = 128",
        "p2p_inbound_connection_limit_per_peer = 4",
        f"max_chain_items = {max_chain_items}", "api_concurrency_limit = 32", "",
        "[development]", "allow_lifecycle_management = true", "",
    ])
    return "\n".join(lines)


def stop_tracked_processes(
    pid_file: Path, error_type: type[Exception], *, quiet: bool = False
) -> None:
    if not pid_file.is_file():
        if not quiet:
            print("No tracked node processes were found.")
        return
    try:
        records = read_json(pid_file)
    except (OSError, json.JSONDecodeError) as error:
        raise error_type(f"Cannot read {pid_file}: {error}") from error
    remaining_records = []
    failures = []
    for record in records:
        try:
            stopped = stop_record(record, PROCESS_STOP_TIMEOUT_SECONDS)
            if not quiet:
                action = "Stopped node" if stopped else "Discarded stale record for node"
                print(f"{action} {record['node_id']}, PID={record['pid']}")
        except (OSError, ValueError, KeyError) as error:
            remaining_records.append(record)
            failures.append(f"Node {record.get('node_id')}, PID={record.get('pid')}: {error}")
    if remaining_records:
        write_json(pid_file, remaining_records)
        raise error_type("Could not stop all tracked nodes:\n" + "\n".join(failures))
    pid_file.unlink(missing_ok=True)


def wait_ready(
    node_ids: tuple[int, ...],
    endpoint: Callable[[int], str],
    client_json: Callable[..., Any],
    error_type: type[Exception],
    timeout: float,
) -> None:
    deadline = time.monotonic() + timeout
    pending = set(node_ids)
    errors: dict[int, str] = {}
    while pending and time.monotonic() < deadline:
        for node_id in sorted(pending):
            try:
                status = client_json(["node", "status", "--node", endpoint(node_id)])
                # Runtime readiness includes the protocol rejoin boundary.
                if status.get("ready") is True:
                    pending.remove(node_id)
            except (error_type, OSError, KeyError, ValueError) as error:
                errors[node_id] = str(error)
        if pending:
            time.sleep(0.2)
    if pending:
        details = "; ".join(
            f"node {node}: {errors.get(node, 'not ready')}" for node in sorted(pending)
        )
        raise error_type(f"Timed out waiting for nodes to become ready: {details}")
