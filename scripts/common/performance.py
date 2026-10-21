#!/usr/bin/env python3
"""Shared low-overhead load, cluster, measurement, and result mechanics.

The orchestrator does all signing and JSON encoding before validators start.
During a measured run, a small fixed set of workers only streams prepared HTTP
request bodies over persistent connections. Measurements come from each node's
process-monotonic benchmark counters, never from client polling.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import http.client
import json
import math
import os
import statistics
import struct
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO, Callable, Iterable

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
except ImportError as error:  # pragma: no cover - host setup failure.
    raise SystemExit(
        "performance_benchmark.py requires cryptography; run "
        "'python -m pip install cryptography'"
    ) from error

from common.artifact_io import (
    read_csv,
    write_csv,
    write_json,
    write_text,
)
from common import experiment_setup as setup
from common.protocol_definitions import PROTOCOLS, protocol_parameters, validate_compiled_presets
from common.tls_material import generate_tls_material


ROOT = Path(__file__).resolve().parents[2]
RELEASE = ROOT / "target" / "release"
CHAIN_ID = bytes.fromhex("47" * 32)
HASH_PREFIX = b"GUPPY\0"
MAX_BLOCK_TRANSACTIONS = 0xFFFF_FFFF
MAX_TRANSACTION_BATCH_ITEMS = 10_000
MAX_TRANSACTION_LIFETIME = 10_000_000
MAX_SAMPLE_PAGE = 65_536
DEFAULT_PHASE_BLOCKS = 50
DEFAULT_TRANSACTION_BYTES = 250
DEFAULT_PENDING_BLOCKS = 8
MIN_TRANSACTION_BYTES = 196
MAX_MEMO_BYTES = 256
MAX_BLOCK_SPREAD = 2
MIN_FULL_BLOCK_RATIO = 0.98
MIN_LATENCY_COVERAGE = 0.99
MAX_RECOVERY_MANIFEST_ENTRIES = 1024
MAX_PENDING_BLOCKS = 8
P2P_PROTOCOL_QUEUE = 128
P2P_FRAME_QUEUE = 128
LOAD_RETRY_INITIAL_SECONDS = 0.05
LOAD_RETRY_MAX_SECONDS = 0.2
SPOOL_HEADER = struct.Struct("!I")


class BenchmarkError(RuntimeError):
    """A benchmark precondition, process, load, or measurement failure."""

    def __init__(self, message: str, *, retryable: bool = True) -> None:
        super().__init__(message)
        self.retryable = retryable


def domain_hash(domain: str, payload: bytes) -> bytes:
    name = domain.encode("ascii")
    digest = hashlib.sha256()
    digest.update(HASH_PREFIX)
    digest.update(len(name).to_bytes(2, "big"))
    digest.update(name)
    digest.update(len(payload).to_bytes(8, "big"))
    digest.update(payload)
    return digest.digest()


def derived_seed(seed: str, purpose: str) -> bytes:
    return hashlib.sha256(f"guppy-performance:{seed}:{purpose}".encode()).digest()


def raw_public_key(key: Ed25519PrivateKey | X25519PrivateKey) -> bytes:
    return key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


@dataclass(frozen=True)
class Account:
    key: Ed25519PrivateKey
    public_key: bytes
    address: bytes


def accounts(seed: bytes, count: int) -> list[Account]:
    result = []
    for index in range(count):
        key = Ed25519PrivateKey.from_private_bytes(
            hashlib.sha256(seed + index.to_bytes(8, "little")).digest()
        )
        public_key = raw_public_key(key)
        result.append(Account(key, public_key, domain_hash("account/address", public_key)))
    return result


class TransactionStream:
    def __init__(self, funded: list[Account], transaction_bytes: int) -> None:
        if not funded:
            raise BenchmarkError("each load worker needs at least one funded account")
        memo_size = transaction_bytes - MIN_TRANSACTION_BYTES
        if not 0 <= memo_size <= MAX_MEMO_BYTES:
            raise BenchmarkError(
                f"transaction bytes must be in {MIN_TRANSACTION_BYTES}..="
                f"{MIN_TRANSACTION_BYTES + MAX_MEMO_BYTES}"
            )
        self.accounts = funded
        self.memo = bytes(memo_size)
        self.sequence = 0

    def build(self, count: int) -> list[bytes]:
        result = []
        for _ in range(count):
            account = self.accounts[self.sequence % len(self.accounts)]
            nonce = self.sequence // len(self.accounts)
            self.sequence += 1
            unsigned = b"".join(
                (
                    CHAIN_ID,
                    account.public_key,
                    account.address,
                    (1).to_bytes(16, "little"),
                    nonce.to_bytes(8, "little"),
                    MAX_TRANSACTION_LIFETIME.to_bytes(8, "little"),
                    len(self.memo).to_bytes(4, "little"),
                    self.memo,
                )
            )
            signature = account.key.sign(domain_hash("transaction/sign", unsigned))
            result.append(unsigned + signature)
        return result


def encode_batch(transactions: Iterable[bytes]) -> bytes:
    return json.dumps(
        {
            "transactions": [
                {"transaction_borsh": transaction.hex()} for transaction in transactions
            ],
        },
        separators=(",", ":"),
    ).encode()


def write_spool(
    path: Path, stream: TransactionStream, transaction_count: int, batch_size: int
) -> int:
    requests = 0
    remaining = transaction_count
    with path.open("xb", buffering=1024 * 1024) as output:
        while remaining:
            count = min(batch_size, remaining)
            payload = encode_batch(stream.build(count))
            output.write(SPOOL_HEADER.pack(len(payload)))
            output.write(payload)
            requests += 1
            remaining -= count
    return requests


def read_spool_record(source: BinaryIO) -> bytes | None:
    header = source.read(SPOOL_HEADER.size)
    if not header:
        return None
    if len(header) != SPOOL_HEADER.size:
        raise BenchmarkError("prepared request spool has a truncated header")
    size = SPOOL_HEADER.unpack(header)[0]
    payload = source.read(size)
    if len(payload) != size:
        raise BenchmarkError("prepared request spool has a truncated request")
    return payload


def transaction_batch_size(block_size: int, configured: int | None) -> int:
    if configured is not None:
        return configured
    for candidate in range(min(block_size, MAX_TRANSACTION_BATCH_ITEMS), 0, -1):
        if block_size % candidate == 0:
            return candidate
    raise AssertionError("positive block size has no transaction batch divisor")


def run_checked(arguments: list[str], cwd: Path = ROOT) -> str:
    completed = subprocess.run(
        arguments,
        cwd=cwd,
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=True,
        check=False,
    )
    if completed.returncode:
        raise BenchmarkError(
            f"command failed ({completed.returncode}): "
            f"{subprocess.list2cmdline(arguments)}\n{completed.stderr or completed.stdout}"
        )
    return completed.stdout


MODE_FEATURES = {"performance": "performance", "debug": "benchmark"}


def performance_binary(skip_build: bool, requested: Path | None, *, mode: str = "performance") -> Path:
    binary = (requested or RELEASE / setup.binary_name("guppy-node")).resolve()
    if not skip_build:
        run_checked(
            [
                "cargo",
                "build",
                "-p",
                "guppy-node",
                "--release",
                "--features",
                MODE_FEATURES[mode],
                "--locked",
                "--offline",
            ]
        )
    if not binary.is_file():
        raise BenchmarkError(f"performance node binary does not exist: {binary}")
    help_text = run_checked([str(binary), "--help"])
    other_mode = "debug" if mode == "performance" else "performance"
    if (f"--{mode}" not in help_text or f"--{other_mode}" in help_text
            or "/performance/samples" not in help_text):
        raise BenchmarkError(f"{binary} lacks --{mode} benchmark support; rebuild with --features {MODE_FEATURES[mode]}")
    return binary


@dataclass(frozen=True)
class Layout:
    root: Path
    endpoints: list[str]
    pending_capacity: int
    funded_accounts: list[Account]


def pending_pool_blocks(
    protocol: str, faults: int, sleeps: int, block_size: int,
    pending_blocks: int, batch_size: int,
) -> int:
    depth = int(protocol_parameters(protocol, faults=faults, sleeps=sleeps)["confirmation_depth"])
    blocks = depth + max(pending_blocks, (2 * batch_size + block_size - 1) // block_size)
    if blocks * block_size > 0xFFFF_FFFF:
        raise BenchmarkError("pending transaction capacity exceeds u32")
    return blocks


def resource_lines(
    pending_capacity: int, pending_blocks: int, node_count: int,
    worker_budget: tuple[int, int] | None = None, *, candidate_blocks: int,
) -> list[str]:
    execution_workers, runtime_workers = worker_budget or setup.local_worker_budget(node_count)
    return [
        "",
        "[resources]",
        f"execution_workers = {execution_workers}",
        f"runtime_workers = {runtime_workers}",
        f"max_pending_transactions = {pending_capacity}",
        f"max_candidates_per_spend_key = {candidate_blocks}",
        f"max_delivery_items_per_batch = {max(8, pending_blocks * 2)}",
        f"max_pending_protocol_sends_per_peer = {P2P_PROTOCOL_QUEUE}",
        f"p2p_outbound_queue_bound = {P2P_FRAME_QUEUE}",
        f"p2p_inbound_connection_limit = {max(128, node_count * 4)}",
        "p2p_inbound_connection_limit_per_peer = 4",
        "max_chain_items = 64",
        "api_concurrency_limit = 64",
    ]


def protocol_payload_limit(block_bytes: int) -> int:
    """Budget each frame; larger proposal views use protocol-owned partitions."""
    maximum = max(4_194_304, block_bytes * 2)
    if maximum > 0xFFFF_FFFF:
        raise BenchmarkError("derived protocol payload limit exceeds u32")
    return maximum


def consensus_limits(
    maximum_transactions: int, transaction_bytes: int, node_count: int
) -> dict[str, int | str]:
    maximum_block_bytes = max(
        1_048_576, maximum_transactions * (transaction_bytes + 64) + 4096
    )
    maximum_protocol_bytes = protocol_payload_limit(maximum_block_bytes)
    maximum_sync_bytes = max(8_388_608, maximum_protocol_bytes)
    return {
        "max_tx_bytes": 4096,
        "max_memo_bytes": MAX_MEMO_BYTES,
        "max_transactions_per_block": maximum_transactions,
        "max_block_bytes": maximum_block_bytes,
        "max_tx_lifetime_blocks": str(MAX_TRANSACTION_LIFETIME),
        "max_certificate_signers": node_count,
        "max_protocol_payload_bytes": maximum_protocol_bytes,
        "max_sync_object_bytes": str(maximum_sync_bytes),
        "max_sync_session_bytes": str(maximum_sync_bytes * 2),
        "max_sync_chunk_bytes": 65_536,
        "max_recovery_manifest_entries": MAX_RECOVERY_MANIFEST_ENTRIES,
    }


def prepare_case(
    case_root: Path,
    protocol: str,
    faults: int,
    sleeps: int,
    maximum_transactions: int,
    transaction_bytes: int,
    pending_blocks: int,
    batch_size: int,
    seed: str,
    public_port: int,
    p2p_port: int,
    binary: Path,
    committee_size: int | None = None,
    *,
    node_addresses: list[str] | None = None,
    worker_budget: tuple[int, int] | None = None,
    timing_reports: dict[int, dict[str, Any]] | None = None,
) -> Layout:
    definition = PROTOCOLS[protocol]
    node_count = committee_size or definition.committee(faults, sleeps)
    if node_count < definition.committee(faults, sleeps):
        raise BenchmarkError("committee-size is below the protocol minimum")
    if node_addresses is not None:
        if len(node_addresses) != node_count or len(set(node_addresses)) != node_count:
            raise BenchmarkError("remote addresses must uniquely cover the committee")
        if timing_reports is None or set(timing_reports) != set(range(1, node_count + 1)):
            raise BenchmarkError("remote experiments require each node's timing report")
    if worker_budget is not None and min(worker_budget) <= 0:
        raise BenchmarkError("worker counts must be positive")
    endpoint = lambda node, port: (
        f"{node_addresses[node - 1]}:{port}" if node_addresses is not None
        else f"127.0.0.1:{port + node}"
    )
    pool_blocks = pending_pool_blocks(
        protocol, faults, sleeps, maximum_transactions, pending_blocks, batch_size,
    )
    pending_capacity = maximum_transactions * pool_blocks
    case_root.mkdir(parents=True, exist_ok=False)
    # One sender per block position keeps every queued nonce chain contiguous.
    funded = accounts(derived_seed(seed, "accounts"), maximum_transactions)
    ca_pem, tls = generate_tls_material(seed, node_count)
    identities = []
    for node_id in range(1, node_count + 1):
        node_root = case_root / f"node-{node_id}"
        tls_root = node_root / "tls"
        tls_root.mkdir(parents=True)
        certificate, private_key, _fingerprint = tls[node_id]
        (tls_root / "ca.pem").write_bytes(ca_pem)
        (tls_root / "node-cert.pem").write_bytes(certificate)
        (tls_root / "node-key.pem").write_bytes(private_key)
        ed_seed = derived_seed(seed, f"validator-{node_id}-ed25519")
        x_seed = derived_seed(seed, f"validator-{node_id}-x25519")
        identity = {
            "kind": "VALIDATOR_IDENTITY",
            "node_id": node_id,
            "ed25519_seed_hex": ed_seed.hex(),
            "ed25519_public_key": raw_public_key(
                Ed25519PrivateKey.from_private_bytes(ed_seed)
            ).hex(),
            "x25519_seed_hex": x_seed.hex(),
            "x25519_public_key": raw_public_key(
                X25519PrivateKey.from_private_bytes(x_seed)
            ).hex(),
        }
        identities.append(identity)
        write_json(node_root / "identity.json", identity)

    genesis = setup.genesis_envelope(
        chain_id=CHAIN_ID.hex(),
        members=[
            {
                "node_id": identity["node_id"],
                "ed25519_public_key": identity["ed25519_public_key"],
                "x25519_public_key": identity["x25519_public_key"],
            }
            for identity in identities
        ],
        initial_accounts=[
            {"address": account.address.hex(), "balance": "1", "next_nonce": "0"}
            for account in funded
        ],
        consensus_critical_limits=consensus_limits(
            maximum_transactions, transaction_bytes, node_count
        ),
        manifest={
            "protocol_id": definition.protocol_id,
            "epoch": "1",
            "fault_bound_f": faults,
            "sleep_bound_s": sleeps if definition.sleepy else 0,
            "protocol_params": protocol_parameters(
                protocol,
                faults=faults,
                sleeps=sleeps if definition.sleepy else 0,
                node_count=node_count,
            ),
        },
    )
    setup.provision_threshold_keys(case_root, binary, definition, genesis, run_checked)
    human_genesis = case_root / "genesis.json"
    write_json(human_genesis, genesis)
    canonical_genesis = case_root / "trusted-genesis.borsh"
    run_checked(
        [
            str(binary),
            "--build-genesis",
            str(human_genesis),
            "--genesis-output",
            str(canonical_genesis),
        ]
    )
    timing = setup.protocol_timing_report(definition)
    if timing is not None and timing_reports is None:
        write_json(case_root / "timing.json", timing)

    fingerprints = {node_id: tls[node_id][2] for node_id in range(1, node_count + 1)}
    endpoints = []
    for node_id in range(1, node_count + 1):
        endpoints.append(f"http://{endpoint(node_id, public_port)}")
        lines = [
            'mode = "validator"',
            f"node_id = {node_id}",
            'genesis = "../trusted-genesis.borsh"',
            'data_dir = "data"',
            'identity_key = "identity.json"',
            f'public_listen = "{endpoint(node_id, public_port)}"',
            f'p2p_listen = "{endpoint(node_id, p2p_port)}"',
        ]
        if timing is not None:
            lines += [
                "",
                "[absolute_timing]",
                'report = "timing.json"' if timing_reports is not None else 'report = "../timing.json"',
                "monitor_interval_ms = 1000",
            ]
        lines += [
            "",
            "[transport]",
            'trust_anchor = "tls/ca.pem"',
            'certificate_chain = "tls/node-cert.pem"',
            'private_key = "tls/node-key.pem"',
        ]
        for peer_id in range(1, node_count + 1):
            if peer_id != node_id:
                lines += [
                    "",
                    "[[peers]]",
                    f"node_id = {peer_id}",
                    f'endpoint = "https://{endpoint(peer_id, p2p_port)}"',
                    'tls_server_name = "localhost"',
                    f'tls_leaf_sha256 = "{fingerprints[peer_id]}"',
                ]
        lines += resource_lines(
            pending_capacity, pending_blocks, node_count, worker_budget,
            candidate_blocks=pool_blocks,
        )
        node_root = case_root / f"node-{node_id}"
        if timing_reports is not None:
            write_json(node_root / "timing.json", timing_reports[node_id])
        config = node_root / "node.toml"
        write_text(config, "\n".join(lines))
        # Target nodes check remote configurations after upload; check local runs here to avoid duplicate remote checks.
        if node_addresses is None:
            run_checked([str(binary), "--config", str(config), "--check-config"], node_root)
    return Layout(case_root, endpoints, pending_capacity, funded)


class Cluster:
    def __init__(self, layout: Layout, binary: Path, *, mode: str = "performance") -> None:
        self.layout = layout
        self.binary = binary
        self.mode = mode
        self.processes: list[subprocess.Popen[bytes]] = []
        self.logs: list[tuple[Path, BinaryIO]] = []

    def start(self, timeout: float) -> None:
        for node_id in range(1, len(self.layout.endpoints) + 1):
            root = self.layout.root / f"node-{node_id}"
            path = root / "benchmark-console.log"
            log = path.open("ab", buffering=0)
            try:
                process = subprocess.Popen(
                    [str(self.binary), "--config", str(root / "node.toml"), f"--{self.mode}"],
                    cwd=root,
                    stdin=subprocess.DEVNULL,
                    stdout=log,
                    stderr=subprocess.STDOUT,
                    creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
                    start_new_session=os.name != "nt",
                )
            except BaseException:
                log.close()
                raise
            self.processes.append(process)
            self.logs.append((path, log))
        deadline = time.monotonic() + timeout
        last_error = ""
        while time.monotonic() < deadline:
            self.ensure_alive()
            try:
                snapshots = snapshots_at(self.layout.endpoints, 5.0)
                expected = len(self.layout.endpoints) - 1
                if all(
                    item.get("ready") is True
                    and item.get("clock") == "PROCESS_MONOTONIC"
                    and item.get("established_peer_count") == str(expected)
                    for item in snapshots
                ):
                    return
            except BenchmarkError as error:
                last_error = str(error)
            time.sleep(0.2)
        raise BenchmarkError(f"cluster did not become ready: {last_error}")

    def ensure_alive(self) -> None:
        exited = [index for index, process in enumerate(self.processes) if process.poll() is not None]
        if not exited:
            return
        diagnostics = []
        for index in exited:
            path = self.logs[index][0]
            try:
                with path.open("rb") as source:
                    source.seek(0, os.SEEK_END)
                    source.seek(max(0, source.tell() - 16_384))
                    tail = source.read().decode(errors="replace").strip()
            except OSError as error:
                tail = str(error)
            diagnostics.append(
                f"node {index + 1} exit={self.processes[index].returncode} log={path}\n"
                f"{tail or '<empty>'}"
            )
        raise BenchmarkError("validator exited unexpectedly:\n" + "\n".join(diagnostics))

    def stop(self) -> None:
        failures = []
        for process in self.processes:
            try:
                if process.poll() is None:
                    process.terminate()
            except (OSError, subprocess.SubprocessError) as error:
                failures.append(f"PID={process.pid}: {error}")
        for process in self.processes:
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                try:
                    process.kill()
                    process.wait(timeout=5)
                except (OSError, subprocess.SubprocessError) as error:
                    failures.append(f"PID={process.pid}: {error}")
            except (OSError, subprocess.SubprocessError) as error:
                failures.append(f"PID={process.pid}: {error}")
        for path, log in self.logs:
            try:
                log.close()
            except OSError as error:
                failures.append(f"close {path}: {error}")
        if failures:
            raise BenchmarkError("cluster cleanup failed:\n" + "\n".join(failures))

    def __enter__(self) -> "Cluster":
        return self

    def __exit__(self, *_ignored: object) -> None:
        self.stop()


def json_get(url: str, timeout: float) -> dict[str, Any]:
    try:
        with urllib.request.urlopen(url, timeout=timeout) as response:
            return json.loads(response.read())
    except (OSError, ValueError, urllib.error.URLError) as error:
        raise BenchmarkError(f"GET {url} failed: {error}") from error


def parallel_get(endpoints: list[str], path: str, timeout: float) -> list[dict[str, Any]]:
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(endpoints)) as executor:
        futures = [executor.submit(json_get, endpoint + path, timeout) for endpoint in endpoints]
        return [future.result() for future in futures]


def snapshots_at(endpoints: list[str], timeout: float) -> list[dict[str, Any]]:
    return parallel_get(endpoints, "/performance/samples?after_sequence=0&limit=0", timeout)


class BatchConnection:
    def __init__(self, endpoint: str, timeout: float) -> None:
        parsed = urllib.parse.urlsplit(endpoint)
        if parsed.scheme != "http" or parsed.hostname is None or parsed.port is None:
            raise BenchmarkError(f"unsupported benchmark endpoint {endpoint}")
        self.host = parsed.hostname
        self.port = parsed.port
        self.timeout = timeout
        self.connection = self._new()

    def _new(self) -> http.client.HTTPConnection:
        return http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)

    def reset(self) -> None:
        self.connection.close()
        self.connection = self._new()

    def submit(self, payload: bytes, expected_items: int | None = None) -> bool:
        self.retry_payload = payload
        self.retry_items = expected_items
        try:
            self.connection.request(
                "POST",
                "/transactions/batch",
                payload,
                {"content-type": "application/json"},
            )
            response = self.connection.getresponse()
            body = response.read()
        except (OSError, http.client.HTTPException):
            self.reset()
            return False
        if response.status in (429, 503):
            return False
        if response.status != 200:
            raise BenchmarkError(
                f"transaction submission returned {response.status}: "
                f"{body.decode(errors='replace')}",
                retryable=not 400 <= response.status < 500,
            )
        value = json.loads(body)
        statuses = [int(item.get("http_status", 0)) for item in value.get("results", [])]
        if not statuses:
            raise BenchmarkError("transaction batch response omitted results")
        if expected_items is not None and len(statuses) != expected_items:
            raise BenchmarkError(
                f"transaction batch returned {len(statuses)} results for {expected_items} items"
            )
        unexpected = [status for status in statuses if status not in (200, 202, 429, 503)]
        if unexpected:
            raise BenchmarkError(
                f"transaction batch returned non-retryable statuses {unexpected}",
                retryable=False,
            )
        rejected = [index for index, status in enumerate(statuses) if status in (429, 503)]
        if rejected:
            transactions = json.loads(payload)["transactions"]
            if len(transactions) != len(statuses):
                raise BenchmarkError("transaction response differs from submitted batch")
            self.retry_payload = json.dumps(
                {"transactions": [transactions[index] for index in rejected]},
                separators=(",", ":"),
            ).encode()
            self.retry_items = len(rejected)
        return not rejected

    def close(self) -> None:
        self.connection.close()


class LoadWorker:
    def __init__(self, path: Path, endpoint: str, batch_size: int, timeout: float,
                 pending_capacity: int | None = None, supply_batch: int | None = None) -> None:
        self.path = path
        self.endpoint = endpoint
        self.batch_size = batch_size
        self.timeout = timeout
        self.pending_capacity = pending_capacity
        self.supply_batch = supply_batch or batch_size
        self.stop_event = threading.Event()
        self.thread: threading.Thread | None = None
        self.error: BaseException | None = None
        self.completed_transactions = 0
        self.retry_rounds = 0
        self.capacity_waits = 0

    def wait_capacity(self) -> bool:
        while self.pending_capacity is not None and not self.stop_event.is_set():
            try:
                state = json_get(
                    self.endpoint + "/performance/samples?after_sequence=0&limit=0", self.timeout,
                )
                if int(state["pending_transactions"]) + self.supply_batch <= self.pending_capacity:
                    return True
            except BenchmarkError as error:
                cause = error.__cause__
                if not isinstance(cause, OSError) or (
                    isinstance(cause, urllib.error.HTTPError) and cause.code not in (429, 503)
                ):
                    raise
            self.capacity_waits += 1
            if self.stop_event.wait(LOAD_RETRY_MAX_SECONDS):
                return False
        return not self.stop_event.is_set()

    def start(self) -> None:
        def run() -> None:
            client = BatchConnection(self.endpoint, self.timeout)
            try:
                with self.path.open("rb", buffering=1024 * 1024) as source:
                    while not self.stop_event.is_set():
                        payload = read_spool_record(source)
                        if payload is None:
                            raise BenchmarkError("prepared request supply exhausted; raise --reserve-blocks")
                        delay = LOAD_RETRY_INITIAL_SECONDS
                        remaining_items = self.batch_size
                        while self.wait_capacity() and not client.submit(payload, remaining_items):
                            self.retry_rounds += 1
                            payload = client.retry_payload
                            remaining_items = client.retry_items
                            if self.stop_event.wait(delay):
                                break
                            delay = min(delay * 2, LOAD_RETRY_MAX_SECONDS)
                        if not self.stop_event.is_set():
                            self.completed_transactions += self.batch_size
            except BaseException as error:  # surfaced by check/stop.
                self.error = error
                self.stop_event.set()
            finally:
                client.close()

        self.thread = threading.Thread(target=run, name=f"load-{self.path.stem}", daemon=True)
        self.thread.start()

    def check(self) -> None:
        if self.error:
            raise BenchmarkError(
                f"load worker failed: {self.error}",
                retryable=getattr(self.error, "retryable", True),
            ) from self.error

    def stop(self) -> None:
        self.stop_event.set()
        if self.thread:
            self.thread.join(timeout=15)
            if self.thread.is_alive():
                raise BenchmarkError("load worker did not stop within 15 seconds")
        self.check()


class PreparedLoad:
    def __init__(
        self,
        root: Path,
        endpoint: str,
        funded: list[Account],
        workers: int,
        batch_size: int,
        transaction_bytes: int,
        transaction_count: int,
        timeout: float,
        pending_capacity: int | None = None,
    ) -> None:
        self.generated_transactions = 0
        self.workers = []
        per_connection_batch = math.ceil(batch_size / workers)
        for index in range(workers):
            path = root / f"prepared-load-{index + 1}.bin"
            shard = funded[index::workers]
            worker_batch = min(per_connection_batch, len(shard))
            worker_transactions = (
                math.ceil(transaction_count / workers / worker_batch) * worker_batch
            )
            stream = TransactionStream(shard, transaction_bytes)
            write_spool(path, stream, worker_transactions, worker_batch)
            self.workers.append(LoadWorker(
                path, endpoint, worker_batch, timeout, pending_capacity,
                per_connection_batch * workers,
            ))
            self.generated_transactions += worker_transactions

    @property
    def completed_transactions(self) -> int:
        return sum(worker.completed_transactions for worker in self.workers)

    @property
    def retry_rounds(self) -> int:
        return sum(worker.retry_rounds for worker in self.workers)

    @property
    def capacity_waits(self) -> int:
        return sum(worker.capacity_waits for worker in self.workers)

    def start(self) -> None:
        for worker in self.workers:
            worker.start()

    def check(self) -> None:
        for worker in self.workers:
            worker.check()

    def stop(self) -> None:
        errors = []
        for worker in self.workers:
            worker.stop_event.set()
        for worker in self.workers:
            try:
                worker.stop()
            except BenchmarkError as error:
                errors.append(error)
        for worker in self.workers:
            worker.path.unlink(missing_ok=True)
        if errors:
            raise BenchmarkError(
                "; ".join(map(str, errors)),
                retryable=all(error.retryable for error in errors),
            )

    def __enter__(self) -> "PreparedLoad":
        return self

    def __exit__(self, exc_type, exc, traceback) -> None:
        try:
            self.stop()
        except Exception as error:
            if exc is None:
                raise
            exc.add_note(f"load cleanup failed: {error}")


def wait_until_primed(
    endpoint: str,
    target: int,
    timeout: float,
    request_timeout: float,
    cluster: Cluster,
    load: PreparedLoad,
) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        cluster.ensure_alive()
        load.check()
        snapshot = json_get(
            endpoint + "/performance/samples?after_sequence=0&limit=0",
            request_timeout,
        )
        if int(snapshot["pending_transactions"]) >= target:
            return
        time.sleep(0.05)
    raise BenchmarkError("load generator did not fill the ingress pending window")


@dataclass(frozen=True)
class Window:
    starts: list[dict[str, Any]]
    ends: list[dict[str, Any]]
    supply_start: int
    supply_end: int
    elapsed: float
    target_blocks: int


def block_progress(
    starts: list[dict[str, Any]], snapshots: list[dict[str, Any]],
    nodes: list[int], required: int,
) -> int:
    """Progress reached by a protocol quorum."""
    counts = sorted((
        int(snapshots[node - 1]["current_sequence"])
        - int(starts[node - 1]["current_sequence"])
        for node in nodes
    ), reverse=True)
    return counts[required - 1]


def wait_for_blocks(
    layout: Layout, cluster: Cluster, load: PreparedLoad,
    starts: list[dict[str, Any]], blocks: int, nodes: list[int],
    required: int, timeout: float, request_timeout: float,
) -> list[dict[str, Any]]:
    deadline = time.monotonic() + timeout
    while True:
        cluster.ensure_alive()
        load.check()
        snapshots = snapshots_at(layout.endpoints, request_timeout)
        progress = block_progress(starts, snapshots, nodes, required)
        if progress >= blocks:
            return snapshots
        if time.monotonic() >= deadline:
            raise BenchmarkError(f"block phase timed out: quorum committed {progress}/{blocks} blocks")
        # Exact commit timestamps trim polling overshoot in block_window_ends.
        time.sleep(0.2)


def block_window_ends(
    endpoints: list[str], starts: list[dict[str, Any]],
    observed: list[dict[str, Any]], blocks: int, timeout: float,
) -> list[dict[str, Any]]:
    """Cut polling overshoot at the exact Nth authoritative commit on each node."""
    ends = []
    for endpoint, start, snapshot in zip(endpoints, starts, observed, strict=True):
        if blocks == 0:
            ends.append(dict(start))
            continue
        target = int(start["current_sequence"]) + blocks
        end = dict(snapshot)
        if int(snapshot["current_sequence"]) >= target:
            samples = fetch_samples(endpoint, int(start["current_sequence"]), target, timeout)
            if len(samples) != blocks or int(samples[-1]["sequence"]) != target:
                raise BenchmarkError("block measurement boundary has missing commit samples")
            end["current_sequence"] = str(target)
            # Existing windows are half-open; include the final target commit.
            end["now_ns"] = str(int(samples[-1]["committed_at_ns"]) + 1)
        ends.append(end)
    return ends


def measure_window(
    layout: Layout,
    cluster: Cluster,
    load: PreparedLoad,
    blocks: int,
    request_timeout: float,
    phase_timeout: float,
    required: int,
) -> Window:
    starts = snapshots_at(layout.endpoints, request_timeout)
    supply_start = load.completed_transactions
    began = time.monotonic()
    observed = wait_for_blocks(
        layout, cluster, load, starts, blocks,
        list(range(1, len(layout.endpoints) + 1)), required,
        phase_timeout, request_timeout,
    )
    elapsed = time.monotonic() - began
    supply_end = load.completed_transactions
    ends = block_window_ends(layout.endpoints, starts, observed, blocks, request_timeout)
    return Window(starts, ends, supply_start, supply_end, elapsed, blocks)


def fetch_samples(endpoint: str, after: int, through: int, timeout: float) -> list[dict[str, Any]]:
    samples = []
    cursor = after
    while cursor < through:
        page = json_get(
            endpoint
            + f"/performance/samples?after_sequence={cursor}&limit={min(MAX_SAMPLE_PAGE, through - cursor)}",
            timeout,
        )
        if page.get("samples_lost"):
            raise BenchmarkError(f"performance samples were overwritten at {endpoint}")
        current = [item for item in page.get("samples", []) if int(item["sequence"]) <= through]
        if not current:
            raise BenchmarkError(f"performance sample pagination stalled at {endpoint}")
        samples.extend(current)
        cursor = int(current[-1]["sequence"])
    return samples


def percentile(values: list[float], probability: float) -> float:
    if not values:
        return math.nan
    ordered = sorted(values)
    return ordered[max(0, math.ceil(probability * len(ordered)) - 1)]


def window_samples(
    start: dict[str, Any], end: dict[str, Any], samples: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    start_ns, end_ns = int(start["now_ns"]), int(end["now_ns"])
    return [item for item in samples if (
        int(start["current_sequence"]) < int(item["sequence"]) <= int(end["current_sequence"])
        and start_ns <= int(item["committed_at_ns"]) < end_ns
    )]


def summarize(
    protocol: str,
    faults: int,
    sleeps: int,
    block_size: int,
    repeat: int,
    pending_capacity: int,
    ingress_node: int,
    window: Window,
    samples_by_node: list[list[dict[str, Any]]],
    load: PreparedLoad,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    measurements = []
    measured_by_node = []
    for node_id, (start, end, samples) in enumerate(
        zip(window.starts, window.ends, samples_by_node, strict=True), 1
    ):
        measured = window_samples(start, end, samples)
        measured_by_node.append(measured)
        seconds = (int(end["now_ns"]) - int(start["now_ns"])) / 1_000_000_000
        transactions = sum(int(item["transaction_count"]) for item in measured)
        measurements.append(
            {
                "node_id": node_id,
                "seconds": seconds,
                "blocks": len(measured),
                "transactions": transactions,
                "tps": transactions / seconds,
            }
        )
    eligible = [
        item
        for item in measurements
        if item["node_id"] != ingress_node
    ]
    eligible = [item for item in eligible if item["blocks"] == window.target_blocks]
    if not eligible:
        raise BenchmarkError("no non-ingress validator completed the requested block window")
    median_tps = statistics.median(item["tps"] for item in eligible)
    reference = min(eligible, key=lambda item: (abs(item["tps"] - median_tps), item["node_id"]))
    reference_index = reference["node_id"] - 1
    reference_samples = measured_by_node[reference_index]
    reference_ids = {item["block_id"] for item in reference_samples}

    latency_boundary = "SLOT_START"
    latency_end_boundary = (
        "LOCAL_FAST_CONFIRMATION" if protocol == "goldfish"
        else "AUTHORITATIVE_LEDGER_COMMIT_RETURNED"
    )
    local: dict[str, list[tuple[int, dict[str, Any]]]] = {}
    for node_id, samples in enumerate(samples_by_node, 1):
        for sample in samples:
            if (
                sample.get("locally_proposed")
                and sample.get("latency_ns") is not None
                and sample.get("latency_started_at_ns") is not None
                and sample["block_id"] in reference_ids
            ):
                local.setdefault(sample["block_id"], []).append((node_id, sample))
    latencies = []
    latency_eligible = len(reference_samples)
    blocks = []
    for committed in reference_samples:
        candidates = local.get(committed["block_id"], [])
        if not candidates:
            continue
        node_id, sample = max(candidates, key=lambda item: int(item[1]["latency_ns"]))
        proposal_ns = int(sample["latency_started_at_ns"])
        commit_ns = int(sample["committed_at_ns"])
        included = (
            proposal_ns >= int(window.starts[node_id - 1]["now_ns"])
            and commit_ns < int(window.ends[node_id - 1]["now_ns"])
        )
        latency = int(sample["latency_ns"]) / 1_000_000
        if included:
            latencies.append(latency)
        else:
            latency_eligible -= 1
        pending_value = sample.get("pending_transactions_at_proposal")
        blocks.append(
            {
                "protocol": protocol,
                "faults": faults,
                "sleep_bound": sleeps,
                "block_size": block_size,
                "repeat": repeat,
                "proposer_node_id": node_id,
                "block_id": sample["block_id"],
                "height": int(sample["height"]),
                "transaction_count": int(sample["transaction_count"]),
                "latency_boundary": latency_boundary,
                "latency_end_boundary": latency_end_boundary,
                "latency_ms": latency,
                "pending_transactions_at_proposal": pending_value,
                "included": included,
            }
        )
    fill_ratio = (
        sum(int(item["transaction_count"]) == block_size for item in reference_samples)
        / len(reference_samples)
        if reference_samples
        else 0.0
    )
    latency_coverage = len(latencies) / latency_eligible if latency_eligible else 0.0
    agreeing_nodes = [
        item["node_id"]
        for item in measurements
        if abs(item["blocks"] - reference["blocks"]) <= MAX_BLOCK_SPREAD
    ]
    outlier_nodes = [
        item["node_id"] for item in measurements if item["node_id"] not in agreeing_nodes
    ]
    required_agreement = len(measurements) - faults - (
        sleeps if PROTOCOLS[protocol].sleepy else 0
    )
    invalid = []
    if not reference_samples:
        invalid.append("no committed blocks")
    if len(agreeing_nodes) < required_agreement:
        invalid.append(
            f"only {len(agreeing_nodes)} nodes agree within the two-block boundary "
            f"tolerance; protocol progress requires {required_agreement}"
        )
    agreement = chain_agreement(
        samples_by_node, window.starts, window.ends, required_nodes=required_agreement,
        progress_nodes=agreeing_nodes,
    )
    if not agreement["valid"]:
        invalid.append(agreement["reason"])
    if fill_ratio < MIN_FULL_BLOCK_RATIO:
        invalid.append(f"full-block ratio is {fill_ratio:.2%}")
    if latency_coverage < MIN_LATENCY_COVERAGE:
        invalid.append(f"same-node latency coverage is {latency_coverage:.2%}")
    if any(
        int(end["sample_overwrite_count"]) > int(start["sample_overwrite_count"])
        or int(end["proposal_overwrite_count"]) > int(start["proposal_overwrite_count"])
        for start, end in zip(window.starts, window.ends, strict=True)
    ):
        invalid.append("node measurement buffer overwrote samples")
    row = {
        "protocol": protocol,
        "faults": faults,
        "sleep_bound": sleeps,
        "nodes": len(measurements),
        "block_size": block_size,
        "repeat": repeat,
        "ingress_node": ingress_node,
        "valid": not invalid,
        "invalid_reasons": "; ".join(invalid),
        "reference_node": reference["node_id"],
        "reference_throughput_tps": reference["tps"],
        "agreement_node_count": len(agreeing_nodes),
        "chain_agreement": agreement["valid"],
        "required_agreement_nodes": required_agreement,
        "outlier_nodes": json.dumps(outlier_nodes),
        "measurement_seconds": reference["seconds"],
        "committed_blocks": reference["blocks"],
        "committed_transactions": reference["transactions"],
        "throughput_tps": median_tps,
        "node_tps": json.dumps({item["node_id"]: item["tps"] for item in measurements}),
        "supply_tps": (window.supply_end - window.supply_start) / window.elapsed,
        "full_block_ratio": fill_ratio,
        "latency_samples": len(latencies),
        "latency_boundary": latency_boundary,
        "latency_end_boundary": latency_end_boundary,
        "latency_mean_ms": statistics.fmean(latencies) if latencies else math.nan,
        "latency_p50_ms": percentile(latencies, 0.50),
        "latency_p95_ms": percentile(latencies, 0.95),
        "latency_p99_ms": percentile(latencies, 0.99),
        "prepared_transactions": load.generated_transactions,
        "load_retry_rounds": load.retry_rounds,
        "load_capacity_waits": load.capacity_waits,
        "pending_capacity": pending_capacity,
    }
    return row, blocks


def timeline_rows(
    protocol: str,
    block_size: int,
    repeat: int,
    window: Window,
    samples_by_node: list[list[dict[str, Any]]],
) -> list[dict[str, Any]]:
    rows = []
    for node_id, (start, end, samples) in enumerate(
        zip(window.starts, window.ends, samples_by_node, strict=True), 1
    ):
        start_ns = int(start["now_ns"])
        duration_ns = int(end["now_ns"]) - start_ns
        seconds = (duration_ns + 999_999_999) // 1_000_000_000
        bins = [0] * seconds
        for sample in window_samples(start, end, samples):
            offset = (int(sample["committed_at_ns"]) - start_ns) / 1_000_000_000
            if 0 <= offset < seconds:
                bins[int(offset)] += int(sample["transaction_count"])
        rows += [
            {
                "protocol": protocol,
                "block_size": block_size,
                "repeat": repeat,
                "node_id": node_id,
                "second": second,
                "duration_seconds": min(1_000_000_000, duration_ns - second * 1_000_000_000) / 1_000_000_000,
                "throughput_tps": value * 1_000_000_000 / min(1_000_000_000, duration_ns - second * 1_000_000_000),
            }
            for second, value in enumerate(bins)
        ]
    return rows


def optional_csv(path: Path) -> list[dict[str, str]]:
    if not path.is_file():
        return []
    return read_csv(path)


def csv_true(value: Any) -> bool:
    return value is True or str(value).lower() == "true"


def case_key(row: dict[str, Any]) -> tuple[str, int, int, int, int]:
    return (
        str(row["protocol"]),
        int(row["faults"]),
        int(row["sleep_bound"]),
        int(row["block_size"]),
        int(row["repeat"]),
    )


def completed_results(
    output: Path,
) -> tuple[
    list[dict[str, Any]],
    list[dict[str, Any]],
    list[dict[str, Any]],
    set[tuple[str, int, int, int, int]],
]:
    by_case = {
        case_key(row): row
        for row in optional_csv(output / "summary.csv")
        if csv_true(row.get("valid"))
    }
    blocks = optional_csv(output / "blocks.csv")
    timeline = optional_csv(output / "timeline.csv")
    block_keys = {case_key(row) for row in blocks}
    published_timeline_keys = {
        (str(row["protocol"]), int(row["block_size"]), int(row["repeat"]))
        for row in timeline
    }
    completed = {
        key for key in by_case
        if key in block_keys and (key[0], key[3], key[4]) in published_timeline_keys
    }
    summaries = [row for key, row in by_case.items() if key in completed]
    blocks = [row for row in blocks if case_key(row) in completed]
    timeline_keys = {(key[0], key[3], key[4]) for key in completed}
    timeline = [
        row
        for row in timeline
        if (str(row["protocol"]), int(row["block_size"]), int(row["repeat"]))
        in timeline_keys
    ]
    return summaries, blocks, timeline, completed


def aggregate(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    groups: dict[tuple[Any, ...], list[dict[str, Any]]] = {}
    for row in rows:
        if csv_true(row["valid"]):
            key = (
                str(row["protocol"]),
                int(row["faults"]),
                int(row["sleep_bound"]),
                int(row["block_size"]),
                str(row["mode"]),
            )
            groups.setdefault(key, []).append(row)
    result = []
    for key, group in sorted(groups.items(), key=lambda item: str(item[0])):
        throughput = [float(row["throughput_tps"]) for row in group]
        latency = [float(row["latency_mean_ms"]) for row in group]
        result.append(
            {
                "protocol": key[0],
                "faults": key[1],
                "sleep_bound": key[2],
                "block_size": key[3],
                "mode": key[4],
                "repeats": len(group),
                "throughput_mean_tps": statistics.fmean(throughput),
                "throughput_stdev_tps": statistics.stdev(throughput) if len(group) > 1 else 0.0,
                "latency_boundary": group[0]["latency_boundary"],
                "latency_end_boundary": group[0]["latency_end_boundary"],
                "latency_mean_ms": statistics.fmean(latency),
                "latency_stdev_ms": statistics.stdev(latency) if len(group) > 1 else 0.0,
            }
        )
    return result


def write_results(
    output: Path,
    summaries: list[dict[str, Any]],
    blocks: list[dict[str, Any]],
    timeline: list[dict[str, Any]],
) -> None:
    write_csv(output / "blocks.csv", blocks)
    write_csv(output / "timeline.csv", timeline)
    write_csv(output / "aggregate.csv", aggregate(summaries))
    # Resume treats summary as the completion marker for published case evidence.
    write_csv(output / "summary.csv", summaries)


def git_metadata() -> dict[str, Any]:
    try:
        status = run_checked(["git", "status", "--short"])
        return {
            "revision": run_checked(["git", "rev-parse", "HEAD"]).strip(),
            "dirty": bool(status.strip()),
            "status": status.splitlines(),
        }
    except BenchmarkError as error:
        return {"error": str(error)}


def parse_args(
    arguments: list[str] | None = None, *, defaults: dict[str, Any] | None = None,
) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=tuple(MODE_FEATURES), default="performance",
                        help="validator run mode (default: performance; debug enables diagnostics)")
    parser.add_argument("--protocol", action="append", choices=[*PROTOCOLS, "all"])
    parser.add_argument("--faults", type=int, default=1)
    parser.add_argument("--committee-size", type=int, help="Use the same committee size for selected protocols with threshold key setup")
    parser.add_argument("--sleep-bound", type=int, default=1)
    parser.add_argument("--block-sizes", type=int, nargs="+", default=[100, 500, 1000],
                        help="block transaction capacities in the supplied order (default: 100 500 1000)")
    parser.add_argument("--transaction-bytes", type=int, default=DEFAULT_TRANSACTION_BYTES)
    parser.add_argument("--repeats", type=int, default=1)
    parser.add_argument("--warmup-blocks", type=int, default=10)
    parser.add_argument("--measure-blocks", type=int, default=DEFAULT_PHASE_BLOCKS)
    parser.add_argument("--phase-timeout", type=float, default=600.0,
                        help="failure deadline per block phase, in seconds")
    parser.add_argument(
        "--pending-blocks", type=int, default=DEFAULT_PENDING_BLOCKS,
        help="startup prefill and refill headroom in blocks; pool also retains confirmation depth (2..8; default: 8)",
    )
    parser.add_argument(
        "--batch-size",
        type=int,
        help="transactions per request (default: current block size)",
    )
    parser.add_argument("--load-workers", type=int, default=1)
    parser.add_argument("--reserve-blocks", type=int,
                        help="prepared supply in full-block equivalents (default: twice the phases, resident pool and refill headroom)")
    parser.add_argument("--ingress-node", type=int, default=1)
    parser.add_argument("--startup-timeout", type=float, default=45.0)
    parser.add_argument("--request-timeout", type=float, default=10.0)
    parser.add_argument("--base-public-port", type=int, default=28000)
    parser.add_argument("--base-p2p-port", type=int, default=29000)
    parser.add_argument("--seed", default="guppy-performance")
    parser.add_argument(
        "--case-retries",
        type=int,
        default=2,
        help="retries after a failed case",
    )
    parser.add_argument("--skip-build", action="store_true")
    parser.add_argument("--node-binary", type=Path)
    destination = parser.add_mutually_exclusive_group()
    destination.add_argument("--output", type=Path)
    destination.add_argument("--resume", type=Path, help="resume an existing output directory")
    parser.set_defaults(**(defaults or {}))
    return parser.parse_args(arguments)


def case_committee_size(args: argparse.Namespace, protocol: str) -> int:
    definition = PROTOCOLS[protocol]
    minimum = definition.committee(args.faults, args.sleep_bound if definition.sleepy else 0)
    requested = args.committee_size
    if requested is None:
        return minimum
    if not (definition.preset or {}).get("threshold_quorum"):
        raise BenchmarkError("committee-size override requires a protocol with threshold key setup")
    if requested < minimum:
        raise BenchmarkError("committee-size is below the protocol minimum")
    return requested


def validate_args(args: argparse.Namespace, *, remote: bool = False) -> tuple[list[str], list[int]]:
    sizes = args.block_sizes
    if not sizes or len(set(sizes)) != len(sizes) or any(not 0 < size <= MAX_BLOCK_TRANSACTIONS for size in sizes):
        raise BenchmarkError("block sizes must be unique positive u32 values")
    protocols = args.protocol or ["guppy"]
    protocols = list(PROTOCOLS) if "all" in protocols else list(dict.fromkeys(protocols))
    if args.faults <= 0 or args.sleep_bound < 0:
        raise BenchmarkError("faults must be positive and sleep-bound non-negative")
    if (
        args.repeats <= 0
        or not 2 <= args.pending_blocks <= MAX_PENDING_BLOCKS
        or (args.batch_size is not None and args.batch_size <= 0)
    ):
        raise BenchmarkError(
            "repeats and batch-size must be positive; "
            f"pending-blocks must be in 2..={MAX_PENDING_BLOCKS}"
        )
    if args.load_workers <= 0 or (args.reserve_blocks is not None and args.reserve_blocks <= 0) or args.case_retries < 0:
        raise BenchmarkError(
            "load-workers and reserve-blocks must be positive; case-retries must be non-negative"
        )
    for block_size in sizes:
        batch_size = transaction_batch_size(block_size, args.batch_size)
        if batch_size > MAX_TRANSACTION_BATCH_ITEMS:
            raise BenchmarkError(
                f"batch-size exceeds {MAX_TRANSACTION_BATCH_ITEMS} transactions per request"
            )
        if block_size % batch_size:
            raise BenchmarkError("batch-size must divide every tested block size")
        if batch_size % args.load_workers:
            raise BenchmarkError("batch-size must be divisible by load-workers")
    if not MIN_TRANSACTION_BYTES <= args.transaction_bytes <= MIN_TRANSACTION_BYTES + MAX_MEMO_BYTES:
        raise BenchmarkError("transaction-bytes exceeds the supported fixed-memo range")
    if args.warmup_blocks < 0 or args.measure_blocks <= 0:
        raise BenchmarkError("warmup blocks must be non-negative and measurement blocks positive")
    if min(
        args.phase_timeout,
        args.startup_timeout,
        args.request_timeout,
    ) <= 0:
        raise BenchmarkError("timeouts must be positive")
    committee_sizes = [case_committee_size(args, name) for name in protocols]
    largest = max(committee_sizes)
    ranges = [
        # Remote machines use actual ports; offset by node ID only for multiple local processes.
        {base} if remote else set(range(base + 1, base + largest + 1))
        for base in (args.base_public_port, args.base_p2p_port)
    ]
    ports = set().union(*ranges)
    if min(ports) < 1 or max(ports) > 65_535:
        raise BenchmarkError("listener ports are outside the TCP range")
    if ranges[0] & ranges[1]:
        raise BenchmarkError("public and P2P port ranges overlap")
    if not 1 <= args.ingress_node <= min(committee_sizes):
        raise BenchmarkError("ingress-node is outside a selected committee")
    return protocols, sizes


RESUME_ARGUMENTS = (
    "mode",
    "committee_size",
    "faults",
    "sleep_bound",
    "transaction_bytes",
    "repeats",
    "warmup_blocks",
    "measure_blocks",
    "pending_blocks",
    "batch_size",
    "load_workers",
    "reserve_blocks",
    "ingress_node",
    "phase_timeout",
    "startup_timeout",
    "request_timeout",
    "base_public_port",
    "base_p2p_port",
    "seed",
)


def benchmark_configuration(
    args: argparse.Namespace, protocols: list[str], sizes: list[int]
) -> dict[str, Any]:
    return {
        **{key: getattr(args, key) for key in RESUME_ARGUMENTS},
        "protocols": protocols,
        "block_sizes": sizes,
        "effective_batch_sizes": {
            str(size): transaction_batch_size(size, args.batch_size) for size in sizes
        },
        "prefill_transactions": {
            str(size): args.pending_blocks * size for size in sizes
        },
        "pending_pool_blocks": {
            protocol: {
                str(size): pending_pool_blocks(
                    protocol, args.faults, args.sleep_bound, size, args.pending_blocks,
                    transaction_batch_size(size, args.batch_size),
                ) for size in sizes
            } for protocol in protocols
        },
        "consensus_critical_limits": {
            protocol: {
                str(size): consensus_limits(
                    size, args.transaction_bytes, case_committee_size(args, protocol)
                )
                for size in sizes
            }
            for protocol in protocols
        },
    }


def validate_resume(
    metadata: dict[str, Any],
    args: argparse.Namespace,
    protocols: list[str],
    sizes: list[int],
    binary_sha256: str,
) -> None:
    configuration = metadata.get("configuration")
    if not isinstance(configuration, dict):
        raise BenchmarkError("resume metadata has no benchmark configuration")
    expected = benchmark_configuration(args, protocols, sizes)
    mismatches = [
        key for key, value in expected.items() if configuration.get(key) != value
    ]
    recorded_hash = metadata.get("environment", {}).get("node_binary_sha256")
    if recorded_hash != binary_sha256:
        mismatches.append("node_binary_sha256")
    if mismatches:
        raise BenchmarkError(
            "resume configuration does not match the existing run: "
            + ", ".join(mismatches)
        )


def next_case_root(output: Path, name: str) -> tuple[Path, int]:
    attempt = 1
    while True:
        suffix = "" if attempt == 1 else f"-retry{attempt - 1}"
        candidate = output / "cases" / f"{name}{suffix}"
        if not candidate.exists():
            return candidate, attempt
        attempt += 1


CaseResult = tuple[dict[str, Any], list[dict[str, Any]], list[dict[str, Any]]]


def retry_case(
    name: str, retries: int, action: Callable[[int], CaseResult]
) -> CaseResult:
    attempts = retries + 1
    for attempt in range(1, attempts + 1):
        try:
            return action(attempt)
        except (BenchmarkError, OSError) as error:
            if attempt == attempts or (
                isinstance(error, BenchmarkError) and not error.retryable
            ):
                raise
            print(f"  attempt {attempt}/{attempts} failed: {error}")
            print(f"  retrying {name} ({attempt + 1}/{attempts})")
    raise AssertionError("unreachable")


def run_case(
    args: argparse.Namespace,
    binary: Path,
    protocol: str,
    sleeps: int,
    block_size: int,
    repeat: int,
    name: str,
    case_root: Path,
    attempt: int,
    *,
    cluster_factory: Callable[..., Any] | None = None,
    preparation: dict[str, Any] | None = None,
    require_all_nodes: bool = False,
) -> CaseResult:
    validate_compiled_presets(binary, [protocol])
    batch_size = transaction_batch_size(block_size, args.batch_size)
    layout = prepare_case(
        case_root,
        protocol,
        args.faults,
        sleeps,
        block_size,
        args.transaction_bytes,
        args.pending_blocks,
        batch_size,
        f"{args.seed}:{block_size}:{repeat}",
        args.base_public_port,
        args.base_p2p_port,
        binary,
        committee_size=case_committee_size(args, protocol),
        **(preparation or {}),
    )
    reserve_blocks = args.reserve_blocks or (
        2 * (args.warmup_blocks + args.measure_blocks + layout.pending_capacity // block_size)
        + 2 * args.pending_blocks
    )
    reserve = block_size * reserve_blocks
    print(f"  artifacts={case_root.name}")
    print(f"  preparing {reserve:,} transactions outside the measured run")
    with PreparedLoad(
        case_root,
        layout.endpoints[args.ingress_node - 1],
        layout.funded_accounts,
        args.load_workers,
        batch_size,
        args.transaction_bytes,
        reserve,
        args.request_timeout,
        pending_capacity=layout.pending_capacity,
    ) as load, (cluster_factory(layout, binary) if cluster_factory else Cluster(layout, binary, mode=args.mode)) as cluster:
        cluster.start(args.startup_timeout)
        load.start()
        wait_until_primed(
            layout.endpoints[args.ingress_node - 1],
            args.pending_blocks * block_size,
            args.startup_timeout,
            args.request_timeout,
            cluster,
            load,
        )
        required = len(layout.endpoints) if require_all_nodes else len(layout.endpoints) - args.faults - sleeps
        nodes = list(range(1, len(layout.endpoints) + 1))
        warmup_starts = snapshots_at(layout.endpoints, args.request_timeout)
        warmup_ends = wait_for_blocks(
            layout, cluster, load, warmup_starts, args.warmup_blocks, nodes,
            required, args.phase_timeout, args.request_timeout,
        )
        warmup_ends = block_window_ends(
            layout.endpoints, warmup_starts, warmup_ends, args.warmup_blocks, args.request_timeout,
        )
        window = measure_window(
            layout,
            cluster,
            load,
            args.measure_blocks,
            args.request_timeout,
            args.phase_timeout,
            required,
        )
        load.stop()
        time.sleep(0.2)
        finals = snapshots_at(layout.endpoints, args.request_timeout)
        samples_by_node = [
            fetch_samples(
                endpoint,
                max(0, int(start["current_sequence"]) - 128),
                int(final["current_sequence"]),
                args.request_timeout,
            )
            for endpoint, start, final in zip(
                layout.endpoints, window.starts, finals, strict=True
            )
        ]
        write_json(
            case_root / "performance-samples.json",
            {
                "mode": args.mode.upper(),
                "warmup": {"target_blocks": args.warmup_blocks, "starts": warmup_starts, "ends": warmup_ends},
                "window": {
                    "target_blocks": args.measure_blocks,
                    "starts": window.starts,
                    "ends": window.ends,
                    "finals": finals,
                },
                "samples": {
                    str(index): value
                    for index, value in enumerate(samples_by_node, 1)
                },
            },
        )
        summary, case_blocks = summarize(
            protocol,
            args.faults,
            sleeps,
            block_size,
            repeat,
            layout.pending_capacity,
            args.ingress_node,
            window,
            samples_by_node,
            load,
        )
        preset = PROTOCOLS[protocol].preset or {}
        summary["certificate_scheme"] = preset.get("certificate_scheme", "threshold-bls12-381" if preset.get("threshold_quorum") else "protocol-defined")
        summary["progress_quorum"] = len(layout.endpoints) - args.faults - sleeps
        summary["warmup_blocks"] = args.warmup_blocks
        summary["mode"] = args.mode.upper()
        summary["measure_blocks"] = args.measure_blocks
        summary["attempt"] = attempt
        if require_all_nodes:
            agreement = chain_agreement(samples_by_node, window.starts, window.ends)
            write_json(case_root / "chain-agreement.json", agreement)
            summary["chain_agreement"] = agreement["valid"]
            summary["actual_faults"] = 0
            summary["actual_sleepers"] = 0
            if not agreement["valid"]:
                summary["valid"] = False
                summary["invalid_reasons"] += "; " + agreement["reason"]
        summary["case_path"] = str(case_root)
        write_json(case_root / "attempt-summary.json", summary)
        if not summary["valid"]:
            raise BenchmarkError(summary["invalid_reasons"])
        case_timeline = timeline_rows(protocol, block_size, repeat, window, samples_by_node)
        for rows in (case_blocks, case_timeline):
            for row in rows:
                row["mode"] = summary["mode"]
        return summary, case_blocks, case_timeline


def chain_agreement(
    samples_by_node: list[list[dict[str, Any]]],
    starts: list[dict[str, Any]], ends: list[dict[str, Any]],
    *, required_nodes: int | None = None, progress_nodes: list[int] | None = None,
) -> dict[str, Any]:
    """Compare a contiguous common committed prefix, not just block counts."""
    chains = []
    observed = {}
    for samples in samples_by_node:
        chain = {}
        for sample in samples:
            height, block = int(sample["height"]), sample["block_id"]
            if height in chain and chain[height] != block:
                return {"valid": False, "reason": "conflicting commits on one node"}
            if height in observed and observed[height] != block:
                return {"valid": False, "reason": f"chain mismatch at height {height}"}
            chain[height] = block
            observed[height] = block
        chains.append(chain)
    required = len(chains) if required_nodes is None else required_nodes
    measured_heights = []
    complete_chains = []
    for node, (samples, start, end) in enumerate(zip(samples_by_node, starts, ends, strict=True), 1):
        if progress_nodes is not None and node not in progress_nodes:
            continue
        measured = window_samples(start, end, samples)
        if not measured or len(measured) != int(end["current_sequence"]) - int(start["current_sequence"]):
            continue
        measured_heights.append([int(sample["height"]) for sample in measured])
        complete_chains.append(chains[node - 1])
    if not complete_chains or len(complete_chains) < required:
        return {"valid": False, "reason": "missing node chain samples or incomplete measured commits"}
    for height in sorted({min(heights) for heights in measured_heights}):
        chains = [chain for chain, heights in zip(complete_chains, measured_heights, strict=True)
                  if min(heights) <= height <= max(heights)]
        if len(chains) >= required:
            break
    else:
        return {"valid": False, "reason": "no common measured heights"}
    first = max(min(chain) for chain in chains)
    last = min(max(chain) for chain in chains)
    if first > last:
        return {"valid": False, "reason": "no common committed heights"}
    heights = sorted(height for height in chains[0] if first <= height <= last)
    if len(heights) != last - first + 1:
        return {"valid": False, "reason": "missing common committed heights"}
    for height in heights:
        blocks = [chain.get(height) for chain in chains]
        if None in blocks or len(set(blocks)) != 1:
            return {"valid": False, "reason": f"chain mismatch or missing height {height}",
                    "height": height, "blocks": blocks}
    return {"valid": True, "reason": "", "first_height": first,
            "last_height": last, "compared_heights": last - first + 1}
