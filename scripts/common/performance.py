#!/usr/bin/env python3
"""Shared low-overhead load, cluster, measurement, and result mechanics.

The orchestrator does all signing and JSON encoding before validators start.
During a measured run, a small fixed set of workers only streams prepared HTTP
request bodies over persistent connections. Measurements come from each node's
process-monotonic Performance-mode counters, never from client polling.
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
    read_json,
    write_json,
    write_text,
)
from common import experiment_setup as setup
from common.protocol_definitions import PROTOCOLS, _parameter, protocol_parameters, validate_compiled_presets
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
MIN_TRANSACTION_BYTES = 196
MAX_MEMO_BYTES = 256
MAX_BLOCK_SPREAD = 2
MIN_FULL_BLOCK_RATIO = 0.98
MIN_SATURATED_PROPOSAL_RATIO = 0.98
MIN_LATENCY_COVERAGE = 0.99
MAX_RECOVERY_MANIFEST_ENTRIES = 1024
# Proposals retain transactions from unfinalized ancestors in the pool.
# Leave refill/gossip headroom beyond that pipeline, and capture the entire
# bounded pool so TxId order cannot hide a sender's next executable nonce.
PROPOSAL_CANDIDATE_FACTOR = 8
P2P_PROTOCOL_QUEUE = 128
P2P_FRAME_QUEUE = 128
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


def block_sizes(minimum: int, maximum: int, step: int) -> list[int]:
    if minimum <= 0 or maximum < minimum or step <= 0:
        raise BenchmarkError("block transaction range and step must be positive and ordered")
    if maximum > MAX_BLOCK_TRANSACTIONS:
        raise BenchmarkError(f"block size exceeds {MAX_BLOCK_TRANSACTIONS}")
    values = list(range(minimum, maximum + 1, step))
    if values[-1] != maximum:
        values.append(maximum)
    return values


def transaction_batch_size(block_size: int, configured: int | None) -> int:
    if configured is not None:
        return configured
    for candidate in range(min(block_size, MAX_TRANSACTION_BATCH_ITEMS), 0, -1):
        if block_size % candidate == 0:
            return candidate
    raise AssertionError("positive block size has no transaction batch divisor")


def executable_name(name: str) -> str:
    return f"{name}.exe" if os.name == "nt" else name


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


def performance_binary(skip_build: bool, requested: Path | None) -> Path:
    binary = (requested or RELEASE / executable_name("guppy-node")).resolve()
    if not skip_build:
        run_checked(
            [
                "cargo",
                "build",
                "-p",
                "guppy-node",
                "--release",
                "--features",
                "performance",
                "--locked",
            ]
        )
    if not binary.is_file():
        raise BenchmarkError(f"performance node binary does not exist: {binary}")
    help_text = run_checked([str(binary), "--help"])
    if "--performance" not in help_text or "--debug" in help_text:
        raise BenchmarkError(f"{binary} is not a Performance-mode build")
    return binary


def validate_manifests() -> None:
    for name, definition in PROTOCOLS.items():
        manifest = read_json(ROOT / "manifests" / f"{name}.json")
        if manifest["protocol_id"] != definition.protocol_id:
            raise BenchmarkError(f"protocol metadata drift for {name}")


@dataclass(frozen=True)
class Layout:
    root: Path
    endpoints: list[str]
    admin_endpoints: list[str]
    pending_capacity: int
    funded_accounts: list[Account]


def resource_lines(pending_capacity: int, pending_blocks: int, node_count: int) -> list[str]:
    execution_workers, runtime_workers = setup.local_worker_budget(node_count)
    return [
        "",
        "[resources]",
        f"execution_workers = {execution_workers}",
        f"runtime_workers = {runtime_workers}",
        f"max_pending_transactions = {pending_capacity}",
        f"max_candidates_per_spend_key = {PROPOSAL_CANDIDATE_FACTOR}",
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
    admin_port: int,
    p2p_port: int,
    binary: Path,
    lifecycle: bool,
    committee_size: int | None = None,
) -> Layout:
    definition = PROTOCOLS[protocol]
    node_count = committee_size or definition.committee(faults, sleeps)
    if node_count < definition.committee(faults, sleeps):
        raise BenchmarkError("committee-size is below the protocol minimum")
    pending_capacity = max(maximum_transactions * pending_blocks, batch_size * 2)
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
    if timing is not None:
        write_json(case_root / "timing.json", timing)

    fingerprints = {node_id: tls[node_id][2] for node_id in range(1, node_count + 1)}
    endpoints = []
    admin_endpoints = []
    for node_id in range(1, node_count + 1):
        endpoints.append(f"http://127.0.0.1:{public_port + node_id}")
        admin_endpoints.append(f"http://127.0.0.1:{admin_port + node_id}")
        lines = [
            'mode = "validator"',
            f"node_id = {node_id}",
            'genesis = "../trusted-genesis.borsh"',
            'data_dir = "data"',
            'identity_key = "identity.json"',
            f'public_listen = "127.0.0.1:{public_port + node_id}"',
            f'p2p_listen = "127.0.0.1:{p2p_port + node_id}"',
        ]
        if lifecycle:
            lines.append(f'admin_listen = "127.0.0.1:{admin_port + node_id}"')
        if timing is not None:
            lines += [
                "",
                "[absolute_timing]",
                'report = "../timing.json"',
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
                    f'endpoint = "https://127.0.0.1:{p2p_port + peer_id}"',
                    'tls_server_name = "localhost"',
                    f'tls_leaf_sha256 = "{fingerprints[peer_id]}"',
                ]
        lines += resource_lines(pending_capacity, pending_blocks, node_count)
        lines += [
            "",
            "[development]",
            f"allow_lifecycle_management = {str(lifecycle).lower()}",
            "",
        ]
        node_root = case_root / f"node-{node_id}"
        config = node_root / "node.toml"
        write_text(config, "\n".join(lines))
        run_checked([str(binary), "--config", str(config), "--check-config"], node_root)
    return Layout(case_root, endpoints, admin_endpoints, pending_capacity, funded)


class Cluster:
    def __init__(self, layout: Layout, binary: Path) -> None:
        self.layout = layout
        self.binary = binary
        self.processes: list[subprocess.Popen[bytes]] = []
        self.logs: list[tuple[Path, BinaryIO]] = []

    def start(self, timeout: float) -> None:
        for node_id in range(1, len(self.layout.endpoints) + 1):
            root = self.layout.root / f"node-{node_id}"
            path = root / "benchmark-console.log"
            log = path.open("ab", buffering=0)
            try:
                process = subprocess.Popen(
                    [str(self.binary), "--config", str(root / "node.toml"), "--performance"],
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


def json_post(url: str, timeout: float) -> dict[str, Any]:
    request = urllib.request.Request(url, data=b"", method="POST")
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return json.loads(response.read())
    except (OSError, ValueError, urllib.error.URLError) as error:
        raise BenchmarkError(f"POST {url} failed: {error}") from error


def parallel_get(endpoints: list[str], path: str, timeout: float) -> list[dict[str, Any]]:
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(endpoints)) as executor:
        futures = [executor.submit(json_get, endpoint + path, timeout) for endpoint in endpoints]
        return [future.result() for future in futures]


def parallel_post(endpoints: list[str], path: str, timeout: float) -> list[dict[str, Any]]:
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(endpoints)) as executor:
        futures = [executor.submit(json_post, endpoint + path, timeout) for endpoint in endpoints]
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
        return all(status in (200, 202) for status in statuses)

    def close(self) -> None:
        self.connection.close()


class LoadWorker:
    def __init__(self, path: Path, endpoint: str, batch_size: int, timeout: float) -> None:
        self.path = path
        self.endpoint = endpoint
        self.batch_size = batch_size
        self.timeout = timeout
        self.stop_event = threading.Event()
        self.thread: threading.Thread | None = None
        self.error: BaseException | None = None
        self.completed_transactions = 0
        self.retry_rounds = 0

    def start(self) -> None:
        def run() -> None:
            client = BatchConnection(self.endpoint, self.timeout)
            try:
                with self.path.open("rb", buffering=1024 * 1024) as source:
                    while not self.stop_event.is_set():
                        payload = read_spool_record(source)
                        if payload is None:
                            raise BenchmarkError("prepared request supply exhausted; raise --reserve-blocks")
                        delay = 0.001
                        while not self.stop_event.is_set() and not client.submit(
                            payload, self.batch_size
                        ):
                            self.retry_rounds += 1
                            time.sleep(delay)
                            delay = min(delay * 2, 0.05)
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
            self.workers.append(LoadWorker(path, endpoint, worker_batch, timeout))
            self.generated_transactions += worker_transactions

    @property
    def completed_transactions(self) -> int:
        return sum(worker.completed_transactions for worker in self.workers)

    @property
    def retry_rounds(self) -> int:
        return sum(worker.retry_rounds for worker in self.workers)

    def start(self) -> None:
        for worker in self.workers:
            worker.start()

    def check(self) -> None:
        for worker in self.workers:
            worker.check()

    def stop(self) -> None:
        errors = []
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

    def __exit__(self, *_ignored: object) -> None:
        self.stop()


def wait_for(
    seconds: float, cluster: Cluster, load: PreparedLoad, interval: float = 0.25
) -> None:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        cluster.ensure_alive()
        load.check()
        time.sleep(min(interval, max(0.0, deadline - time.monotonic())))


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
    sleep_at: float | None
    wake_at: float | None
    recovered_at: float | None
    target_blocks: int
    start_snapshot_seconds: float = 0.0
    wake_requested_at: float | None = None


def block_progress(
    starts: list[dict[str, Any]], snapshots: list[dict[str, Any]],
    awake_nodes: list[int], required: int,
) -> int:
    """Progress reached by a protocol quorum, excluding scheduled sleepers."""
    counts = sorted((
        int(snapshots[node - 1]["current_sequence"])
        - int(starts[node - 1]["current_sequence"])
        for node in awake_nodes
    ), reverse=True)
    return counts[required - 1]


def wait_for_blocks(
    layout: Layout, cluster: Cluster, load: PreparedLoad,
    starts: list[dict[str, Any]], blocks: int, awake_nodes: list[int],
    required: int, timeout: float, request_timeout: float,
) -> list[dict[str, Any]]:
    deadline = time.monotonic() + timeout
    while True:
        cluster.ensure_alive()
        load.check()
        snapshots = snapshots_at(layout.endpoints, request_timeout)
        progress = block_progress(starts, snapshots, awake_nodes, required)
        if progress >= blocks:
            return snapshots
        if time.monotonic() >= deadline:
            raise BenchmarkError(f"block phase timed out: quorum committed {progress}/{blocks} blocks")
        time.sleep(0.05)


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
    sleep_nodes: list[int],
    sleep_at: int,
    sleep_for: float,
    recovery_timeout: float,
    phase_timeout: float,
    required: int,
) -> Window:
    # A node takes its start snapshot somewhere within this request interval.
    # Controller event offsets from `began` are therefore upper bounds on
    # offsets from each node's start, without equating process clock origins.
    began = time.monotonic()
    starts = snapshots_at(layout.endpoints, request_timeout)
    start_snapshot_seconds = time.monotonic() - began
    supply_start = load.completed_transactions
    supply_began = time.monotonic()
    sleep_offset = wake_offset = recovered_offset = wake_requested_offset = None
    awake = [node for node in range(1, len(layout.endpoints) + 1) if node not in sleep_nodes]
    admins = [layout.admin_endpoints[node - 1] for node in sleep_nodes]
    while True:
        cluster.ensure_alive()
        load.check()
        observed = snapshots_at(layout.endpoints, request_timeout)
        progress = block_progress(starts, observed, awake, required)
        elapsed = time.monotonic() - began
        if sleep_nodes and sleep_offset is None and progress >= sleep_at:
            # Polling may cross the whole window; do not pretend an event that
            # starts beyond the requested block range was measured.
            if progress >= blocks:
                raise BenchmarkError("polling missed the in-window sleep block")
            states = parallel_post(admins, "/admin/lifecycle/sleep", request_timeout)
            if any(state.get("lifecycle") != "ASLEEP" for state in states):
                raise BenchmarkError("not every selected node entered ASLEEP")
            sleep_offset = time.monotonic() - began
        elapsed = time.monotonic() - began
        if sleep_offset is not None and wake_offset is None and elapsed >= sleep_offset + sleep_for:
            wake_requested_offset = time.monotonic() - began
            parallel_post(admins, "/admin/lifecycle/wake", request_timeout)
            wake_offset = time.monotonic() - began
        elapsed = time.monotonic() - began
        if wake_requested_offset is not None and recovered_offset is None and elapsed - wake_requested_offset <= recovery_timeout:
            states = parallel_get(admins, "/admin/lifecycle", request_timeout)
            elapsed = time.monotonic() - began
            if elapsed - wake_requested_offset <= recovery_timeout and all(
                state.get("lifecycle") == "AWAKE" and state.get("ready") is True for state in states
            ):
                recovered_offset = elapsed
        if progress >= blocks:
            if sleep_offset is not None and wake_offset is None:
                # Complete the authorized lifecycle operation before stopping.
                wait_for(max(0.0, sleep_offset + sleep_for - elapsed), cluster, load)
                wake_requested_offset = time.monotonic() - began
                parallel_post(admins, "/admin/lifecycle/wake", request_timeout)
                wake_offset = time.monotonic() - began
            break
        if elapsed >= phase_timeout:
            raise BenchmarkError(f"measurement timed out: quorum committed {progress}/{blocks} blocks")
        time.sleep(0.05)
    elapsed = time.monotonic() - supply_began
    supply_end = load.completed_transactions
    ends = block_window_ends(layout.endpoints, starts, observed, blocks, request_timeout)
    return Window(
        starts,
        ends,
        supply_start,
        supply_end,
        elapsed,
        sleep_offset,
        wake_offset,
        recovered_offset,
        blocks,
        start_snapshot_seconds,
        wake_requested_offset,
    )


def fetch_samples(endpoint: str, after: int, through: int, timeout: float) -> list[dict[str, Any]]:
    samples = []
    cursor = after
    while cursor < through:
        page = json_get(
            endpoint
            + f"/performance/samples?after_sequence={cursor}&limit={MAX_SAMPLE_PAGE}",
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
    sleep_nodes: list[int],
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
        if item["node_id"] != ingress_node and item["node_id"] not in sleep_nodes
    ]
    eligible = [item for item in eligible if item["blocks"] == window.target_blocks]
    if not eligible:
        raise BenchmarkError("no awake non-ingress validator completed the requested block window")
    median_tps = statistics.median(item["tps"] for item in eligible)
    reference = min(eligible, key=lambda item: (abs(item["tps"] - median_tps), item["node_id"]))
    reference_index = reference["node_id"] - 1
    reference_samples = measured_by_node[reference_index]
    reference_ids = {item["block_id"] for item in reference_samples}

    latency_boundary = "SLOT_START"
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
    pending = []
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
        if pending_value is not None:
            pending.append(int(pending_value))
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
    saturation = (
        sum(value >= block_size for value in pending) / len(pending) if pending else 0.0
    )
    awake = [item for item in measurements if item["node_id"] not in sleep_nodes]
    agreeing_nodes = [
        item["node_id"]
        for item in awake
        if abs(item["blocks"] - reference["blocks"]) <= MAX_BLOCK_SPREAD
    ]
    outlier_nodes = [
        item["node_id"] for item in awake if item["node_id"] not in agreeing_nodes
    ]
    required_agreement = len(measurements) - faults - (
        sleeps if PROTOCOLS[protocol].sleepy else 0
    )
    invalid = []
    if not reference_samples:
        invalid.append("no committed blocks")
    if len(agreeing_nodes) < required_agreement:
        invalid.append(
            f"only {len(agreeing_nodes)} awake nodes agree within the two-block boundary "
            f"tolerance; protocol progress requires {required_agreement}"
        )
    minimum_full_ratio = 0.95 if sleep_nodes else MIN_FULL_BLOCK_RATIO
    minimum_saturation = (
        0.95 if sleep_nodes else MIN_SATURATED_PROPOSAL_RATIO
    )
    if fill_ratio < minimum_full_ratio:
        invalid.append(f"full-block ratio is {fill_ratio:.2%}")
    if latency_coverage < MIN_LATENCY_COVERAGE:
        invalid.append(f"same-node latency coverage is {latency_coverage:.2%}")
    if saturation < minimum_saturation:
        invalid.append(f"proposal saturation ratio is {saturation:.2%}")
    if any(
        int(end["sample_overwrite_count"]) > int(start["sample_overwrite_count"])
        or int(end["proposal_overwrite_count"]) > int(start["proposal_overwrite_count"])
        for start, end in zip(window.starts, window.ends, strict=True)
    ):
        invalid.append("node measurement buffer overwrote samples")
    recovered_at = window.recovered_at
    if recovered_at is not None and recovered_at >= reference["seconds"]:
        recovered_at = None
    if window.sleep_at is not None and (window.wake_at is None or window.wake_at >= reference["seconds"]):
        if window.wake_at is not None and window.wake_at - window.start_snapshot_seconds < reference["seconds"]:
            invalid.append("wake boundary is uncertain within the start snapshot request interval")
        else:
            invalid.append("wake occurred outside the measured block window")
    row = {
        "protocol": protocol,
        "faults": faults,
        "sleep_bound": sleeps,
        "nodes": len(measurements),
        "block_size": block_size,
        "repeat": repeat,
        "sleep_node": sleep_nodes[0] if len(sleep_nodes) == 1 else None,
        "sleep_nodes": json.dumps(sleep_nodes),
        "ingress_node": ingress_node,
        "valid": not invalid,
        "invalid_reasons": "; ".join(invalid),
        "reference_node": reference["node_id"],
        "agreement_node_count": len(agreeing_nodes),
        "required_agreement_nodes": required_agreement,
        "outlier_nodes": json.dumps(outlier_nodes),
        "measurement_seconds": reference["seconds"],
        "committed_blocks": reference["blocks"],
        "committed_transactions": reference["transactions"],
        "throughput_tps": reference["tps"],
        "node_tps": json.dumps({item["node_id"]: item["tps"] for item in measurements}),
        "supply_tps": (window.supply_end - window.supply_start) / window.elapsed,
        "full_block_ratio": fill_ratio,
        "saturated_proposal_ratio": saturation,
        "latency_samples": len(latencies),
        "latency_boundary": latency_boundary,
        "latency_mean_ms": statistics.fmean(latencies) if latencies else math.nan,
        "latency_p50_ms": percentile(latencies, 0.50),
        "latency_p95_ms": percentile(latencies, 0.95),
        "latency_p99_ms": percentile(latencies, 0.99),
        "sleep_at_seconds": window.sleep_at,
        "wake_at_seconds": window.wake_at,
        "wake_requested_at_seconds": window.wake_requested_at,
        "recovered_at_seconds": recovered_at,
        "start_snapshot_seconds": window.start_snapshot_seconds,
        "recovery_completed": recovered_at is not None,
        "recovery_seconds": (
            recovered_at - window.wake_requested_at
            if recovered_at is not None and window.wake_requested_at is not None
            else None
        ),
        "prepared_transactions": load.generated_transactions,
        "load_retry_rounds": load.retry_rounds,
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
    completed = set(by_case)
    summaries = list(by_case.values())
    blocks = [
        row for row in optional_csv(output / "blocks.csv") if case_key(row) in completed
    ]
    timeline_keys = {(key[0], key[3], key[4]) for key in completed}
    timeline = [
        row
        for row in optional_csv(output / "timeline.csv")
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
                str(row["sleep_nodes"]),
            )
            groups.setdefault(key, []).append(row)
    result = []
    for key, group in sorted(groups.items(), key=lambda item: str(item[0])):
        throughput = [float(row["throughput_tps"]) for row in group]
        latency = [float(row["latency_mean_ms"]) for row in group]
        recovery = [float(row["recovery_seconds"]) for row in group if row["recovery_seconds"]]
        result.append(
            {
                "protocol": key[0],
                "faults": key[1],
                "sleep_bound": key[2],
                "block_size": key[3],
                "sleep_nodes": key[4],
                "repeats": len(group),
                "throughput_mean_tps": statistics.fmean(throughput),
                "throughput_stdev_tps": statistics.stdev(throughput) if len(group) > 1 else 0.0,
                "latency_boundary": group[0]["latency_boundary"],
                "latency_mean_ms": statistics.fmean(latency),
                "latency_stdev_ms": statistics.stdev(latency) if len(group) > 1 else 0.0,
                "recovery_mean_seconds": statistics.fmean(recovery) if recovery else None,
            }
        )
    return result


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


def parse_args(arguments: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--protocol", action="append", choices=[*PROTOCOLS, "all"])
    parser.add_argument("--faults", type=int, default=1)
    parser.add_argument("--committee-size", type=int, help="Use the same committee size for selected protocols with threshold key setup")
    parser.add_argument("--sleep-bound", type=int, default=1)
    parser.add_argument("--min-block-txs", type=int, default=100)
    parser.add_argument("--max-block-txs", type=int, default=1000)
    parser.add_argument("--step", type=int, default=100)
    parser.add_argument("--transaction-bytes", type=int, default=DEFAULT_TRANSACTION_BYTES)
    parser.add_argument("--repeats", type=int, default=5)
    parser.add_argument("--warmup-blocks", type=int, default=DEFAULT_PHASE_BLOCKS)
    parser.add_argument("--measure-blocks", type=int, default=DEFAULT_PHASE_BLOCKS)
    parser.add_argument("--phase-timeout", type=float, default=300.0,
                        help="failure deadline per block phase, in seconds")
    parser.add_argument(
        "--pending-blocks", type=int, default=PROPOSAL_CANDIDATE_FACTOR,
        help="pending capacity in blocks (2..8; default: 8, including pipeline/refill headroom)",
    )
    parser.add_argument(
        "--batch-size",
        type=int,
        help="transactions per request (default: current block size)",
    )
    parser.add_argument("--load-workers", type=int, default=1)
    parser.add_argument("--reserve-blocks", type=int,
                        help="prepared supply in full-block equivalents (default: twice the requested phases plus buffering)")
    parser.add_argument("--ingress-node", type=int, default=1)
    sleep = parser.add_mutually_exclusive_group()
    sleep.add_argument("--sleep-node", type=int)
    sleep.add_argument("--sleep-count", type=int)
    parser.add_argument("--sleep-at-block", type=int,
                        help="sleep after this many measurement commits (default: halfway)")
    parser.add_argument("--sleep-for-seconds", type=float, default=1.0)
    parser.add_argument("--recovery-timeout", type=float, default=30.0)
    parser.add_argument("--startup-timeout", type=float, default=45.0)
    parser.add_argument("--request-timeout", type=float, default=10.0)
    parser.add_argument("--base-public-port", type=int, default=28000)
    parser.add_argument("--base-admin-port", type=int, default=28500)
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


def validate_args(args: argparse.Namespace) -> tuple[list[str], list[int]]:
    sizes = block_sizes(args.min_block_txs, args.max_block_txs, args.step)
    protocols = args.protocol or ["guppy"]
    protocols = list(PROTOCOLS) if "all" in protocols else list(dict.fromkeys(protocols))
    if args.faults <= 0 or args.sleep_bound < 0:
        raise BenchmarkError("faults must be positive and sleep-bound non-negative")
    if (
        args.repeats <= 0
        or not 2 <= args.pending_blocks <= PROPOSAL_CANDIDATE_FACTOR
        or (args.batch_size is not None and args.batch_size <= 0)
    ):
        raise BenchmarkError(
            "repeats and batch-size must be positive; "
            f"pending-blocks must be in 2..={PROPOSAL_CANDIDATE_FACTOR}"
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
        args.recovery_timeout,
    ) <= 0:
        raise BenchmarkError("timeouts must be positive")
    largest = max(
        case_committee_size(args, name)
        for name in protocols
    )
    ranges = [
        set(range(base + 1, base + largest + 1))
        for base in (args.base_public_port, args.base_admin_port, args.base_p2p_port)
    ]
    if min(args.base_public_port, args.base_admin_port, args.base_p2p_port) < 0 or max(
        set().union(*ranges)
    ) > 65_535:
        raise BenchmarkError("derived ports are outside the TCP range")
    if any(ranges[left] & ranges[right] for left, right in ((0, 1), (0, 2), (1, 2))):
        raise BenchmarkError("public, admin, and P2P port ranges overlap")
    smallest = min(
        case_committee_size(args, name)
        for name in protocols
    )
    if not 1 <= args.ingress_node <= smallest:
        raise BenchmarkError("ingress-node is outside a selected committee")
    if args.sleep_count is not None and args.sleep_count <= 0:
        raise BenchmarkError("sleep-count must be positive")
    if args.sleep_node is not None or args.sleep_count is not None:
        if len(protocols) != 1:
            raise BenchmarkError("sleep experiments run one protocol at a time")
        nodes = case_committee_size(args, protocols[0])
        selected = selected_sleep_nodes(args, protocols[0])
        if any(node_id < 1 or node_id > nodes for node_id in selected):
            raise BenchmarkError("sleep node is outside the committee")
        if args.ingress_node in selected:
            raise BenchmarkError("sleep nodes and ingress-node must differ")
        if len(selected) > nodes - 2:
            raise BenchmarkError("sleep selection leaves no awake non-ingress measurement node")
        required = nodes - args.faults - (args.sleep_bound if PROTOCOLS[protocols[0]].sleepy else 0)
        if nodes - len(selected) < required:
            raise BenchmarkError("sleep selection leaves fewer awake nodes than the protocol progress quorum")
        sleep_limit = (PROTOCOLS[protocols[0]].preset or {}).get("max_sleepers")
        if sleep_limit is not None and len(selected) > _parameter(sleep_limit, {
            "node_count": nodes, "faults": args.faults, "sleeps": args.sleep_bound,
        }):
            raise BenchmarkError("sleep selection exceeds the protocol's awake-population bound")
        sleep_at = args.sleep_at_block if args.sleep_at_block is not None else args.measure_blocks // 2
        if not 0 <= sleep_at < args.measure_blocks or args.sleep_for_seconds < 0:
            raise BenchmarkError("sleep block must be inside the measurement window; duration must be non-negative")
    return protocols, sizes


def selected_sleep_nodes(args: argparse.Namespace, protocol: str) -> list[int]:
    if args.sleep_node is not None:
        return [args.sleep_node]
    if args.sleep_count is None:
        return []
    nodes = case_committee_size(args, protocol)
    return [
        node_id
        for node_id in range(1, nodes + 1)
        if node_id != args.ingress_node
    ][: args.sleep_count]


RESUME_ARGUMENTS = (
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
    "sleep_node",
    "sleep_count",
    "sleep_at_block",
    "sleep_for_seconds",
    "recovery_timeout",
    "phase_timeout",
    "startup_timeout",
    "request_timeout",
    "base_public_port",
    "base_admin_port",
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
    sleep_nodes: list[int],
    case_root: Path,
    attempt: int,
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
        args.base_admin_port,
        args.base_p2p_port,
        binary,
        bool(sleep_nodes),
        committee_size=case_committee_size(args, protocol),
    )
    if args.load_workers > layout.pending_capacity:
        raise BenchmarkError("load-workers exceeds the funded pending account count")
    reserve_blocks = args.reserve_blocks or (2 * (args.warmup_blocks + args.measure_blocks) + 4 * args.pending_blocks)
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
    ) as load, Cluster(layout, binary) as cluster:
        cluster.start(args.startup_timeout)
        load.start()
        wait_until_primed(
            layout.endpoints[args.ingress_node - 1],
            layout.pending_capacity,
            args.startup_timeout,
            args.request_timeout,
            cluster,
            load,
        )
        required = len(layout.endpoints) - args.faults - sleeps
        awake = [node for node in range(1, len(layout.endpoints) + 1) if node not in sleep_nodes]
        warmup_starts = snapshots_at(layout.endpoints, args.request_timeout)
        warmup_ends = wait_for_blocks(
            layout, cluster, load, warmup_starts, args.warmup_blocks, awake,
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
            sleep_nodes,
            args.sleep_at_block if args.sleep_at_block is not None else args.measure_blocks // 2,
            args.sleep_for_seconds,
            args.recovery_timeout,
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
                "warmup": {"target_blocks": args.warmup_blocks, "starts": warmup_starts, "ends": warmup_ends},
                "window": {
                    "target_blocks": args.measure_blocks,
                    "start_snapshot_seconds": window.start_snapshot_seconds,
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
            sleep_nodes,
            window,
            samples_by_node,
            load,
        )
        preset = PROTOCOLS[protocol].preset or {}
        summary["certificate_scheme"] = preset.get("certificate_scheme", "threshold-bls12-381" if preset.get("threshold_quorum") else "protocol-defined")
        summary["progress_quorum"] = len(layout.endpoints) - args.faults - sleeps
        summary["warmup_blocks"] = args.warmup_blocks
        summary["measure_blocks"] = args.measure_blocks
        summary["attempt"] = attempt
        summary["case_path"] = str(case_root)
        write_json(case_root / "attempt-summary.json", summary)
        if not summary["valid"]:
            raise BenchmarkError(summary["invalid_reasons"])
        return (
            summary,
            case_blocks,
            timeline_rows(protocol, block_size, repeat, window, samples_by_node),
        )
