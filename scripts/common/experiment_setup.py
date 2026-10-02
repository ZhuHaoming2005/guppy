"""Shared disposable-run filesystem, client, account, and command setup."""

from __future__ import annotations

import os
import shutil
import time
from pathlib import Path
from typing import Any, Callable

from common.artifact_io import read_json, write_json


def genesis_envelope(
    *,
    chain_id: str,
    members: list[dict[str, Any]],
    initial_accounts: list[dict[str, str]],
    consensus_critical_limits: dict[str, Any],
    manifest: dict[str, Any],
) -> dict[str, Any]:
    """Build the fixed human-genesis envelope shared by local experiments."""
    return {
        "chain_id": chain_id,
        "members": members,
        "initial_accounts": initial_accounts,
        "consensus_critical_limits": consensus_critical_limits,
        "manifest": manifest,
    }


def protocol_timing_report(definition) -> dict[str, int] | None:
    """Stamp the protocol-owned local timing declaration; this is not a measurement."""
    declaration = (definition.preset or {}).get("absolute_timing")
    if declaration is None:
        return None
    return {
        **declaration,
        "observed_unix_ms": int(time.time() * 1000),
    }


def initial_accounts(
    accounts: dict[int, dict[str, Any]],
    account_ids: tuple[int, ...],
    balance: Callable[[int], int],
) -> list[dict[str, str]]:
    return [
        {
            "address": str(accounts[account_id]["address"]),
            "balance": str(balance(account_id)),
            "next_nonce": "0",
        }
        for account_id in account_ids
    ]


def binary_name(base: str) -> str:
    return f"{base}.exe" if os.name == "nt" else base


def required_file(path: Path, label: str, error_type: type[Exception]) -> Path:
    if not path.is_file():
        raise error_type(f"{label} is missing: {path}")
    return path


def client_json(
    arguments: list[str],
    *,
    run_root: Path,
    run_command: Callable[..., Any],
    error_type: type[Exception],
    needs_genesis: bool = True,
) -> Any:
    client = required_file(
        run_root / "client" / binary_name("guppy-client"), "Client binary", error_type
    )
    command = [str(client)]
    if needs_genesis:
        genesis = required_file(
            run_root / "client" / "trusted-genesis.borsh", "Trusted genesis", error_type
        )
        command.extend(["--genesis", str(genesis)])
    return run_command(
        [*command, "--json", *arguments],
        cwd=run_root / "client",
        capture_json=True,
    )


def node_runtime_command(
    node_dir: Path,
    *,
    ignore_reconnect_messages: bool = False,
) -> list[str]:
    command = [
        str(node_dir / binary_name("guppy-node")),
        "--config",
        str(node_dir / "node.toml"),
        "--debug",
    ]
    if ignore_reconnect_messages:
        command.append("--ignore-reconnect-messages")
    return command


def recreate_run(
    repository_root: Path,
    run_root: Path,
    *,
    force: bool,
    node_count: int,
    error_type: type[Exception],
    stop_tracked: Callable[[], None],
    occupied_ports: Callable[[int], list[int]],
    remove_tree: Callable[[Path], None] | None = None,
) -> None:
    resolved_repository = repository_root.resolve()
    resolved_run = run_root.resolve()
    if resolved_run.parent != resolved_repository or resolved_run.name != "run":
        raise error_type(f"Refusing to remove an unexpected directory: {resolved_run}")
    if run_root.exists():
        if not force:
            raise error_type("run already exists; pass --force to replace it")
        stop_tracked()
        occupied = occupied_ports(max(node_count, 6))
        if occupied:
            raise error_type(
                "Experiment ports are still in use; refusing to replace an active run: "
                + ", ".join(str(port) for port in occupied)
            )
        (remove_tree or shutil.rmtree)(run_root)
    (run_root / "client" / "accounts").mkdir(parents=True)
    (run_root / "client" / "transactions").mkdir(parents=True)
    for node_id in range(1, node_count + 1):
        (run_root / f"node-{node_id}" / "tls").mkdir(parents=True)


def copy_runtime_files(run_root: Path, release_root: Path, node_count: int) -> None:
    client_binary = binary_name("guppy-client")
    node_binary = binary_name("guppy-node")
    shutil.copy2(release_root / client_binary, run_root / "client" / client_binary)
    for node_id in range(1, node_count + 1):
        node_dir = run_root / f"node-{node_id}"
        shutil.copy2(release_root / node_binary, node_dir / node_binary)


def generate_identities_and_account(
    run_root: Path,
    node_count: int,
    run_command: Callable[..., Any],
    error_type: type[Exception],
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    client = required_file(
        run_root / "client" / binary_name("guppy-client"), "Client binary", error_type
    )
    identities = []
    for node_id in range(1, node_count + 1):
        identity_path = run_root / f"node-{node_id}" / "identity.json"
        run_command(
            [
                str(client), "--json", "keygen", "node", "--node-id", str(node_id),
                "--output", str(identity_path),
            ],
            cwd=run_root / "client",
        )
        identities.append(read_json(identity_path))
    initial_path = run_root / "client" / "accounts" / "initial.json"
    run_command(
        [str(client), "--json", "account", "create", "--output", str(initial_path)],
        cwd=run_root / "client",
    )
    return identities, read_json(initial_path)


def local_worker_budget(node_count: int) -> tuple[int, int]:
    """Reserve independent CPU lanes and one async scheduler per local node."""
    if node_count < 1:
        raise ValueError("node_count must be positive")
    available = (os.process_cpu_count() if hasattr(os, "process_cpu_count") else os.cpu_count()) or 1
    return max(2, available // node_count - 1), 1


def provision_threshold_keys(run_root, binary, definition, genesis, run_command):
    """Install independently generated identity shares and bind public keys to genesis."""
    specification = (definition.preset or {}).get("threshold_quorum")
    if specification is None:
        return
    from common.protocol_definitions import _parameter
    manifest = genesis["manifest"]
    members = sorted(genesis["members"], key=lambda member: member["node_id"])
    quorum = _parameter(specification, {
        "node_count": len(members), "faults": manifest["fault_bound_f"],
        "sleeps": manifest["sleep_bound_s"],
    })
    directory = run_root / "threshold-keys"
    run_command([str(binary), "--generate-threshold-keys", str(directory),
                 "--threshold-members", str(len(members)), "--threshold-quorum", str(quorum)])
    public = read_json(directory / "public.json")
    if public["members"] != len(members) or public["quorum"] != quorum:
        raise ValueError("threshold setup committee/quorum mismatch")
    manifest["protocol_params"]["threshold_public_keys"] = public["threshold_public_keys"]
    for index, member in enumerate(members):
        path = run_root / f"node-{member['node_id']}" / "identity.json"
        identity = read_json(path)
        share = directory / f"share-{index}.hex"
        identity["threshold_secret_share"] = share.read_text(encoding="ascii").strip()
        write_json(path, identity)
        share.unlink()
