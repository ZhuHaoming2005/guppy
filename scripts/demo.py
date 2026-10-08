#!/usr/bin/env python3
"""Build, prepare, launch, and operate a local GUPPY consensus demonstration."""

from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from common import experiment_setup as setup
from common.artifact_io import read_json, write_json, write_text
from common.experiment_setup import binary_name, node_runtime_command
from common.experiment_runtime import (
    DEFAULT_PUBLIC_PORT,
    ensure_release_binaries,
    node_config,
    occupied_node_ports as occupied_demo_ports,
    run_captured_command,
    stop_tracked_processes,
    wait_ready,
)
from common.protocol_definitions import (
    PROTOCOLS,
    ProtocolDefinition,
    protocol_parameters,
    validate_compiled_presets,
)
from common.tls_material import write_ephemeral_tls_material
from common.process_identity import capture_owned_identity


REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
RUN_ROOT = REPOSITORY_ROOT / "run"
RELEASE_ROOT = REPOSITORY_ROOT / "target" / "release"
CHAIN_ID = "47" * 32
TERMINAL_PID_TIMEOUT_SECONDS = 10


class DemoError(RuntimeError):
    """A user-facing demo operation failure."""


def run_command(
    arguments: list[str],
    *,
    cwd: Path = REPOSITORY_ROOT,
    capture_json: bool = False,
) -> Any:
    return run_captured_command(
        arguments,
        cwd=cwd,
        capture_json=capture_json,
        error_type=DemoError,
        show_command=not capture_json,
    )


def ask_text(prompt: str, default: str) -> str:
    value = input(f"{prompt} [{default}]: ").strip()
    return value or default


def ask_integer(prompt: str, default: int, minimum: int = 1) -> int:
    while True:
        value = ask_text(prompt, str(default))
        try:
            parsed = int(value)
        except ValueError:
            print("Enter an integer.")
            continue
        if parsed < minimum:
            print(f"The value must be at least {minimum}.")
            continue
        return parsed


def ask_yes_no(prompt: str, default: bool) -> bool:
    suffix = "Y/n" if default else "y/N"
    value = input(f"{prompt} [{suffix}]: ").strip().lower()
    if not value:
        return default
    return value in {"y", "yes"}


def terminal_pid_path(node_id: int) -> Path:
    return RUN_ROOT / f".node-{node_id}-terminal.pid"


def run_node_in_terminal(
    node_id: int,
    *,
    ignore_reconnect_messages: bool = False,
) -> None:
    metadata = load_demo_metadata()
    node_count = int(metadata["node_count"])
    if node_id < 1 or node_id > node_count:
        raise DemoError(f"Node ID must be between 1 and {node_count}")
    node_dir = RUN_ROOT / f"node-{node_id}"
    executable = node_dir / binary_name("guppy-node")
    config = node_dir / "node.toml"
    if not executable.is_file() or not config.is_file():
        raise DemoError(f"Node {node_id} is not prepared")
    os.chdir(node_dir)
    if os.name != "nt" and os.getpgrp() != os.getpid():
        os.setsid()
    process = subprocess.Popen(
        node_runtime_command(
            node_dir,
            ignore_reconnect_messages=ignore_reconnect_messages,
        ),
        env=os.environ.copy(),
    )
    try:
        identity = capture_owned_identity(process)
        if identity is None:
            raise DemoError(f"Node {node_id} exited before its identity was recorded")
        write_json(terminal_pid_path(node_id), {"pid": process.pid, "identity": identity})
        return_code = process.wait()
        if return_code != 0:
            raise DemoError(f"Node {node_id} exited with code {return_code}")
    finally:
        terminal_pid_path(node_id).unlink(missing_ok=True)
        if process.poll() is None:
            process.terminate()
            process.wait(timeout=10)


def launch_external_terminal(node_id: int) -> None:
    helper = [
        sys.executable,
        str(Path(__file__).resolve()),
        "--node-terminal",
        str(node_id),
    ]
    if sys.platform == "darwin":
        shell_command = shlex.join(helper) + "; exit"
        apple_script = (
            'tell application "Terminal" to do script '
            + json.dumps(shell_command, ensure_ascii=False)
        )
        completed = subprocess.run(
            [
                "osascript",
                "-e",
                apple_script,
                "-e",
                'tell application "Terminal" to activate',
            ],
            text=True,
            encoding="utf-8",
            errors="replace",
            capture_output=True,
            check=False,
        )
        if completed.returncode != 0:
            details = (completed.stderr or completed.stdout).strip()
            raise DemoError(f"Could not open macOS Terminal for node {node_id}: {details}")
        return
    if sys.platform.startswith("linux"):
        candidates = [
            ("x-terminal-emulator", ["-e"]),
            ("gnome-terminal", ["--"]),
            ("konsole", ["-e"]),
            ("xfce4-terminal", ["--disable-server", "-x"]),
            ("mate-terminal", ["--"]),
            ("xterm", ["-e"]),
        ]
        for executable_name, prefix in candidates:
            terminal = shutil.which(executable_name)
            if terminal is None:
                continue
            subprocess.Popen(
                [terminal, *prefix, *helper],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
            return
        raise DemoError(
            "Console mode requires x-terminal-emulator, gnome-terminal, konsole, "
            "xfce4-terminal, mate-terminal, or xterm"
        )
    raise DemoError(f"Console windows are not supported on platform {sys.platform}")


def wait_for_terminal_node_record(node_id: int) -> dict[str, Any]:
    pid_path = terminal_pid_path(node_id)
    deadline = time.monotonic() + TERMINAL_PID_TIMEOUT_SECONDS
    while time.monotonic() < deadline:
        if pid_path.is_file():
            try:
                record = read_json(pid_path)
                os.kill(int(record["pid"]), 0)
                if not isinstance(record["identity"], dict):
                    raise ValueError("missing node process identity")
            except (OSError, ValueError, KeyError, TypeError):
                time.sleep(0.1)
                continue
            pid_path.unlink(missing_ok=True)
            return record
        time.sleep(0.1)
    pid_path.unlink(missing_ok=True)
    raise DemoError(
        f"Node {node_id} did not report its PID after opening the terminal window"
    )


def stop_tracked_nodes(quiet: bool = False) -> None:
    stop_tracked_processes(RUN_ROOT / "pids.json", DemoError, quiet=quiet)


def safely_recreate_run(force: bool, node_count: int) -> None:
    replace = RUN_ROOT.exists()
    if replace:
        if not force and not ask_yes_no("run already exists. Stop tracked nodes and rebuild it?", False):
            raise DemoError("run rebuild was cancelled")
    setup.recreate_run(
        REPOSITORY_ROOT,
        RUN_ROOT,
        force=replace,
        node_count=node_count,
        error_type=DemoError,
        stop_tracked=lambda: stop_tracked_nodes(quiet=True),
        occupied_ports=occupied_demo_ports,
    )


def client_json(arguments: list[str], *, needs_genesis: bool = True) -> Any:
    return setup.client_json(
        arguments,
        run_root=RUN_ROOT,
        run_command=run_command,
        error_type=DemoError,
        needs_genesis=needs_genesis,
    )


def normalize_external_node(value: str) -> str:
    candidate = value.strip()
    if not candidate:
        raise DemoError("Node endpoint cannot be empty")
    if "://" not in candidate:
        candidate = f"http://{candidate}"
    parsed = urlsplit(candidate)
    try:
        port = parsed.port
    except ValueError as error:
        raise DemoError(f"Invalid node endpoint {value}: {error}") from error
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or port is None
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in {"", "/"}
        or parsed.query
        or parsed.fragment
    ):
        raise DemoError(
            f"Node endpoint must contain only an HTTP(S) address and port: {value}"
        )
    host = parsed.hostname
    if ":" in host:
        host = f"[{host}]"
    return f"{parsed.scheme}://{host}:{port}"


def external_nodes_from_input(arguments: list[str]) -> list[str]:
    if arguments:
        nodes = [normalize_external_node(value) for value in arguments]
    else:
        nodes = []
        while True:
            address = ask_text("Node address", "127.0.0.1")
            port = ask_integer("Node HTTP port", DEFAULT_PUBLIC_PORT + len(nodes) + 1)
            nodes.append(normalize_external_node(f"{address}:{port}"))
            if not ask_yes_no("Add another node?", False):
                break
    if len(set(nodes)) != len(nodes):
        raise DemoError("Node endpoints must be distinct")
    return nodes


def prepare_client_only(
    node_arguments: list[str], trusted_genesis_argument: Path | None
) -> None:
    source_binary = RELEASE_ROOT / binary_name("guppy-client")
    if not source_binary.is_file():
        raise DemoError(
            f"{source_binary} is missing; build guppy-client before using --client-only"
        )
    client_dir = RUN_ROOT / "client"
    account_dir = client_dir / "accounts"
    transaction_dir = client_dir / "transactions"
    account_dir.mkdir(parents=True, exist_ok=True)
    transaction_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(source_binary, client_dir / source_binary.name)

    trusted_destination = client_dir / "trusted-genesis.borsh"
    trusted_source = trusted_genesis_argument
    if trusted_source is None and not trusted_destination.is_file():
        trusted_source = Path(
            input("Trusted genesis file: ").strip()
        )
    if trusted_source is not None:
        trusted_source = trusted_source.expanduser().resolve()
        if not trusted_source.is_file():
            raise DemoError(f"Trusted genesis file does not exist: {trusted_source}")
        if trusted_source != trusted_destination.resolve():
            shutil.copy2(trusted_source, trusted_destination)
    if not trusted_destination.is_file():
        raise DemoError("run/client/trusted-genesis.borsh is missing")

    nodes = external_nodes_from_input(node_arguments)
    existing_metadata: dict[str, Any] = {}
    metadata_path = RUN_ROOT / "demo.json"
    if metadata_path.is_file():
        try:
            existing_metadata = read_json(metadata_path)
        except (OSError, json.JSONDecodeError):
            existing_metadata = {}
    metadata = {
        "protocol": existing_metadata.get("protocol", "external"),
        "protocol_label": existing_metadata.get("protocol_label", "External"),
        "node_count": len(nodes),
        "public_nodes": nodes,
    }
    for key in ("initial_account", "initial_account_address", "initial_balance"):
        if key in existing_metadata:
            metadata[key] = existing_metadata[key]
    write_json(metadata_path, metadata)
    print(f"Client-only run is ready for {len(nodes)} existing node(s).")
    if len(nodes) == 1:
        print(
            "Warning: one endpoint may be insufficient for verified f+1 receipt acceptance."
        )
    print("No node directories, configurations, or processes were changed.")


def genesis_document(
    definition: ProtocolDefinition,
    identities: list[dict[str, Any]],
    initial_account: dict[str, Any],
    *,
    initial_balance: int,
) -> dict[str, Any]:
    return setup.genesis_envelope(
        chain_id=CHAIN_ID,
        members=[
            {
                "node_id": identity["node_id"],
                "ed25519_public_key": identity["ed25519_public_key"],
                "x25519_public_key": identity["x25519_public_key"],
            }
            for identity in identities
        ],
        initial_accounts=[
            {
                "address": initial_account["address"],
                "balance": str(initial_balance),
                "next_nonce": "0",
            }
        ],
        consensus_critical_limits={
            "max_tx_bytes": 4096,
            "max_memo_bytes": 256,
            "max_transactions_per_block": 100,
            "max_block_bytes": 1_000_000,
            "max_tx_lifetime_blocks": "1000",
            "max_certificate_signers": definition.node_count,
            "max_protocol_payload_bytes": 1_048_576,
            "max_sync_object_bytes": "4194304",
            "max_sync_session_bytes": "8388608",
            "max_sync_chunk_bytes": 65_536,
            "max_recovery_manifest_entries": 128,
        },
        manifest={
            "protocol_id": definition.protocol_id,
            "epoch": "1",
            "fault_bound_f": definition.fault_bound_f,
            "sleep_bound_s": definition.sleep_bound_s,
            "protocol_params": protocol_parameters(
                definition.name,
                faults=definition.fault_bound_f,
                sleeps=definition.sleep_bound_s,
                node_count=len(identities),
            ),
        },
    )


def choose_protocol(default: str = "guppy") -> str:
    names = list(PROTOCOLS)
    print("\nSelect a consensus protocol:")
    for index, name in enumerate(names, 1):
        definition = PROTOCOLS[name]
        print(f"{index}. {definition.label} ({definition.node_count} nodes)")
    default_index = names.index(default) + 1
    choice = ask_text("Protocol", str(default_index))
    try:
        index = int(choice) - 1
        if index < 0 or index >= len(names):
            raise IndexError(index)
        return names[index]
    except (ValueError, IndexError) as error:
        raise DemoError("Invalid protocol selection") from error


def validate_protocol_definitions() -> None:
    """Reject demo metadata that has drifted from the frozen protocol manifests."""
    for name, definition in PROTOCOLS.items():
        path = REPOSITORY_ROOT / "manifests" / f"{name}.json"
        try:
            manifest = read_json(path)
        except (OSError, json.JSONDecodeError) as error:
            raise DemoError(f"Cannot read protocol manifest {path}: {error}") from error
        expected = int(manifest["protocol_id"])
        configured = definition.protocol_id
        if configured != expected:
            raise DemoError(
                f"Demo protocol {name} does not match {path.name}: "
                f"configured={configured}, manifest={expected}"
            )


def prepare_run(
    skip_build: bool, force: bool, defaults: bool, requested_protocol: str = "guppy"
) -> None:
    validate_protocol_definitions()
    protocol_name = requested_protocol
    definition = PROTOCOLS[protocol_name]
    node_count = definition.node_count
    ensure_release_binaries(skip_build, REPOSITORY_ROOT, run_command, DemoError)
    validate_compiled_presets(RELEASE_ROOT / setup.binary_name("guppy-node"), [protocol_name])
    safely_recreate_run(force, node_count)
    setup.copy_runtime_files(RUN_ROOT, RELEASE_ROOT, node_count)
    tls_fingerprints = write_ephemeral_tls_material(
        RUN_ROOT,
        range(1, node_count + 1),
        context=f"{protocol_name} demo",
    )
    identities, initial_account = setup.generate_identities_and_account(
        RUN_ROOT, node_count, run_command, DemoError
    )

    initial_balance = 1_000_000 if defaults else ask_integer("Initial account balance", 1_000_000)
    max_chain_items = 1_000

    genesis = genesis_document(
        definition,
        identities,
        initial_account,
        initial_balance=initial_balance,
    )
    setup.provision_threshold_keys(RUN_ROOT, RUN_ROOT / "node-1" / setup.binary_name("guppy-node"), definition, genesis, run_command)
    write_json(RUN_ROOT / "genesis.json", genesis)
    timing = setup.protocol_timing_report(definition)
    if timing is not None:
        write_json(RUN_ROOT / "timing.json", timing)
    for node_id in range(1, node_count + 1):
        write_text(
            RUN_ROOT / f"node-{node_id}" / "node.toml",
            node_config(
                node_id,
                node_count,
                max_chain_items,
                tls_fingerprints=tls_fingerprints,
                absolute_timing=timing is not None,
            ),
        )

    node_one = RUN_ROOT / "node-1" / binary_name("guppy-node")
    run_command(
        [
            str(node_one),
            "--build-genesis",
            str(RUN_ROOT / "genesis.json"),
            "--genesis-output",
            str(RUN_ROOT / "client" / "trusted-genesis.borsh"),
        ]
    )
    for node_id in range(1, node_count + 1):
        node_dir = RUN_ROOT / f"node-{node_id}"
        run_command(
            [str(node_dir / binary_name("guppy-node")), "--config", str(node_dir / "node.toml"), "--check-config"],
            cwd=node_dir,
        )

    metadata = {
        "protocol": protocol_name,
        "protocol_label": definition.label,
        "node_count": node_count,
        "initial_account": "initial",
        "initial_account_address": initial_account["address"],
        "initial_balance": str(initial_balance),
        "runtime_mode": "debug",
        "public_nodes": [
            f"http://127.0.0.1:{DEFAULT_PUBLIC_PORT + node_id}"
            for node_id in range(1, node_count + 1)
        ],
    }
    write_json(RUN_ROOT / "demo.json", metadata)
    print(f"\nrun is ready: {definition.label}, {node_count} nodes.")
    print(f"Initial account: {initial_account['address']}")


def launch_nodes(mode: str) -> None:
    if mode not in {"console", "silent"}:
        raise DemoError(f"Unknown launch mode: {mode}")
    if (RUN_ROOT / "pids.json").exists():
        raise DemoError("Node PIDs are already recorded; stop the nodes or remove stale processes first")
    creation_flags = 0
    if os.name == "nt":
        creation_flags = subprocess.CREATE_NEW_CONSOLE if mode == "console" else subprocess.CREATE_NO_WINDOW
    records = []
    metadata = load_demo_metadata()
    node_count = int(metadata["node_count"])
    for node_id in range(1, node_count + 1):
        node_dir = RUN_ROOT / f"node-{node_id}"
        environment = os.environ.copy()
        stdout: Any = subprocess.DEVNULL if mode == "silent" else None
        stderr: Any = subprocess.DEVNULL if mode == "silent" else None
        if mode == "console" and os.name != "nt":
            pid_marker = terminal_pid_path(node_id)
            pid_marker.unlink(missing_ok=True)
            launch_external_terminal(node_id)
            process_record = wait_for_terminal_node_record(node_id)
        else:
            process = subprocess.Popen(
                node_runtime_command(node_dir),
                cwd=node_dir,
                env=environment,
                stdin=subprocess.DEVNULL,
                stdout=stdout,
                stderr=stderr,
                creationflags=creation_flags,
                start_new_session=os.name != "nt",
            )
            try:
                identity = capture_owned_identity(process)
                if identity is None:
                    raise DemoError(f"Node {node_id} exited before its identity was recorded")
            except BaseException:
                if process.poll() is None:
                    process.terminate()
                    process.wait(timeout=10)
                raise
            process_record = {"pid": process.pid, "identity": identity}
        records.append({"node_id": node_id, **process_record, "mode": mode})
        write_json(RUN_ROOT / "pids.json", records)
    print(f"Started {node_count} {metadata['protocol_label']} nodes in {mode} mode.")
    if mode == "console" and os.name != "nt":
        print(f"Opened one terminal window for each of the {node_count} nodes.")
    if mode == "silent":
        print("Node console output is discarded; detailed node logs remain enabled.")
    print(
        "Validator runtime state is memory-only; detailed logs are flushed to each "
        "run/node-N/logs/node.log, and every process restart begins at genesis."
    )
    print("Detailed client logs are stored in run/client/logs/client.log.")
    wait_until_ready()


def wait_until_ready(timeout_seconds: int = 30) -> None:
    nodes = public_nodes()
    node_ids = tuple(range(1, len(nodes) + 1))
    wait_ready(
        node_ids,
        lambda node_id: nodes[node_id - 1],
        client_json,
        DemoError,
        timeout_seconds,
    )
    print(f"All {len(nodes)} nodes are ready.")


def public_nodes() -> list[str]:
    metadata = load_demo_metadata()
    return [str(endpoint) for endpoint in metadata["public_nodes"]]


def choose_submission_node() -> str | None:
    nodes = public_nodes()
    if not nodes:
        raise DemoError("No submission nodes are configured")

    print("\nSelect the transaction submission node:")
    print("auto. Use one ready node and fail over only if submission fails")
    for node_id, endpoint in enumerate(nodes, 1):
        print(f"{node_id}. Node {node_id}: {endpoint}")

    choice = ask_text("Submission node", "auto").lower()
    if choice != "auto":
        try:
            selected_index = int(choice) - 1
        except ValueError as error:
            raise DemoError("Select auto or a configured node number") from error
        if selected_index < 0 or selected_index >= len(nodes):
            raise DemoError("Invalid submission node selection")
        return nodes[selected_index]

    return None


def submit_signed_transaction(
    signed: Path,
    selected_node: str | None,
    preferred_node: str,
) -> tuple[str, dict[str, Any]]:
    if selected_node is not None:
        candidates = [selected_node]
    else:
        candidates = [preferred_node]
        candidates.extend(
            endpoint for endpoint in public_nodes() if endpoint != preferred_node
        )

    errors = []
    for endpoint in candidates:
        try:
            result = client_json(
                ["tx", "submit", "--node", endpoint, "--signed", str(signed)]
            )
            return endpoint, result
        except (DemoError, OSError, KeyError, ValueError) as error:
            if selected_node is not None:
                raise
            errors.append(f"{endpoint}: {error}")
            print(f"Submission through {endpoint} failed; trying the next node.")

    raise DemoError(
        "Transaction submission failed on every configured node: "
        + "; ".join(errors)
    )


def query_reachable_node_statuses(
    print_results: bool = True,
) -> list[tuple[int, str, dict[str, Any]]]:
    reachable = []
    errors = []
    for node_id, endpoint in enumerate(public_nodes(), 1):
        try:
            status = client_json(["node", "status", "--node", endpoint])
        except (DemoError, OSError, KeyError, ValueError) as error:
            errors.append(f"node {node_id} ({endpoint}): {error}")
            if print_results:
                print(f"Node {node_id}: unavailable endpoint={endpoint}")
            continue
        reachable.append((node_id, endpoint, status))
        if print_results:
            print(
                f"Node {node_id}: ready={status['ready']} lifecycle={status['lifecycle']} "
                f"view={status['current_view']} height={status['finalized_height']}"
            )
    if not reachable:
        raise DemoError("No configured node is reachable: " + "; ".join(errors))
    return reachable


def query_all_node_statuses(print_results: bool = True) -> list[dict[str, Any]]:
    return [
        status
        for _, _, status in query_reachable_node_statuses(
            print_results=print_results
        )
    ]


def query_account_context(
    address: str,
    selected_node: str | None = None,
) -> tuple[str, dict[str, Any], dict[str, Any]]:
    if selected_node is not None:
        try:
            status = client_json(["node", "status", "--node", selected_node])
            if not status.get("ready") or status.get("finalized_height") is None:
                raise DemoError(
                    f"Selected submission node is not ready to serve account state: "
                    f"{selected_node}"
                )
            balance = client_json(
                ["balance", "--node", selected_node, "--address", address]
            )
            return selected_node, balance, status
        except (OSError, KeyError, ValueError) as error:
            raise DemoError(
                f"Selected submission node cannot provide transaction context: "
                f"{selected_node}: {error}"
            ) from error

    statuses = [
        item
        for item in query_reachable_node_statuses(print_results=False)
        if item[2].get("ready") and item[2].get("finalized_height") is not None
    ]
    if not statuses:
        raise DemoError("No reachable node is ready to serve account state")
    statuses.sort(
        key=lambda item: (-int(item[2]["finalized_height"]), item[0])
    )
    errors = []
    for _, endpoint, status in statuses:
        try:
            balance = client_json(
                ["balance", "--node", endpoint, "--address", address]
            )
            return endpoint, balance, status
        except (DemoError, OSError, KeyError, ValueError) as error:
            errors.append(f"{endpoint}: {error}")
    raise DemoError(
        "No reachable node returned the requested account: " + "; ".join(errors)
    )


def load_demo_metadata() -> dict[str, Any]:
    path = RUN_ROOT / "demo.json"
    if not path.is_file():
        raise DemoError("run/demo.json is missing; prepare run again")
    return read_json(path)


def query_balance(address: str) -> dict[str, Any]:
    endpoint, result, _ = query_account_context(address)
    print(f"Account query served by {endpoint}")
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return result


def account_directory() -> Path:
    path = RUN_ROOT / "client" / "accounts"
    if not path.is_dir():
        raise DemoError("The account directory is missing; prepare run again")
    return path


def available_accounts() -> list[tuple[str, Path, dict[str, Any]]]:
    accounts = []
    for path in sorted(account_directory().glob("*.json")):
        try:
            document = read_json(path)
        except (OSError, json.JSONDecodeError) as error:
            raise DemoError(f"Cannot read account file {path}: {error}") from error
        if document.get("kind") != "ACCOUNT_ED25519_SEED" or not document.get("address"):
            raise DemoError(f"Invalid account file: {path}")
        accounts.append((path.stem, path, document))
    if not accounts:
        raise DemoError("No accounts are available")
    return accounts


def list_accounts() -> list[tuple[str, Path, dict[str, Any]]]:
    accounts = available_accounts()
    print("\nAvailable accounts:")
    for index, (name, _, document) in enumerate(accounts, 1):
        print(f"{index}. {name}: {document['address']}")
    return accounts


def choose_account(prompt: str) -> tuple[str, Path, dict[str, Any]]:
    accounts = list_accounts()
    choice = ask_integer(prompt, 1)
    if choice > len(accounts):
        raise DemoError("Invalid account selection")
    return accounts[choice - 1]


def create_account() -> None:
    name = input("New account name: ").strip()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", name):
        raise DemoError("Account names must use 1-64 letters, digits, underscores, or hyphens")
    output = account_directory() / f"{name}.json"
    result = client_json(
        ["account", "create", "--output", str(output)], needs_genesis=False
    )
    print("Account created:")
    print(json.dumps(result, ensure_ascii=False, indent=2))


def show_account() -> None:
    _, _, account = choose_account("Account")
    query_balance(account["address"])


def choose_recipient_address() -> str:
    accounts = list_accounts()
    print(f"{len(accounts) + 1}. Enter an external address")
    choice = ask_integer("Recipient account", 1)
    if choice <= len(accounts):
        return str(accounts[choice - 1][2]["address"])
    if choice == len(accounts) + 1:
        address = input("Recipient address: ").strip()
        if not address:
            raise DemoError("Recipient address cannot be empty")
        return address
    raise DemoError("Invalid recipient selection")


def send_transfer() -> None:
    metadata = load_demo_metadata()
    sender_name, sender_key, sender_account = choose_account("Source account")
    sender_address = str(sender_account["address"])
    recipient = choose_recipient_address()
    amount = ask_integer("Transfer amount", 1_000)
    memo = ask_text("Memo", f"{metadata['protocol_label']} demo")
    submission_node = choose_submission_node()
    if submission_node is None:
        print("Transaction will use automatic single-node submission with failover")
    else:
        print(f"Transaction will be submitted only to {submission_node}")
    request_node, balance, status = query_account_context(
        sender_address, submission_node
    )
    print(f"Transaction context selected from {request_node}")
    nonce = int(balance["next_nonce"])
    valid_until = int(status["finalized_height"]) + 100
    transaction_dir = (
        RUN_ROOT
        / "client"
        / "transactions"
        / f"{time.strftime('%Y%m%d-%H%M%S')}-{time.time_ns() % 1_000_000_000:09d}"
    )
    transaction_dir.mkdir(parents=True)
    unsigned = transaction_dir / "unsigned.json"
    signed = transaction_dir / "signed.json"
    client = setup.required_file(
        RUN_ROOT / "client" / binary_name("guppy-client"), "Client binary", DemoError
    )
    genesis = setup.required_file(
        RUN_ROOT / "client" / "trusted-genesis.borsh", "Trusted genesis", DemoError
    )
    common = [str(client), "--genesis", str(genesis), "--json"]
    run_command(
        common
        + [
            "tx",
            "build",
            "--sender-key",
            str(sender_key),
            "--recipient",
            recipient,
            "--amount",
            str(amount),
            "--nonce",
            str(nonce),
            "--valid-until-height",
            str(valid_until),
            "--memo",
            memo,
            "--output",
            str(unsigned),
        ],
        cwd=RUN_ROOT / "client",
    )
    run_command(
        common
        + [
            "tx",
            "sign",
            "--key",
            str(sender_key),
            "--unsigned",
            str(unsigned),
            "--output",
            str(signed),
        ],
        cwd=RUN_ROOT / "client",
    )
    signed_document = read_json(signed)
    tx_id = signed_document["object_id"]
    accepted_node, submission = submit_signed_transaction(
        signed,
        submission_node,
        request_node,
    )
    print(f"Submission accepted by {accepted_node}:")
    print(json.dumps(submission, ensure_ascii=False, indent=2))
    wait_arguments = ["tx", "wait"]
    for endpoint in public_nodes():
        wait_arguments.extend(["--node", endpoint])
    wait_arguments.extend(["--tx-id", tx_id, "--timeout-ms", "6000"])
    final = client_json(wait_arguments)
    print("The transaction satisfies the client receipt acceptance rule:")
    print(json.dumps(final, ensure_ascii=False, indent=2))
    print(f"Transaction ID: {tx_id}")
    print(f"Source account: {sender_name}")
    print(f"Transaction files: {transaction_dir}")


def query_transaction() -> None:
    tx_id = input("Transaction ID: ").strip()
    arguments = ["tx", "status"]
    for endpoint in public_nodes():
        arguments.extend(["--node", endpoint])
    arguments.extend(["--tx-id", tx_id])
    result = client_json(arguments)
    print(json.dumps(result, ensure_ascii=False, indent=2))


def choose_launch_mode() -> str:
    print("\nSelect how to launch the validator nodes:")
    print("1. Console output")
    print("2. Silent background mode")
    choice = ask_text("Launch mode", "1")
    if choice == "1":
        return "console"
    if choice == "2":
        return "silent"
    raise DemoError("Invalid launch mode")


def show_client_menu() -> None:
    print(
        """
======== GUPPY Client ========
1. Create an account
2. List accounts
3. Show an account balance
4. Send a transaction and wait for acceptance
5. Show a transaction
6. Show all node statuses
0. Exit
"""
    )


def client_interactive(allow_stop_nodes: bool = True) -> None:
    while True:
        show_client_menu()
        choice = input("Select an option: ").strip()
        try:
            if choice == "1":
                create_account()
            elif choice == "2":
                list_accounts()
            elif choice == "3":
                show_account()
            elif choice == "4":
                send_transfer()
            elif choice == "5":
                query_transaction()
            elif choice == "6":
                query_all_node_statuses()
            elif choice == "0":
                if allow_stop_nodes and ask_yes_no(
                    "Stop validator nodes before exiting?", False
                ):
                    stop_tracked_nodes()
                return
            else:
                print("Invalid selection.")
        except (DemoError, OSError, KeyError, ValueError) as error:
            print(f"\nOperation failed: {error}", file=sys.stderr)


def interactive() -> None:
    print("======== GUPPY Consensus Demo Setup ========")
    protocol_name = choose_protocol()
    prepare_run(
        skip_build=False,
        force=False,
        defaults=False,
        requested_protocol=protocol_name,
    )
    launch_nodes(choose_launch_mode())
    client_interactive()


def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="GUPPY multi-protocol local consensus demo")
    parser.add_argument(
        "--client-only",
        action="store_true",
        help="copy only the existing release client and connect to running nodes",
    )
    parser.add_argument(
        "--node",
        action="append",
        default=[],
        metavar="ADDRESS:PORT",
        help="running node HTTP endpoint for --client-only; repeat for multiple nodes",
    )
    parser.add_argument(
        "--trusted-genesis",
        type=Path,
        help="trusted genesis copied into run/client for --client-only",
    )
    parser.add_argument("--prepare-only", action="store_true", help="prepare run with recommended settings and exit")
    parser.add_argument("--skip-build", action="store_true", help="reuse existing target/release binaries")
    parser.add_argument("--force", action="store_true", help="replace an existing run non-interactively")
    parser.add_argument(
        "--protocol",
        choices=list(PROTOCOLS),
        default="guppy",
        help="consensus protocol used for non-interactive preparation",
    )
    parser.add_argument(
        "--launch",
        choices=["none", "console", "silent"],
        default="none",
        help="launch nodes in the selected mode after preparation",
    )
    parser.add_argument(
        "--node-terminal",
        type=int,
        help="run one prepared validator in the current terminal",
    )
    parser.add_argument(
        "--ignore-reconnect-messages",
        action="store_true",
        help=(
            "with --node-terminal, discard authenticated P2P events during "
            "500 ms after the first peer session is established"
        ),
    )
    return parser.parse_args()


def main() -> int:
    arguments = parse_arguments()
    try:
        if arguments.node_terminal is not None:
            run_node_in_terminal(
                arguments.node_terminal,
                ignore_reconnect_messages=arguments.ignore_reconnect_messages,
            )
            return 0
        if arguments.ignore_reconnect_messages:
            raise DemoError(
                "--ignore-reconnect-messages requires --node-terminal NODE_ID"
            )
        if arguments.client_only:
            if arguments.prepare_only or arguments.launch != "none":
                raise DemoError(
                    "--client-only cannot be combined with --prepare-only or --launch"
                )
            prepare_client_only(arguments.node, arguments.trusted_genesis)
            query_all_node_statuses()
            client_interactive(allow_stop_nodes=False)
            return 0
        if arguments.node or arguments.trusted_genesis is not None:
            raise DemoError("--node and --trusted-genesis require --client-only")
        if arguments.prepare_only or arguments.launch != "none":
            prepare_run(
                skip_build=arguments.skip_build,
                force=arguments.force,
                defaults=True,
                requested_protocol=arguments.protocol,
            )
            if arguments.launch != "none":
                launch_nodes(arguments.launch)
            return 0
        interactive()
        return 0
    except (DemoError, OSError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
