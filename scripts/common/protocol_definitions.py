"""Protocol-owned experiment presets discovered from registry dependencies.

These recipes construct human inputs; Rust protocol parsers and factories
remain authoritative for the consensus parameters.
"""
from __future__ import annotations

import json
import subprocess
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from common.artifact_io import read_json

ROOT = Path(__file__).resolve().parents[2]

@dataclass(frozen=True)
class ProtocolDefinition:
    name: str
    label: str
    protocol_id: int
    sleepy: bool
    fault_bound_f: int = 1
    sleep_bound_s: int = 0
    preset: dict[str, Any] | None = field(default=None, repr=False, compare=False)

    def committee(self, faults: int, sleeps: int) -> int:
        if self.preset is None:
            raise ValueError(f"protocol {self.name!r} has no experiment preset")
        if faults < 0 or sleeps < 0:
            raise ValueError("fault and sleep counts must be nonnegative")
        terms = self.preset["committee"]
        return terms["faults"] * faults + terms["sleeps"] * sleeps + terms["constant"]

    @property
    def node_count(self) -> int:
        return self.committee(self.fault_bound_f, self.sleep_bound_s)


def discover_protocols(root: Path = ROOT) -> dict[str, ProtocolDefinition]:
    registry = root / "src/consensus/registry/Cargo.toml"
    dependencies = tomllib.loads(registry.read_text(encoding="utf-8"))["dependencies"]
    definitions = []
    for dependency in dependencies.values():
        if not isinstance(dependency, dict) or not dependency.get("optional"):
            continue
        directory = (registry.parent / dependency["path"]).resolve()
        path = directory / "experiment.json"
        if not path.is_file():
            continue
        preset = read_json(path)
        manifest = read_json(root / "manifests" / f"{directory.name}.json")
        if preset["name"] != directory.name or preset["protocol_id"] != manifest["protocol_id"]:
            raise ValueError(f"experiment identity differs from manifest: {path}")
        definitions.append(ProtocolDefinition(
            name=preset["name"], label=preset["label"], protocol_id=preset["protocol_id"],
            sleepy=preset["sleepy"],
            fault_bound_f=preset.get("fault_bound_f", 1),
            sleep_bound_s=preset.get("sleep_bound_s", 0),
            preset=preset,
        ))
    definitions.sort(key=lambda definition: definition.protocol_id)
    result = {definition.name: definition for definition in definitions}
    if len(result) != len(definitions) or len({item.protocol_id for item in definitions}) != len(definitions):
        raise ValueError("experiment names and protocol IDs must be unique")
    return result


PROTOCOLS = discover_protocols()


def validate_manifests(root: Path, error_type: type[Exception]) -> None:
    """Recheck frozen identities before preparing an experiment."""
    for name, definition in PROTOCOLS.items():
        path = root / "manifests" / f"{name}.json"
        try:
            manifest = read_json(path)
        except (OSError, json.JSONDecodeError) as error:
            raise error_type(f"Cannot read protocol manifest {path}: {error}") from error
        if manifest["protocol_id"] != definition.protocol_id:
            raise error_type(f"protocol metadata drift for {name}: {path}")


def _parameter(specification: Any, inputs: dict[str, Any]) -> Any:
    if not isinstance(specification, dict):
        return specification
    allowed = {"source", "multiply", "add", "add_sources", "subtract", "ceil_divide", "minimum", "maximum", "decimal"}
    if set(specification) - allowed:
        raise ValueError("unknown experiment parameter operation")
    value = inputs[specification["source"]]
    if type(value) is not int:
        raise ValueError(f"experiment input {specification['source']!r} must be an integer")
    value = value * specification.get("multiply", 1) + specification.get("add", 0)
    value += sum(inputs[source] for source in specification.get("add_sources", []))
    value -= sum(inputs[source] for source in specification.get("subtract", []))
    divisor = specification.get("ceil_divide", 1)
    if isinstance(divisor, str):
        divisor = inputs[divisor]
    if type(divisor) is not int or divisor <= 0:
        raise ValueError("experiment divisor must be a positive integer")
    value = -(-value // divisor)
    value = max(value, specification.get("minimum", value))
    value = min(value, specification.get("maximum", value))
    if value < 0:
        raise ValueError("experiment parameter is negative")
    return str(value) if specification.get("decimal", False) else value


def protocol_parameters(
    name: str, *, faults: int = 1, sleeps: int = 0, node_count: int | None = None,
) -> dict[str, Any]:
    definition = PROTOCOLS.get(name)
    if definition is None:
        raise ValueError(f"unknown protocol {name!r}")
    if definition.preset is None:
        raise ValueError(f"protocol {name!r} has no experiment parameter generator")
    minimum_nodes = definition.committee(faults, sleeps)
    if node_count is None:
        node_count = minimum_nodes
    if type(node_count) is not int or node_count < max(1, minimum_nodes):
        raise ValueError("node_count must meet the protocol committee minimum")
    inputs = {
        "faults": faults, "sleeps": sleeps if definition.sleepy else 0,
        "node_count": node_count,
    }
    for key, specification in definition.preset.get("derived", {}).items():
        if key in inputs:
            raise ValueError(f"experiment derived field shadows input: {key}")
        inputs[key] = _parameter(specification, inputs)
    return {key: _parameter(value, inputs) for key, value in definition.preset["parameters"].items()}


def validate_compiled_presets(binary: Path, names: list[str]) -> None:
    """Reject stale selected binaries before creating a local experiment."""
    completed = subprocess.run(
        [str(binary), "--protocol-catalog"], check=True, capture_output=True,
        text=True, encoding="utf-8", timeout=30,
    )
    catalog = {item["manifest"]["protocol_id"]: item for item in json.loads(completed.stdout)}
    for name in names:
        definition = PROTOCOLS[name]
        entry = catalog.get(definition.protocol_id)
        if entry is None or not entry["engine"] or entry["experiment"] != definition.preset:
            raise ValueError(f"compiled protocol/preset differs for {name}")
