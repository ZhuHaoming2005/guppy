from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from common import protocol_definitions as protocols
from common import experiment_setup as setup


class CatalogTests(unittest.TestCase):
    def test_registered_protocols_are_exactly_the_two_retained_sleep_engines(self) -> None:
        self.assertEqual(set(protocols.PROTOCOLS), {"guppy", "goldfish"})


    def test_new_registered_preset_needs_no_script_branch(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            registry = root / "src/consensus/registry"
            protocol = root / "src/consensus/new-protocol"
            registry.mkdir(parents=True)
            protocol.mkdir()
            (root / "manifests").mkdir()
            (registry / "Cargo.toml").write_text(
                '[dependencies]\nnew = { path = "../new-protocol", optional = true }\n', encoding="utf-8")
            (root / "manifests/new-protocol.json").write_text('{"protocol_id": 99}', encoding="utf-8")
            preset = {
                "name": "new-protocol", "label": "New", "protocol_id": 99,
                "sleepy": False,
                "committee": {"faults": 4, "sleeps": 0, "constant": 1},
                "parameters": {"threshold": {"source": "faults", "multiply": 3, "add": 1}},
            }
            (protocol / "experiment.json").write_text(json.dumps(preset), encoding="utf-8")
            catalog = protocols.discover_protocols(root)
            with patch.dict(protocols.PROTOCOLS, catalog, clear=True):
                self.assertEqual(protocols.PROTOCOLS["new-protocol"].committee(2, 0), 9)
                self.assertEqual(protocols.protocol_parameters("new-protocol", faults=2), {"threshold": 7})
            (registry / "Cargo.toml").write_text('[dependencies]\n', encoding="utf-8")
            self.assertEqual(protocols.discover_protocols(root), {})

    def test_recipe_rejects_unknown_operations(self) -> None:
        with self.assertRaisesRegex(ValueError, "unknown"):
            protocols._parameter({"source": "faults", "expression": "unused"}, {"faults": 1})

    def test_manifest_validation_rechecks_identity_and_preserves_read_errors(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "manifests").mkdir()
            for name, definition in protocols.PROTOCOLS.items():
                (root / "manifests" / f"{name}.json").write_text(
                    json.dumps({"protocol_id": definition.protocol_id}), encoding="utf-8",
                )
            protocols.validate_manifests(root, RuntimeError)
            path = root / "manifests/guppy.json"
            for protocol_id in (99, "7"):
                with self.subTest(protocol_id=protocol_id):
                    path.write_text(json.dumps({"protocol_id": protocol_id}), encoding="utf-8")
                    with self.assertRaisesRegex(RuntimeError, "metadata drift for guppy"):
                        protocols.validate_manifests(root, RuntimeError)
            path.write_text("{", encoding="utf-8")
            with self.assertRaisesRegex(RuntimeError, "Cannot read protocol manifest") as failure:
                protocols.validate_manifests(root, RuntimeError)
            self.assertIsInstance(failure.exception.__cause__, json.JSONDecodeError)
            path.unlink()
            with self.assertRaisesRegex(RuntimeError, "Cannot read protocol manifest") as failure:
                protocols.validate_manifests(root, RuntimeError)
            self.assertIsInstance(failure.exception.__cause__, FileNotFoundError)

    def test_guppy_presets_bind_committee_quorum_and_timing(self) -> None:
        definition = protocols.PROTOCOLS["guppy"]
        self.assertEqual((definition.protocol_id, definition.node_count), (7, 4))
        self.assertEqual(definition.committee(2, 3), 8)
        self.assertEqual(protocols.protocol_parameters("guppy"), {
            "delta_ms": "2000", "confirmation_depth": "64", "schedule_origin_unix_ms": "1",
        })
        for nodes, faults, expected in ((3, 1, 3), (4, 1, 3), (5, 1, 4), (8, 2, 6)):
            with self.subTest(nodes=nodes, faults=faults):
                self.assertEqual(protocols._parameter(definition.preset["threshold_quorum"], {
                    "node_count": nodes, "faults": faults,
                }), expected)
        with patch.object(setup.time, "time", return_value=123.5):
            report = setup.protocol_timing_report(definition)
        self.assertEqual(report["observed_unix_ms"], 123500)
        self.assertEqual(report["max_clock_error_ms"], 5)
        self.assertEqual(report["max_network_delay_ms"], 100)
        self.assertEqual(report["max_local_path_delay_ms"], 100)

    def test_goldfish_preset_uses_full_proposal_and_vote_participation(self) -> None:
        for nodes, faults, sleeps, expected in (
            (1, 0, 0, "1000000"), (4, 1, 0, "1000000"),
            (5, 1, 1, "1000000"), (21, 1, 1, "1000000"),
            (100, 1, 1, "1000000"),
        ):
            with self.subTest(nodes=nodes):
                parameters = protocols.protocol_parameters(
                    "goldfish", faults=faults, sleeps=sleeps, node_count=nodes,
                )
                self.assertEqual(parameters["delta_ms"], "2000")
                self.assertEqual(parameters["proposal_probability_ppm"], expected)
                self.assertEqual(parameters["vote_probability_ppm"], "1000000")
                self.assertEqual(parameters["min_awake"], str(nodes - sleeps))
        with self.assertRaisesRegex(ValueError, "committee minimum"):
            protocols.protocol_parameters("goldfish", faults=1, sleeps=1, node_count=4)

    def test_threshold_setup_uses_actual_members_and_installs_each_share(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            members = [{"node_id": node} for node in (5, 3, 1, 4, 2)]
            for member in members:
                node = root / f"node-{member['node_id']}"
                node.mkdir()
                (node / "identity.json").write_text(json.dumps(member))
            genesis = {"members": members, "manifest": {
                "fault_bound_f": 1, "sleep_bound_s": 1, "protocol_params": {},
            }}

            def generate(command):
                self.assertEqual(command[-4:], ["--threshold-members", "5", "--threshold-quorum", "4"])
                keys = Path(command[2])
                keys.mkdir()
                (keys / "public.json").write_text(json.dumps({
                    "members": 5, "quorum": 4, "threshold_public_keys": "aabb",
                }))
                for index in range(5):
                    (keys / f"share-{index}.hex").write_text(f"share-{index}")

            setup.provision_threshold_keys(root, Path("node"), protocols.PROTOCOLS["guppy"], genesis, generate)
            self.assertEqual(genesis["manifest"]["protocol_params"]["threshold_public_keys"], "aabb")
            for node in range(1, 6):
                identity = json.loads((root / f"node-{node}" / "identity.json").read_text())
                self.assertEqual(identity["threshold_secret_share"], f"share-{node - 1}")
            self.assertEqual(list((root / "threshold-keys").glob("share-*.hex")), [])


if __name__ == "__main__":
    unittest.main()
