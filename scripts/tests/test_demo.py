from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest import mock


SCRIPTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
from common import experiment_runtime as runtime

SPEC = importlib.util.spec_from_file_location("demo", SCRIPTS / "demo.py")
assert SPEC is not None and SPEC.loader is not None
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class StopTrackedNodesTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.run_root = Path(self.temporary_directory.name)
        self.records = [
            {"node_id": 1, "pid": 101, "mode": "silent"},
            {"node_id": 2, "pid": 102, "mode": "silent"},
        ]
        (self.run_root / "pids.json").write_text(
            json.dumps(self.records), encoding="utf-8"
        )

    def tearDown(self) -> None:
        self.temporary_directory.cleanup()

    @mock.patch.object(runtime, "stop_record", return_value=True)
    def test_cleanup_uses_identity_fenced_termination(self, stop: mock.Mock) -> None:
        with mock.patch.object(MODULE, "RUN_ROOT", self.run_root):
            MODULE.stop_tracked_nodes(quiet=True)
        self.assertEqual([call.args[0] for call in stop.call_args_list], self.records)
        self.assertFalse((self.run_root / "pids.json").exists())

    @mock.patch.object(runtime, "stop_record", side_effect=[OSError("still running"), True])
    def test_failed_process_is_retained_after_other_nodes_are_stopped(self, stop: mock.Mock) -> None:
        with mock.patch.object(MODULE, "RUN_ROOT", self.run_root):
            with self.assertRaisesRegex(MODULE.DemoError, "Node 1, PID=101: still running"):
                MODULE.stop_tracked_nodes(quiet=True)
        retained = json.loads((self.run_root / "pids.json").read_text())
        self.assertEqual(retained, [self.records[0]])
        self.assertEqual(stop.call_count, 2)


class DemoPreparationTests(unittest.TestCase):
    def test_terminal_records_child_identity_and_propagates_node_failure(self) -> None:
        for return_code in (0, 7):
            with self.subTest(return_code=return_code), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                node = root / "node-1"
                node.mkdir()
                (node / MODULE.binary_name("guppy-node")).touch()
                (node / "node.toml").touch()
                child = mock.Mock(pid=123)
                child.wait.return_value = child.poll.return_value = return_code
                identity = {"created_at": "42", "executable": "node"}
                with (
                    mock.patch.object(MODULE, "RUN_ROOT", root),
                    mock.patch.object(MODULE, "load_demo_metadata", return_value={"node_count": 1}),
                    mock.patch.object(MODULE.os, "chdir"),
                    mock.patch.object(MODULE.os, "getpgrp", return_value=1, create=True),
                    mock.patch.object(MODULE.os, "getpid", return_value=1),
                    mock.patch.object(MODULE.subprocess, "Popen", return_value=child),
                    mock.patch.object(MODULE, "capture_owned_identity", return_value=identity),
                    mock.patch.object(MODULE, "write_json") as record,
                ):
                    if return_code:
                        with self.assertRaisesRegex(MODULE.DemoError, "code 7"):
                            MODULE.run_node_in_terminal(1)
                    else:
                        MODULE.run_node_in_terminal(1)
                self.assertEqual(record.call_args.args[1], {"pid": 123, "identity": identity})
                child.terminate.assert_not_called()

    def test_launched_nodes_keep_the_identity_required_by_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "demo.json").write_text(json.dumps({"node_count": 4, "protocol_label": "Guppy"}))
            children = [mock.Mock(pid=100 + node) for node in range(1, 5)]
            identities = [{"created_at": str(node), "executable": str(root / f"node-{node}")} for node in range(1, 5)]
            with (
                mock.patch.object(MODULE, "RUN_ROOT", root),
                mock.patch.object(MODULE.subprocess, "Popen", side_effect=children),
                mock.patch.object(MODULE, "capture_owned_identity", side_effect=identities) as capture,
                mock.patch.object(MODULE, "wait_until_ready"),
            ):
                MODULE.launch_nodes("silent")
            self.assertEqual([call.args[0] for call in capture.call_args_list], children)
            records = json.loads((root / "pids.json").read_text())
            self.assertEqual([record["identity"] for record in records], identities)
            self.assertEqual([record["pid"] for record in records], [101, 102, 103, 104])

    def test_prepare_wires_timing_keys_and_all_four_node_configs(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "client").mkdir()
            identities = [{
                "node_id": node, "ed25519_public_key": "ab" * 32, "x25519_public_key": "cd" * 32,
            } for node in range(1, 5)]
            for node in range(1, 5):
                (root / f"node-{node}").mkdir()
            with (
                mock.patch.object(MODULE, "RUN_ROOT", root),
                mock.patch.object(MODULE, "ensure_release_binaries"),
                mock.patch.object(MODULE, "validate_compiled_presets"),
                mock.patch.object(MODULE, "safely_recreate_run"),
                mock.patch.object(MODULE.setup, "copy_runtime_files"),
                mock.patch.object(MODULE, "write_ephemeral_tls_material", return_value=dict.fromkeys(range(1, 5), "ab" * 32)),
                mock.patch.object(MODULE.setup, "generate_identities_and_account", return_value=(identities, {"address": "ef" * 32})),
                mock.patch.object(MODULE.setup, "provision_threshold_keys") as keys,
                mock.patch.object(MODULE, "run_command") as command,
            ):
                MODULE.prepare_run(True, False, True, "guppy")
            self.assertEqual(keys.call_args.args[2].name, "guppy")
            genesis = json.loads((root / "genesis.json").read_text())
            self.assertEqual(genesis["manifest"]["protocol_id"], 7)
            self.assertEqual(genesis["manifest"]["protocol_params"]["delta_ms"], "2000")
            self.assertEqual(json.loads((root / "timing.json").read_text())["max_clock_error_ms"], 5)
            for node in range(1, 5):
                config = tomllib.loads((root / f"node-{node}" / "node.toml").read_text())
                self.assertEqual(config["absolute_timing"]["report"], "../timing.json")
                self.assertTrue(config["development"]["allow_lifecycle_management"])
            self.assertEqual(sum("--check-config" in call.args[0] for call in command.call_args_list), 4)
            self.assertEqual(json.loads((root / "demo.json").read_text())["node_count"], 4)


if __name__ == "__main__":
    unittest.main()
