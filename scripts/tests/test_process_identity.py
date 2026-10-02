from __future__ import annotations

import os
import ctypes
import errno
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import nullcontext
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from common import process_identity as identity
from common import experiment_setup as setup
from common import darwin_process as darwin


class ProcessIdentityTests(unittest.TestCase):
    def test_darwin_missing_signal_api_has_an_explicit_requirement(self) -> None:
        with patch.object(darwin.ctypes, "CDLL", return_value=Mock(spec=["proc_pidinfo"])):
            with self.assertRaisesRegex(OSError, "macOS 15 or newer"):
                darwin.darwin_api()

    def test_darwin_capture_and_stop_bind_kernel_pid_version(self) -> None:
        api = Mock()
        signals = []
        def pidinfo(pid, flavor, argument, output, size):
            self.assertEqual((pid, flavor, argument, size), (101, 17, 0, 56))
            if signals:
                ctypes.set_errno(errno.ESRCH)
                return 0
            info = ctypes.cast(output, ctypes.POINTER(darwin.UniqueIdentifier)).contents
            info.unique_id, info.pid_version = 42, 7
            info.uuid[0] = 10
            return size
        api.proc_pidinfo.side_effect = pidinfo
        def send(token, number):
            values = ctypes.cast(token, ctypes.POINTER(darwin.AuditToken)).contents
            self.assertEqual((values[5], values[7]), (101, 7))
            self.assertEqual(number, darwin.signal.SIGTERM)
            signals.append(number)
            return errno.ESRCH if darwin.signal.SIGTERM in signals[:-1] else 0
        api.proc_signal_with_audittoken.side_effect = send
        with (
            patch.object(identity, "os") as operating_system,
            patch.object(identity.sys, "platform", "darwin"),
            patch.object(darwin, "darwin_api", return_value=api),
            patch.object(darwin.subprocess, "check_output", return_value="boot\n"),
            patch.object(identity.os, "kill") as naked_kill,
        ):
            operating_system.name = "posix"
            process = Mock(pid=101)
            process.poll.return_value = None
            captured = identity.capture_owned_identity(process)
            self.assertEqual(captured, {"created_at": "boot:42:7", "executable": "0a" + "00" * 15})
            record = {"node_id": 1, "pid": 101, "identity": {**captured, "created_at": "old"}}
            self.assertFalse(identity.stop_record(record, 1))
            self.assertNotIn(darwin.signal.SIGTERM, signals)
            record["identity"] = captured
            self.assertTrue(identity.stop_record(record, 1))
            naked_kill.assert_not_called()
        self.assertEqual(signals.count(darwin.signal.SIGTERM), 1)

    def test_darwin_pid_reuse_during_signal_never_falls_back_to_pid_kill(self) -> None:
        api = Mock()
        info = darwin.UniqueIdentifier()
        info.unique_id, info.pid_version = 42, 7
        process = darwin.DarwinProcess(api, 101, info, "boot")
        api.proc_signal_with_audittoken.return_value = errno.ESRCH
        with (
            patch.object(identity, "process_handle", return_value=nullcontext((None, process))),
            patch.object(darwin, "read_info", return_value=info),
            patch.object(identity.os, "kill") as naked_kill,
        ):
            self.assertFalse(identity.stop_record({"node_id": 1, "pid": 101, "identity": process.identity}, 1))
        naked_kill.assert_not_called()
        api.proc_signal_with_audittoken.return_value = errno.EPERM
        api.proc_signal_with_audittoken.side_effect = None
        with self.assertRaises(PermissionError):
            process.terminate()

    def test_darwin_liveness_rejects_reused_pid_without_sending_a_signal(self) -> None:
        api = Mock()
        info = darwin.UniqueIdentifier()
        info.unique_id, info.pid_version = 42, 7
        process = darwin.DarwinProcess(api, 101, info, "boot")
        for unique_id, version in [(43, 7), (42, 8)]:
            info.unique_id, info.pid_version = unique_id, version
            with patch.object(darwin, "read_info", return_value=info):
                self.assertFalse(process.running(0))
        api.proc_signal_with_audittoken.assert_not_called()

    def test_darwin_missing_process_and_short_identity_are_distinguished(self) -> None:
        api = Mock()
        with (
            patch.object(darwin, "darwin_api", return_value=api),
            patch.object(darwin.ctypes, "get_errno", return_value=errno.ESRCH),
        ):
            api.proc_pidinfo.return_value = 0
            self.assertIsNone(darwin.DarwinProcess.open(101))
            api.proc_pidinfo.return_value = 32
            with self.assertRaises(OSError):
                darwin.DarwinProcess.open(101)

    def test_linux_identity_uses_running_inode_not_symlink_text(self) -> None:
        fields = ["S"] + ["0"] * 18 + ["12"]
        with (
            patch.object(identity.Path, "read_text", side_effect=["101 (node (test)) " + " ".join(fields), "boot\n"]),
            patch.object(identity.Path, "stat", return_value=Mock(st_dev=7, st_ino=42)) as stat,
            patch.object(identity.os, "readlink") as readlink,
        ):
            self.assertEqual(identity.read_identity(101, (None, 5)), {
                "created_at": "boot:12", "executable": "7:42",
            })
        stat.assert_called_once_with()
        readlink.assert_not_called()

    @unittest.skipUnless(sys.platform.startswith("linux") and hasattr(os, "pidfd_open"), "Linux pidfd test")
    def test_replaced_executable_does_not_orphan_owned_child(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            executable = Path(directory) / "node"
            shutil.copy2(shutil.which("sleep"), executable)
            process = subprocess.Popen([str(executable), "60"])
            try:
                captured = identity.capture_owned_identity(process)
                self.assertIsNotNone(captured)
                executable.unlink()
                executable.write_text("replacement build")
                self.assertTrue(identity.stop_record({
                    "node_id": 1, "pid": process.pid, "identity": captured,
                }, 2))
                process.wait(timeout=2)
            finally:
                if process.poll() is None:
                    process.kill()
                process.wait(timeout=2)

    def test_windows_liveness_rejects_unknown_results_and_closes_handle(self) -> None:
        api = Mock()
        api.OpenProcess.return_value = 42
        with (
            patch.object(identity, "os") as operating_system,
            patch.object(identity, "windows_api", return_value=api),
            patch.object(identity.ctypes, "get_last_error", return_value=6, create=True),
        ):
            operating_system.name = "nt"
            for status, running in ((0, False), (0x102, True), (0xFFFFFFFF, None), (0x80, None)):
                with self.subTest(status=status):
                    api.WaitForSingleObject.return_value = status
                    api.CloseHandle.reset_mock()
                    with identity.process_handle(101) as opened:
                        if running is None:
                            with self.assertRaisesRegex(OSError, "Cannot wait for process handle"):
                                identity.handle_running(opened)
                        else:
                            self.assertEqual(identity.handle_running(opened), running)
                    api.CloseHandle.assert_called_once_with(42)

    def test_pid_only_records_never_open_or_signal_a_process(self) -> None:
        with patch.object(identity, "process_handle") as opened:
            self.assertFalse(identity.stop_record({"node_id": 1, "pid": 101}, 1))
        opened.assert_not_called()

    def test_linux_signals_the_verified_pidfd(self) -> None:
        expected = {"created_at": "boot:12", "executable": "/node"}
        with (
            patch.object(identity, "process_handle", return_value=nullcontext((None, 42))),
            patch.object(identity, "read_identity", return_value=expected),
            patch.object(identity, "handle_running", side_effect=[True, True, False]),
            patch.object(identity.signal, "pidfd_send_signal", create=True) as send,
        ):
            self.assertTrue(identity.stop_record({"node_id": 1, "pid": 101, "identity": expected}, 1))
        send.assert_called_once_with(42, identity.signal.SIGTERM)

    def test_replaced_process_identity_never_terminates_the_handle(self) -> None:
        api = Mock()
        with (
            patch.object(identity, "process_handle", return_value=nullcontext((api, 42))),
            patch.object(identity, "handle_running", return_value=True),
            patch.object(identity, "read_identity", return_value={"created_at": "new", "executable": "node"}),
        ):
            record = {"node_id": 1, "pid": 101, "identity": {"created_at": "old", "executable": "node"}}
            self.assertFalse(identity.stop_record(record, 1))
        api.TerminateProcess.assert_not_called()

    @unittest.skipUnless(os.name == "nt" or sys.platform.startswith("linux") or sys.platform == "darwin", "Native process identity test")
    def test_live_owned_child_survives_stale_identity_and_stops_with_exact_identity(self) -> None:
        process = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(60)"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
        try:
            captured = identity.capture_owned_identity(process)
            self.assertIsNotNone(captured)
            record = {"node_id": 1, "pid": process.pid, "identity": {**captured, "created_at": "stale"}}
            self.assertFalse(identity.stop_record(record, 2))
            self.assertIsNone(process.poll())
            record["identity"] = captured
            self.assertTrue(identity.stop_record(record, 2))
            process.wait(timeout=2)
        finally:
            if process.poll() is None:
                process.kill()
            process.wait(timeout=2)

    def test_local_worker_budget_reserves_lanes_on_small_hosts(self) -> None:
        with patch.object(setup.os, "process_cpu_count", return_value=32, create=True):
            self.assertEqual(setup.local_worker_budget(4), (7, 1))
            self.assertEqual(setup.local_worker_budget(100), (2, 1))
        with self.assertRaises(ValueError):
            setup.local_worker_budget(0)
