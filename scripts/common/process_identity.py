"""Identity-fenced cleanup for directly launched node executables."""

from __future__ import annotations

import ctypes
import os
import select
import signal
import sys
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from .darwin_process import DarwinProcess


def windows_api() -> Any:
    api = ctypes.WinDLL("kernel32", use_last_error=True)
    signatures = {
        "OpenProcess": ([ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32], ctypes.c_void_p),
        "CloseHandle": ([ctypes.c_void_p], ctypes.c_int),
        "WaitForSingleObject": ([ctypes.c_void_p, ctypes.c_uint32], ctypes.c_uint32),
        "GetProcessTimes": ([ctypes.c_void_p] + [ctypes.c_void_p] * 4, ctypes.c_int),
        "QueryFullProcessImageNameW": (
            [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_uint32)],
            ctypes.c_int,
        ),
        "TerminateProcess": ([ctypes.c_void_p, ctypes.c_uint32], ctypes.c_int),
    }
    for name, (arguments, result) in signatures.items():
        function = getattr(api, name)
        function.argtypes, function.restype = arguments, result
    return api


@contextmanager
def process_handle(pid: int, *, terminate: bool = False):
    if pid <= 0:
        raise ValueError("process PID must be positive")
    if os.name == "nt":
        api = windows_api()
        handle = api.OpenProcess(0x1000 | 0x100000 | int(terminate), False, pid)
        if not handle:
            error = ctypes.get_last_error()
            if error in {87, 1168}:
                yield None
                return
            raise OSError(error, f"Cannot open process PID={pid}")
        try:
            yield (api, handle)
        finally:
            api.CloseHandle(handle)
    elif sys.platform.startswith("linux") and hasattr(os, "pidfd_open"):
        try:
            descriptor = os.pidfd_open(pid)
        except ProcessLookupError:
            yield None
            return
        try:
            yield (None, descriptor)
        finally:
            os.close(descriptor)
    elif sys.platform == "darwin":
        handle = DarwinProcess.open(pid)
        yield (None, handle) if handle is not None else None
    else:
        raise OSError("identity-fenced node cleanup requires Windows, macOS or Linux pidfd support")


def handle_running(opened: tuple[Any, Any], timeout: float = 0) -> bool:
    api, handle = opened
    if isinstance(handle, DarwinProcess):
        return handle.running(timeout)
    if api is None:
        return not select.select([handle], [], [], timeout)[0]
    status = api.WaitForSingleObject(handle, int(timeout * 1000))
    if status not in {0, 0x102}:
        raise OSError(ctypes.get_last_error(), "Cannot wait for process handle")
    return status == 0x102


def read_identity(pid: int, opened: tuple[Any, Any]) -> dict[str, str]:
    api, handle = opened
    if isinstance(handle, DarwinProcess):
        return dict(handle.identity)
    if api is None:
        directory = Path(f"/proc/{pid}")
        # comm may itself contain spaces and parentheses; fields after it start
        # at field 3, so the starttime (field 22) is index 19.
        fields = (directory / "stat").read_text().rsplit(") ", 1)[1].split()
        boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        # Device/inode survive executable replacement; proc symlink text gains
        # " (deleted)" and no longer identifies the running file by pathname.
        executable = (directory / "exe").stat()
        return {
            "created_at": f"{boot}:{fields[19]}",
            "executable": f"{executable.st_dev}:{executable.st_ino}",
        }
    times = [ctypes.c_uint64() for _ in range(4)]
    if not api.GetProcessTimes(handle, *(ctypes.byref(value) for value in times)):
        raise OSError(ctypes.get_last_error(), "Cannot read process creation time")
    path = ctypes.create_unicode_buffer(32768)
    length = ctypes.c_uint32(len(path))
    if not api.QueryFullProcessImageNameW(handle, 0, path, ctypes.byref(length)):
        raise OSError(ctypes.get_last_error(), "Cannot read process executable")
    return {"created_at": str(times[0].value), "executable": os.path.normcase(path.value)}


def capture_owned_identity(process: Any) -> dict[str, str] | None:
    with process_handle(process.pid) as opened:
        if opened is None or not handle_running(opened):
            return None
        try:
            identity = read_identity(process.pid, opened)
        except FileNotFoundError:
            return None
        # Require the original child to remain live throughout capture.
        return identity if process.poll() is None and handle_running(opened) else None


def stop_record(record: dict[str, Any], timeout: float) -> bool:
    """Return True if the matching node was stopped; stale records return False."""
    expected = record.get("identity")
    if not isinstance(expected, dict) or any(
        not isinstance(expected.get(field), str) or not expected[field]
        for field in ("created_at", "executable")
    ):
        # A PID alone does not authorize termination.
        return False
    pid = int(record["pid"])
    with process_handle(pid, terminate=True) as opened:
        if opened is None or not handle_running(opened):
            return False
        try:
            actual = read_identity(pid, opened)
        except FileNotFoundError:
            return False
        if actual != expected or not handle_running(opened):
            return False
        api, handle = opened
        if isinstance(handle, DarwinProcess):
            if not handle.terminate():
                return False
        elif api is None:
            try:
                signal.pidfd_send_signal(handle, signal.SIGTERM)
            except ProcessLookupError:
                return False
        elif not api.TerminateProcess(handle, 1):
            if not handle_running(opened):
                return False
            raise OSError(ctypes.get_last_error(), f"Cannot stop process PID={pid}")
        if handle_running(opened, timeout):
            raise TimeoutError(f"Node {record['node_id']}, PID={pid} is still running")
        return True
