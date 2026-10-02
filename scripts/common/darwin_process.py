"""macOS process identity and signaling fenced by the kernel's PID version."""

from __future__ import annotations

import ctypes
import errno
import signal
import subprocess
import time
from typing import Any


class UniqueIdentifier(ctypes.Structure):
    # XNU sys/proc_info_private.h: PROC_PIDUNIQIDENTIFIERINFO (17), 56 bytes.
    # https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/proc_info_private.h
    _fields_ = [
        ("uuid", ctypes.c_uint8 * 16),
        ("unique_id", ctypes.c_uint64),
        ("parent_unique_id", ctypes.c_uint64),
        ("pid_version", ctypes.c_int32),
        ("parent_pid_version", ctypes.c_int32),
        ("reserved2", ctypes.c_uint64),
        ("reserved3", ctypes.c_uint64),
    ]


AuditToken = ctypes.c_uint32 * 8


def darwin_api() -> Any:
    api = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True)
    api.proc_pidinfo.argtypes = [
        ctypes.c_int, ctypes.c_int, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_int,
    ]
    api.proc_pidinfo.restype = ctypes.c_int
    try:
        api.proc_signal_with_audittoken.argtypes = [ctypes.POINTER(AuditToken), ctypes.c_int]
        api.proc_signal_with_audittoken.restype = ctypes.c_int
    except AttributeError as error:
        raise OSError(
            "macOS node cleanup requires libproc audit-token signaling (macOS 15 or newer)"
        ) from error
    return api


def read_info(api: Any, pid: int) -> UniqueIdentifier | None:
    info = UniqueIdentifier()
    size = ctypes.sizeof(info)
    # arg=0 excludes zombies, so exited children do not require reaping here.
    result = api.proc_pidinfo(pid, 17, 0, ctypes.byref(info), size)
    if result != size:
        error = ctypes.get_errno()
        if result == 0 and error == errno.ESRCH:
            return None
        raise OSError(error, f"Cannot read macOS process identity PID={pid}")
    return info


class DarwinProcess:
    def __init__(self, api: Any, pid: int, info: UniqueIdentifier, boot: str):
        self.api = api
        self.token = AuditToken()
        self.token[5] = pid
        self.token[7] = info.pid_version
        self.unique_id = info.unique_id
        self.identity = {
            "created_at": f"{boot}:{info.unique_id}:{info.pid_version}",
            "executable": bytes(info.uuid).hex(),
        }

    @classmethod
    def open(cls, pid: int) -> DarwinProcess | None:
        api = darwin_api()
        info = read_info(api, pid)
        if info is None:
            return None
        boot = subprocess.check_output(
            ["/usr/sbin/sysctl", "-n", "kern.bootsessionuuid"], text=True, timeout=5,
        ).strip()
        if not boot:
            raise OSError("Cannot read macOS boot session identity")
        return cls(api, pid, info, boot)

    def send_signal(self, number: int) -> bool:
        # XNU resolves and holds the process with matching PID and pidversion
        # while signaling. Do not replace this with a check followed by os.kill.
        error = self.api.proc_signal_with_audittoken(ctypes.byref(self.token), number)
        if error == errno.ESRCH:
            return False
        if error:
            raise OSError(error, f"Cannot signal macOS process PID={self.token[5]}")
        return True

    def running(self, timeout: float) -> bool:
        deadline = time.monotonic() + timeout
        # Unlike kill(2), proc_signal_with_audittoken rejects signal zero.
        # Read identity for liveness; termination still checks it in the kernel.
        while True:
            info = read_info(self.api, self.token[5])
            if (
                info is None
                or info.unique_id != self.unique_id
                or ctypes.c_uint32(info.pid_version).value != self.token[7]
            ):
                return False
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return True
            time.sleep(min(remaining, 0.02))

    def terminate(self) -> bool:
        return self.send_signal(signal.SIGTERM)
