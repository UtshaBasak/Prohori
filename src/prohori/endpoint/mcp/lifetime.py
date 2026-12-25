# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""An MCP server ends with its proxy, also when the proxy is killed (step 90a).

- **Windows:** the server is started paused, put into a job object, and then let run. Windows ends
  every process in the job when the proxy's handle to it is closed, however the proxy ends. The
  proxy does not simply join the job itself: what a Python from the Microsoft Store starts is not
  put into the job of its parent. Nothing may leave the job, since Python's own launcher would.
  For the same reason helpers that a server written in such a Python starts are not reached.
- **Linux:** the kernel sends the server a signal when the proxy is gone. What the server itself
  started is not reached.
- **macOS** has neither.
"""

import ctypes
import signal
import subprocess
import sys
from collections.abc import Callable
from typing import Any

_KILL_ON_CLOSE = 0x2000
_EXTENDED_LIMITS = 9
_PDEATHSIG = 1
_SUSPENDED = 0x4
#: The jobs' handles: closed by Windows when this process ends, and not before.
_jobs: list[int] = []


class _Basic(ctypes.Structure):
    _fields_ = (
        ("PerProcessUserTimeLimit", ctypes.c_longlong),
        ("PerJobUserTimeLimit", ctypes.c_longlong),
        ("LimitFlags", ctypes.c_uint32),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", ctypes.c_uint32),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", ctypes.c_uint32),
        ("SchedulingClass", ctypes.c_uint32),
    )


class _Limits(ctypes.Structure):
    _fields_ = (
        ("Basic", _Basic),
        ("Io", ctypes.c_ulonglong * 6),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    )


def start(command: list[str], **options: Any) -> "subprocess.Popen[bytes]":  # noqa: ANN401
    """``subprocess.Popen`` for a program that ends with this process. One that cannot be tied is
    started all the same."""
    if sys.platform != "win32":
        return subprocess.Popen(  # noqa: S603 - the server the user's own settings name
            command,
            preexec_fn=dies_with_parent(),
            **options,
        )
    else:
        job = _new_job()
        paused = _SUSPENDED if job else 0
        process = subprocess.Popen(command, creationflags=paused, **options)  # noqa: S603
        if job:
            handle = ctypes.c_void_p(int(process._handle))  # type: ignore[attr-defined]
            ctypes.WinDLL("kernel32").AssignProcessToJobObject(ctypes.c_void_p(job), handle)
            if ctypes.WinDLL("ntdll").NtResumeProcess(handle) != 0:
                process.kill()
                msg = "the server could not be started"
                raise OSError(msg)
        return process


def _new_job() -> int:
    """A job whose processes end when this process does; ``0`` when Windows makes none."""
    if sys.platform != "win32":
        return 0
    else:
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.CreateJobObjectW.restype = ctypes.c_void_p
        job = int(kernel.CreateJobObjectW(None, None) or 0)
        limits = _Limits()
        limits.Basic.LimitFlags = _KILL_ON_CLOSE
        size = ctypes.sizeof(limits)
        where = ctypes.c_void_p(job)
        if not job or not kernel.SetInformationJobObject(
            where, _EXTENDED_LIMITS, ctypes.byref(limits), size
        ):
            return 0
        _jobs.append(job)
        return job


def dies_with_parent() -> Callable[[], None] | None:
    """For ``Popen(preexec_fn=...)`` on Linux; ``None`` elsewhere."""
    if sys.platform == "linux":
        libc = ctypes.CDLL(None, use_errno=True)  # loaded before the fork

        def ask() -> None:
            libc.prctl(_PDEATHSIG, signal.SIGKILL)

        return ask
    else:
        return None
