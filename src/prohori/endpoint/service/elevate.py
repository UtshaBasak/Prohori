# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Ask Windows for an administrator prompt and run Prohori's executable behind it (Windows only).

:func:`relaunch` starts ``prohori-service.exe --admin ...`` with the ``runas`` verb, waits for it
and returns its exit code; a declined prompt returns ``ERROR_CANCELLED`` (1223). Nothing is read
back from the elevated process except that code.
"""

import sys
from collections.abc import Sequence
from pathlib import Path

assert sys.platform == "win32"  # noqa: S101 - mypy and imports: this module is Windows only

import pywintypes
import win32api
import win32con
import win32event
import win32process
import win32security
from win32com.shell import shell, shellcon

from prohori.endpoint.service.admin import AdminExit, command_line

#: Set by the unit tests' autouse fixture: no test may raise a real administrator prompt (R12).
RELAUNCH_BLOCKED = False
_ERROR_CANCELLED = 1223
_SEE_MASK_NOASYNC = 0x00000100


class RealPromptBlockedError(RuntimeError):
    """A unit test tried to raise a real administrator prompt."""


def is_elevated() -> bool:
    """Whether this process already runs with administrator rights."""
    token = win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32security.TOKEN_QUERY)
    return bool(win32security.GetTokenInformation(token, win32security.TokenElevation))


def relaunch(executable: Path, args: Sequence[str]) -> int:
    """Run ``executable args`` as administrator, wait, and return its exit code."""
    if RELAUNCH_BLOCKED:
        msg = "tests may not raise a real administrator prompt"
        raise RealPromptBlockedError(msg)
    try:
        info = shell.ShellExecuteEx(
            fMask=shellcon.SEE_MASK_NOCLOSEPROCESS | _SEE_MASK_NOASYNC,
            lpVerb="runas",
            lpFile=str(executable),
            lpParameters=command_line(args),
            nShow=win32con.SW_HIDE,
        )
    except pywintypes.error as error:
        if error.winerror == _ERROR_CANCELLED:
            return int(AdminExit.DECLINED)
        raise
    process = info["hProcess"]
    try:
        win32event.WaitForSingleObject(process, win32event.INFINITE)
        return int(win32process.GetExitCodeProcess(process))
    finally:
        win32api.CloseHandle(process)
