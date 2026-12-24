# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Reads :class:`.bootstate.BootState` on Windows. The EFI partition is read under the name Windows
itself has for it: it gets no drive letter and nothing on it is written. That needs an
administrator or the service; the rest does not."""

import contextlib
import re
import sys
import winreg
from pathlib import Path

import win32api

from prohori.endpoint.bootlog import BootLog, BootLogError, parse
from prohori.endpoint.bootstate import BootState, hash_programs

assert sys.platform == "win32"  # noqa: S101 - mypy and imports: this module is Windows only

_MEASURED = r"SYSTEM\CurrentControlSet\Control\IntegrityServices"
_SETUP = r"SYSTEM\Setup"
_FIRMWARE = r"HARDWARE\DESCRIPTION\System\BIOS"
_DEVICE = re.compile(r"\\Device\\HarddiskVolume\d{1,4}")


def _value(key: str, name: str) -> object:
    access = winreg.KEY_READ | winreg.KEY_WOW64_64KEY
    with (
        contextlib.suppress(OSError),
        winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key, 0, access) as opened,
    ):
        return winreg.QueryValueEx(opened, name)[0]
    return None


def _log() -> BootLog | None:
    raw = _value(_MEASURED, "WBCL")
    if not isinstance(raw, bytes):
        return None  # no TPM, or a PC that starts in the old way
    try:
        return parse(raw)
    except BootLogError:
        return None


def efi_folder() -> Path | None:
    device = _value(_SETUP, "SystemPartition")
    if not isinstance(device, str) or not _DEVICE.fullmatch(device):
        return None
    return Path(f"\\\\?\\GLOBALROOT{device}\\EFI")


def _copies() -> frozenset[str]:
    found: set[str] = set()
    boot = Path(win32api.GetWindowsDirectory()) / "Boot"
    for name in ("EFI", "EFI_EX"):
        with contextlib.suppress(OSError):
            found.update(hash_programs(boot / name).values())
    return frozenset(found)


def read(folder: Path | None = None) -> BootState:
    """``folder`` stands in for the EFI partition of a PC that has none (live tests)."""
    folder = folder or efi_folder()
    files = None
    if folder is not None:
        with contextlib.suppress(OSError):
            files = hash_programs(folder)
    version = _value(_FIRMWARE, "BIOSVersion")
    return BootState(
        log=_log(),
        firmware_version=version[:100] if isinstance(version, str) else "",
        files=files,
        folder=str(folder or ""),
        copies=_copies(),
    )
