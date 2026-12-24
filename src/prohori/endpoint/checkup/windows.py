# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Reading the facts of ``prohori checkup`` on Windows (Windows only, read-only).

Three kinds of reading, none of which changes anything:

- **Registry values** (``winreg``, the 64-bit view). ``HKCU`` is the current user's hive, or
  ``HKU\\<sid>`` when a user's SID is given (the service, running as SYSTEM, reads the
  installed user's settings that way). A value that does not exist is ``None``; one that cannot
  be opened is unreadable, and says whether an administrator prompt would help.
- **The PowerShell probe** (``probe.ps1``), run once with ``-EncodedCommand`` from System32, for
  Defender, firewall profiles, Device Guard, the TPM, drive encryption, Windows Update history
  and, as administrator, two optional features.
- **Windows calls**: Kernel DMA protection (``NtQuerySystemInformation``), whether the power
  plan asks for the sign-in after sleep, whether the user is an administrator (the
  token's groups, or the Administrators group's members for a given SID),
  DNS over HTTPS servers set per adapter, and the process creation audit policy
  (:func:`prohori.endpoint.sensors.winevent.audit_success`, which needs SYSTEM or an
  administrator's security privilege).

Unit tests never read the PC: :data:`COLLECT_BLOCKED` is set by an autouse fixture (R8). The
live test (``tests_live/test_checkup_live.py``) reads a GitHub Windows runner.
"""

import contextlib
import ctypes
import ctypes.wintypes
import os
import subprocess
import sys
import uuid
import winreg
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

assert sys.platform == "win32"  # noqa: S101 - mypy and imports: this module is Windows only

import pywintypes
import win32api
import win32net
import win32security

from prohori.endpoint.checkup.checks import registry_values
from prohori.endpoint.checkup.collect import (
    VERSION_VALUES,
    days_since,
    encoded_command,
    facts_from_probe,
    parse_probe_output,
    parse_wslconfig,
    probe_script,
    split_registry_path,
    windows_version,
)
from prohori.endpoint.checkup.model import Facts, Reason, Unreadable

#: Set by the tests' autouse fixture: no unit test may read the PC's security settings (R8).
COLLECT_BLOCKED = False

PROBE_TIMEOUT = 120
_ERROR_ACCESS_DENIED = 5
_SYSTEM_DMA_GUARD_POLICY_INFORMATION = 202
_STATUS_SUCCESS = 0
_DOH_KEY = r"SYSTEM\CurrentControlSet\Services\Dnscache\InterfaceSpecificParameters"


def _guard() -> None:
    if COLLECT_BLOCKED:
        msg = "tests must not read this PC's security settings; build Facts by hand"
        raise AssertionError(msg)


def is_elevated() -> bool:
    token = win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32security.TOKEN_QUERY)
    return bool(win32security.GetTokenInformation(token, win32security.TokenElevation))


def _denied(elevated: bool, detail: str) -> Unreadable:
    return Unreadable(Reason.FAILED if elevated else Reason.NEEDS_ADMIN, detail)


def _open(hive: str, key: str, user_sid: str | None) -> winreg.HKEYType:
    access = winreg.KEY_READ | winreg.KEY_WOW64_64KEY
    if hive == "HKLM":
        return winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key, 0, access)
    if user_sid is not None:
        return winreg.OpenKey(winreg.HKEY_USERS, f"{user_sid}\\{key}", 0, access)
    return winreg.OpenKey(winreg.HKEY_CURRENT_USER, key, 0, access)


def read_registry(
    paths: Iterable[str], *, user_sid: str | None = None, elevated: bool = False
) -> dict[str, Any]:
    """Each value in ``paths`` (``HKLM\\Key\\Name``): its data, ``None``, or unreadable."""
    _guard()
    found: dict[str, Any] = {}
    for path in paths:
        hive, key, name = split_registry_path(path)
        try:
            with _open(hive, key, user_sid) as handle:
                data, kind = winreg.QueryValueEx(handle, name)
        except FileNotFoundError:
            found[path] = None
            continue
        except PermissionError:
            found[path] = _denied(elevated, "access to the registry key was denied")
            continue
        except OSError as error:
            found[path] = Unreadable(Reason.FAILED, str(error)[:200])
            continue
        if kind in {winreg.REG_DWORD, winreg.REG_QWORD, winreg.REG_SZ, winreg.REG_EXPAND_SZ}:
            found[path] = data
        elif kind == winreg.REG_MULTI_SZ:
            found[path] = list(data)
        else:
            found[path] = None
    return found


def _system32() -> Path:
    return Path(win32api.GetSystemDirectory())


def run_probe(now: datetime) -> dict[str, Any]:
    """Run the PowerShell probe once and turn its answer into facts."""
    _guard()
    powershell = _system32() / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    command = [
        str(powershell),
        "-NoProfile",
        "-NonInteractive",
        "-EncodedCommand",
        encoded_command(probe_script()),
    ]
    try:
        done = subprocess.run(  # noqa: S603 - Windows' own PowerShell, our own script, no shell
            command,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=PROBE_TIMEOUT,
            check=False,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
    except (OSError, subprocess.SubprocessError) as error:
        return facts_from_probe(None, now, f"PowerShell could not run: {type(error).__name__}")
    data = parse_probe_output(done.stdout)
    detail = (done.stderr or "").strip()[:200] or f"PowerShell exited with code {done.returncode}"
    return facts_from_probe(data, now, detail)


class _DmaGuard(ctypes.Structure):
    _fields_ = (("enabled", ctypes.c_ubyte),)


def kernel_dma() -> bool | Unreadable:
    """Whether Kernel DMA protection is on (what msinfo32 shows)."""
    _guard()
    ntdll = ctypes.WinDLL("ntdll")
    query = ntdll.NtQuerySystemInformation
    query.argtypes = (
        ctypes.c_ulong,
        ctypes.c_void_p,
        ctypes.c_ulong,
        ctypes.POINTER(ctypes.c_ulong),
    )
    query.restype = ctypes.c_long
    info = _DmaGuard()
    length = ctypes.c_ulong(0)
    status = query(
        _SYSTEM_DMA_GUARD_POLICY_INFORMATION,
        ctypes.byref(info),
        ctypes.sizeof(info),
        ctypes.byref(length),
    )
    if status != _STATUS_SUCCESS:
        return Unreadable(
            Reason.MISSING, f"not reported by this Windows (0x{status & 0xFFFFFFFF:08X})"
        )
    return bool(info.enabled)


#: "Require a password on wake-up" among the settings of a power plan that belong to no group.
_NO_GROUP = uuid.UUID("fea3413e-7e05-4911-9a71-700331f1c294")
_CONSOLE_LOCK = uuid.UUID("0e796bdb-100d-47d6-a2d5-f7d2daa51f51")


def sign_in_after_sleep() -> dict[str, bool] | Unreadable:
    """Whether the power plan in use asks for the sign-in, plugged in and on battery."""
    _guard()
    api = ctypes.WinDLL("powrprof")
    free = ctypes.WinDLL("kernel32").LocalFree
    free.argtypes = [ctypes.c_void_p]
    plan = ctypes.c_void_p()
    if api.PowerGetActiveScheme(None, ctypes.byref(plan)) != 0:
        return Unreadable(Reason.FAILED, "the power plan could not be read")
    try:
        found: dict[str, bool] = {}
        for name, read in (
            ("plugged_in", api.PowerReadACValueIndex),
            ("battery", api.PowerReadDCValueIndex),
        ):
            value = ctypes.c_ulong()
            code = read(None, plan, _NO_GROUP.bytes_le, _CONSOLE_LOCK.bytes_le, ctypes.byref(value))
            if code != 0:
                return Unreadable(Reason.MISSING, f"not in the power plan (error {code})")
            found[name] = value.value != 0
        return found
    finally:
        free(plan)


_PROFILES = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList"


def wsl_limits(user_sid: str | None) -> dict[str, str] | Unreadable:
    """``memory`` and ``processors`` from the user's ``.wslconfig``, as written there."""
    _guard()
    home = Path.home()
    if user_sid is not None:
        found = read_registry([f"HKLM\\{_PROFILES}\\{user_sid}\\ProfileImagePath"])
        (value,) = found.values()
        if not isinstance(value, str):
            return Unreadable(Reason.FAILED, "the profile folder is not known")
        home = Path(os.path.expandvars(value))
    try:
        with (home / ".wslconfig").open("rb") as file:
            text = file.read(64 * 1024).decode("utf-8-sig", errors="replace")
    except FileNotFoundError:
        return {}
    except OSError as error:
        return Unreadable(Reason.FAILED, str(error.strerror)[:200])
    return parse_wslconfig(text)


_HISTORY = r"HKCU\Software\Microsoft\Windows\CurrentVersion\FileHistory\ProtectedUpToTime"
_ONEDRIVE = r"HKCU\Software\Microsoft\OneDrive\Accounts"


def backups(user_sid: str | None, now: datetime) -> dict[str, Any]:
    """What Windows' File History and OneDrive's folder backup say about this user's files."""
    accounts = [rf"{_ONEDRIVE}\{name}\KfmFoldersProtectedNow" for name in ("Personal", "Business1")]
    found = read_registry([_HISTORY, *accounts], user_sid=user_sid)
    ticks = found.get(_HISTORY)
    return {
        "file_history_days": days_since(ticks, now) if isinstance(ticks, int) else None,
        "onedrive": any(isinstance(v, int) and v > 0 for v in (found.get(a) for a in accounts)),
    }


def _administrators_sid() -> Any:  # noqa: ANN401 - a PySID
    return win32security.CreateWellKnownSid(win32security.WinBuiltinAdministratorsSid, None)


def user_is_admin(user_sid: str | None) -> bool | Unreadable:
    """Whether the user is an administrator: from this process's token (deny-only groups count:
    that is how UAC hides the group until a prompt), or for ``user_sid``, the members of the
    local Administrators group (direct members only)."""
    _guard()
    admins = _administrators_sid()
    try:
        if user_sid is None:
            token = win32security.OpenProcessToken(
                win32api.GetCurrentProcess(), win32security.TOKEN_QUERY
            )
            groups = win32security.GetTokenInformation(token, win32security.TokenGroups)
            return any(sid == admins for sid, _attributes in groups)
        name, _domain, _kind = win32security.LookupAccountSid(None, admins)
        wanted = win32security.ConvertStringSidToSid(user_sid)
        resume = 0
        while True:
            members, _total, resume = win32net.NetLocalGroupGetMembers(None, name, 0, resume)
            if any(m.get("sid") == wanted for m in members):
                return True
            if not resume:
                return False
    except pywintypes.error as error:
        if error.winerror == _ERROR_ACCESS_DENIED:
            return Unreadable(Reason.NEEDS_ADMIN, "the Administrators group could not be read")
        return Unreadable(Reason.FAILED, str(error.strerror)[:200])


def _subkeys(key: winreg.HKEYType) -> list[str]:
    names = []
    with contextlib.suppress(OSError):
        for index in range(10_000):
            names.append(winreg.EnumKey(key, index))
    return names


def doh_servers() -> int | Unreadable:
    """How many DNS servers, over all adapters, have DNS over HTTPS set."""
    _guard()
    access = winreg.KEY_READ | winreg.KEY_WOW64_64KEY
    count = 0
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, _DOH_KEY, 0, access) as root:
            for adapter in _subkeys(root):
                for family in ("Doh", "Doh6"):
                    path = f"{_DOH_KEY}\\{adapter}\\DohInterfaceSettings\\{family}"
                    try:
                        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path, 0, access) as servers:
                            for server in _subkeys(servers):
                                with winreg.OpenKey(servers, server) as entry:
                                    flags, _kind = winreg.QueryValueEx(entry, "DohFlags")
                                    count += 1 if isinstance(flags, int) and flags else 0
                    except OSError:
                        continue
    except FileNotFoundError:
        return 0
    except PermissionError:
        return Unreadable(Reason.NEEDS_ADMIN, "the DNS client settings could not be read")
    return count


def process_creation_audit(elevated: bool) -> bool | Unreadable:
    """Whether success auditing of process creation is on."""
    _guard()
    from prohori.endpoint.sensors import winevent

    try:
        found = winevent.audit_success(winevent.PROCESS_CREATION)
    except OSError as error:
        return Unreadable(Reason.FAILED, str(error)[:200])
    if found is None:
        return _denied(elevated, "the audit policy needs SYSTEM or an administrator's privilege")
    return found


def collect(*, now: datetime | None = None, user_sid: str | None = None) -> Facts:
    """Read every fact the checks need. Takes a few seconds (PowerShell starts once)."""
    _guard()
    now = now or datetime.now(UTC)
    elevated = is_elevated()
    registry = read_registry(
        (*VERSION_VALUES, *registry_values()), user_sid=user_sid, elevated=elevated
    )
    values: dict[str, Any] = {f"reg:{path}": value for path, value in registry.items()}
    values.update(run_probe(now))
    values["dma"] = kernel_dma()
    values["sleep.sign_in"] = sign_in_after_sleep()
    values["wsl.limits"] = wsl_limits(user_sid)
    values["backup"] = backups(user_sid, now)
    values["user.is_admin"] = user_is_admin(user_sid)
    values["doh.interfaces"] = doh_servers()
    values["audit.process_creation"] = process_creation_audit(elevated)
    return Facts(values, windows_version(registry), elevated)
