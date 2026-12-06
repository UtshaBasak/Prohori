# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Sysmon on Windows (Windows only): read what is installed, turn the built-in feature on,
install or reconfigure Sysmon with Prohori's configuration, and save the previous one.

Reading the state works for any user; changing anything is done only by the frozen service's
administrator step (``prohori-service.exe --admin sysmon``). Every program run here is one of
Windows' own (``powershell.exe``, ``dism.exe``, ``reg.exe`` in ``System32``) or the Sysmon
program the service control manager names, accepted only inside the Windows folder, which only
administrators can change.

Unit tests never reach these: :data:`SYSMON_BLOCKED` is set by an autouse fixture (R8).
"""

import os
import subprocess
import sys
from pathlib import Path

assert sys.platform == "win32"  # noqa: S101 - mypy and imports: this module is Windows only

import pywintypes
import win32service

from prohori.endpoint.sensors.sysmon import FEATURE, Feature, SysmonState
from prohori.endpoint.service.layout import is_under

#: Set by the tests' autouse fixture: no unit test may look at or change Sysmon on the PC (R8).
SYSMON_BLOCKED = False

WINDOWS = Path(os.environ.get("SYSTEMROOT", "C:\\Windows"))
SYSTEM32 = WINDOWS / "System32"
POWERSHELL = SYSTEM32 / "WindowsPowerShell" / "v1.0" / "powershell.exe"
#: DISM's exit code when the change needs a restart.
RESTART_NEEDED = 3010
#: ``Win32_OptionalFeature.InstallState``.
_INSTALL_STATES = {"1": Feature.ENABLED, "2": Feature.DISABLED, "3": Feature.ABSENT}
_TIMEOUT = 300


def _guard() -> None:
    if SYSMON_BLOCKED:
        msg = "tests must not look at or change Sysmon on this PC; fake the Sysmon calls"
        raise AssertionError(msg)


def _run(args: list[str | Path], timeout: float = _TIMEOUT) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 - fixed Windows programs, no shell
        [str(a) for a in args],
        capture_output=True,
        encoding="utf-8",
        errors="replace",  # Sysmon's banner has a non-UTF-8 "(R)"
        timeout=timeout,
        check=False,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )


def feature_state() -> Feature:
    """The built-in Sysmon feature's state (``Win32_OptionalFeature``, readable by any user)."""
    _guard()
    query = f"(Get-CimInstance Win32_OptionalFeature -Filter \"Name='{FEATURE}'\").InstallState"
    done = _run([POWERSHELL, "-NoProfile", "-NonInteractive", "-Command", query], timeout=60)
    if done.returncode != 0:
        return Feature.UNKNOWN
    text = done.stdout.strip()
    return _INSTALL_STATES.get(text, Feature.ABSENT if not text else Feature.UNKNOWN)


def _services(kind: int) -> list[str]:
    manager = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_ENUMERATE_SERVICE)
    try:
        found = win32service.EnumServicesStatus(manager, kind, win32service.SERVICE_STATE_ALL)
    finally:
        win32service.CloseServiceHandle(manager)
    return [str(entry[0]) for entry in found if str(entry[0]).casefold().startswith("sysmon")]


def _config(name: str) -> tuple[str, bool]:
    manager = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_CONNECT)
    try:
        service = win32service.OpenService(
            manager, name, win32service.SERVICE_QUERY_CONFIG | win32service.SERVICE_QUERY_STATUS
        )
        try:
            config = win32service.QueryServiceConfig(service)
            status = win32service.QueryServiceStatus(service)
        finally:
            win32service.CloseServiceHandle(service)
    finally:
        win32service.CloseServiceHandle(manager)
    return str(config[3]), status[1] == win32service.SERVICE_RUNNING


def sysmon_state() -> SysmonState:
    """The feature, and the installed Sysmon service and driver, if any."""
    _guard()
    feature = feature_state()
    try:
        services = _services(win32service.SERVICE_WIN32)
        drivers = _services(win32service.SERVICE_DRIVER)
    except pywintypes.error:
        return SysmonState(feature)
    if not services:
        return SysmonState(feature, driver=drivers[0] if drivers else None)
    name = services[0]
    try:
        command_line, running = _config(name)
    except pywintypes.error:
        command_line, running = "", False
    return SysmonState(
        feature,
        service=name,
        binary=command_line or None,
        running=running,
        driver=drivers[0] if drivers else None,
    )


def enable_feature() -> bool:
    """Turn the built-in feature on; ``True`` when Windows needs a restart first."""
    _guard()
    done = _run(
        [
            SYSTEM32 / "dism.exe",
            "/Online",
            "/Enable-Feature",
            f"/FeatureName:{FEATURE}",
            "/NoRestart",
            "/Quiet",
        ]
    )
    if done.returncode == RESTART_NEEDED:
        return True
    if done.returncode != 0:
        msg = f"DISM could not turn Sysmon on (exit {done.returncode}): {done.stdout[-500:]}"
        raise RuntimeError(msg)
    return False


def builtin_binary() -> Path | None:
    """The built-in Sysmon program, once the feature is on."""
    for candidate in (SYSTEM32 / "Sysmon.exe", WINDOWS / "Sysmon.exe"):
        if candidate.is_file():
            return candidate
    return None


def backup_config(driver: str, destination: Path) -> bool:
    """Save the driver's configuration (``reg export``) unless a copy is already saved there;
    ``True`` when a copy exists afterwards."""
    _guard()
    if destination.exists():
        return True
    key = f"HKLM\\SYSTEM\\CurrentControlSet\\Services\\{driver}\\Parameters"
    destination.parent.mkdir(parents=True, exist_ok=True)
    done = _run([SYSTEM32 / "reg.exe", "export", key, destination, "/y"], timeout=60)
    return done.returncode == 0 and destination.exists()


def apply(binary: Path, config: Path, *, install: bool, accept_eula: bool) -> None:
    """Install Sysmon with ``config`` (``-i``), or replace its configuration (``-c``)."""
    _guard()
    if not is_under(binary, WINDOWS):
        msg = f"refusing to run {binary}: Sysmon must be inside {WINDOWS}"
        raise RuntimeError(msg)
    args: list[str | Path] = [binary]
    if accept_eula:
        args.append("-accepteula")
    args += ["-i" if install else "-c", config]
    done = _run(args)
    if done.returncode != 0:
        output = (done.stdout + done.stderr)[-800:]
        msg = f"{binary.name} {'-i' if install else '-c'} failed (exit {done.returncode}): {output}"
        raise RuntimeError(msg)
