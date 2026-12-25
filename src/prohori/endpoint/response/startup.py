# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Switching off what starts by itself, and putting it back exactly (step 82, ADR-0159).

What is to be switched off is named by the registry value, service key or task file that holds it,
as the alerts of PRH-WIN-021 and ``prohori startup disable`` do:

========================  ==========================================  ========================
Where                     Switched off by                             Put back by
========================  ==========================================  ========================
Run and RunOnce values    removing the value                          the same value and type
``Debugger`` entries      removing the value                          the same value and type
Shell, Userinit           Windows' own program instead                the same value and type
``AppInit_DLLs``          an empty list                               the same value and type
services                  start type "disabled"                       the start type before
scheduled tasks           disabling the task                          enabling it
========================  ==========================================  ========================

**What belongs to Windows is refused.** A program under the Windows folder counts as Windows' own
when TrustedInstaller owns its file: only Windows' installer writes as that, while a program an
attacker with administrator rights put there belongs to somebody else. Programs of Windows that run
what others wrote (``powershell``, ``rundll32``, ...) are not Windows' own work. Defender, Prohori
and what they need are refused by name.
"""

import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from prohori.endpoint.lookback.places import program_of, runs_others
from prohori.endpoint.os import OperatingSystem, PathError, RegistryData
from prohori.endpoint.pathstyle import path_key
from prohori.endpoint.response.targets import RefusedError

REG_SZ = 1
SERVICE_DISABLED = 4
_ROOT = r"(?:hklm|hkey_local_machine|\\registry\\machine)"
RUN_VALUE = re.compile(
    r".*\\software\\(?:wow6432node\\)?microsoft\\windows\\currentversion\\run(?:once)?\\[^\\]+"
)
_DEBUGGER = re.compile(
    _ROOT + r"\\software\\(?:wow6432node\\)?microsoft\\windows nt\\currentversion"
    r"\\image file execution options\\[^\\]+\\debugger"
)
_LOGON = re.compile(
    _ROOT + r"\\software\\microsoft\\windows nt\\currentversion\\winlogon\\(shell|userinit)"
)
_INJECTED = re.compile(
    _ROOT + r"\\software\\(?:wow6432node\\)?microsoft\\windows nt\\currentversion\\windows"
    r"\\appinit_dlls"
)
_SERVICE = re.compile(_ROOT + r"\\system\\currentcontrolset\\services\\([^\\/]+)")
_TASK = re.compile(r"[a-z]:\\windows\\system32\\tasks(\\.+)")
#: What Windows itself starts at sign-in.
USUAL = {"shell": "explorer.exe", "userinit": r"C:\Windows\system32\userinit.exe,"}
#: Services that protect this PC, or tell what happens on it. Never switched off.
PROTECTED_SERVICES = frozenset(
    {
        "prohori",
        "windefend",
        "wdnissvc",
        "wdfilter",
        "mdcoresvc",
        "sense",
        "securityhealthservice",
        "wscsvc",
        "mpssvc",
        "bfe",
        "eventlog",
        "sysmon",
        "sysmon64",
        "wuauserv",
        "trustedinstaller",
    }
)
_HOST = re.compile(r"\\svchost\.exe$", re.IGNORECASE)


@dataclass(frozen=True)
class SwitchOff:
    """One thing to switch off: its name, how to put it back, and the work."""

    target: str
    undo: dict[str, Any]
    run: Callable[[], None]


def belongs_to_windows(machine: OperatingSystem, command: str) -> bool:
    """Whether ``command`` starts a program of Windows that does its own work."""
    program = machine.expand_path(program_of(command))
    if runs_others(program):
        return False
    if "\\" not in program and program:  # found in the Windows folder by its bare name
        program = machine.expand_path("%SystemRoot%") + "\\System32\\" + program
    return machine.belongs_to_system(program)


def _refuse_windows(machine: OperatingSystem, command: str, what: str) -> None:
    if belongs_to_windows(machine, command):
        msg = f"{what} belongs to Windows; Prohori does not switch it off"
        raise RefusedError(msg)


def _put(
    machine: OperatingSystem, path: str, before: RegistryData, now: RegistryData | None
) -> SwitchOff:
    undo = {
        "kind": "registry",
        "path": path,
        "type": before.kind,
        "data": before.data,
        "now": None if now is None else {"type": now.kind, "data": now.data},
    }

    def run() -> None:
        if now is None:
            machine.registry_delete(path)
        else:
            machine.registry_put(path, now)

    return SwitchOff(path, undo, run)


def _registry(machine: OperatingSystem, path: str) -> SwitchOff | None:
    key = path_key(path)
    logon, removed = _LOGON.fullmatch(key), RUN_VALUE.fullmatch(key) or _DEBUGGER.fullmatch(key)
    if not (removed or logon or _INJECTED.fullmatch(key)):
        return None
    before = machine.registry_value(path)
    if before is None:
        msg = f"{path} is not set"
        raise RefusedError(msg)
    if removed:
        if RUN_VALUE.fullmatch(key):
            _refuse_windows(machine, str(before.data), path)
        return _put(machine, path, before, None)
    text = USUAL[logon.group(1)] if logon else ""
    if str(before.data).strip().casefold() in {text.casefold(), text.rstrip(",").casefold()}:
        msg = f"{path} is as Windows sets it"
        raise RefusedError(msg)
    return _put(machine, path, before, RegistryData(REG_SZ, text))


def _service(machine: OperatingSystem, path: str) -> SwitchOff | None:
    found = _SERVICE.fullmatch(path_key(path))
    if found is None:
        return None
    name = path.rsplit("\\", 1)[1]
    if found.group(1) in PROTECTED_SERVICES:
        msg = f"the service {name} protects this PC; Prohori does not switch it off"
        raise RefusedError(msg)
    start = machine.service_start(name)
    if start is None:
        msg = f"there is no service {name}"
        raise RefusedError(msg)
    if start == SERVICE_DISABLED:
        msg = f"the service {name} is switched off already"
        raise RefusedError(msg)
    image = machine.registry_value(f"{path}\\ImagePath")
    command = machine.expand_path(str(image.data)).removeprefix("\\??\\") if image else ""
    if _HOST.search(program_of(command)):  # the work is in the library it loads
        library = machine.registry_value(f"{path}\\Parameters\\ServiceDll")
        command = str(library.data) if library is not None else command
    _refuse_windows(machine, command, f"the service {name}")
    undo = {"kind": "service", "name": name, "start": start}
    return SwitchOff(
        f"service {name}", undo, lambda: machine.set_service_start(name, SERVICE_DISABLED)
    )


def _task(machine: OperatingSystem, path: str, command: str) -> SwitchOff | None:
    if _TASK.fullmatch(path_key(path)) is None:
        return None
    name = re.split(r"\\system32\\tasks", path, maxsplit=1, flags=re.IGNORECASE)[1]
    enabled = machine.task_enabled(name)
    if enabled is None:
        msg = f"there is no task {name}"
        raise RefusedError(msg)
    if not enabled:
        msg = f"the task {name} is switched off already"
        raise RefusedError(msg)
    if name.casefold().startswith("\\microsoft\\"):
        if not command:
            msg = f"the task {name} is in Windows' own folder, and what it starts is not known"
            raise RefusedError(msg)
        _refuse_windows(machine, command, f"the task {name}")
    undo = {"kind": "task", "name": name}
    return SwitchOff(f"task {name}", undo, lambda: machine.set_task_enabled(name, enabled=False))


def switch_off(
    machine: OperatingSystem, registry: str = "", file: str = "", command: str = ""
) -> SwitchOff | None:
    """How to switch off what ``registry`` or ``file`` names; ``None`` when it is no such place.
    ``command``: what a task starts, where the alert says it.

    Raises:
        RefusedError: when it is Windows' own, protects this PC, is off already or not there.
    """
    if registry:
        return _registry(machine, registry) or _service(machine, registry)
    return _task(machine, file, command) if file else None


def item_of(undo: dict[str, Any]) -> str:
    """The registry value, service key or file an undo puts back, as the start-up list names it."""
    kind = undo.get("kind")
    if undo.get("item") or (kind == "service" and undo.get("path")):  # on Linux
        return str(undo.get("item") or undo["path"])
    if kind == "service":
        return f"HKLM\\SYSTEM\\CurrentControlSet\\Services\\{undo['name']}"
    if kind == "task":
        return f"C:\\Windows\\System32\\Tasks{undo['name']}"
    return str(undo.get("path") or undo.get("original") or "")


# ---------------------------------------------------------------------- the way back


def undo_registry(machine: OperatingSystem, undo: dict[str, Any]) -> str:
    path = str(undo["path"])
    before = RegistryData(int(undo.get("type", REG_SZ)), undo["data"])
    left = undo.get("now")
    ours = None if left is None else RegistryData(int(left["type"]), left["data"])
    current = machine.registry_value(path)
    if current == before:
        return "the value is in place; nothing to restore"
    if current != ours:
        msg = f"{path} was set to something else since; it is left as it is"
        raise PathError(msg)
    machine.registry_put(path, before)
    return f"restored {path}"


def undo_service(machine: OperatingSystem, undo: dict[str, Any]) -> str:
    name, start = str(undo["name"]), int(undo["start"])
    current = machine.service_start(name)
    if current is None:
        msg = f"there is no service {name} any more"
        raise PathError(msg)
    if current == start:
        return "the service has its start type; nothing to restore"
    if current != SERVICE_DISABLED:
        msg = f"the start type of {name} was changed since; it is left as it is"
        raise PathError(msg)
    machine.set_service_start(name, start)
    return f"the service {name} starts as before (it is not started now)"


def undo_task(machine: OperatingSystem, undo: dict[str, Any]) -> str:
    name = str(undo["name"])
    enabled = machine.task_enabled(name)
    if enabled is None:
        msg = f"there is no task {name} any more"
        raise PathError(msg)
    if enabled:
        return "the task is switched on; nothing to restore"
    machine.set_task_enabled(name, enabled=True)
    return f"the task {name} runs again as before"
