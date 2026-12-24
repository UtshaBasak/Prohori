# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``WindowsOS``: the real Windows backend of :class:`~prohori.endpoint.os.base.OperatingSystem`.

It acts on the PC it runs on, so it is used only by the service and by ``prohori respond undo``
and ``release``, which the owner runs. **Tests never use it on a real PC** (R8): the unit tests
block it with an autouse fixture and check the commands it builds with fake runners, and the
live tests in ``tests_live/`` run only on disposable GitHub Windows runners.

What it uses, all without a shell:

- **Processes:** ``psutil`` (the ``endpoint`` extra). Suspending uses ``NtSuspendProcess`` through
  psutil, which also refuses to act when the pid now belongs to another process.
- **Firewall:** the NetSecurity PowerShell module. Values (rule names, program paths, addresses)
  are passed to PowerShell as JSON in an environment variable and never pasted into script text,
  so a hostile path cannot become a command. The expiry is kept in the rule's description.
- **Files:** the standard library; denying execution uses ``icacls`` with an access rule for
  Everyone (``*S-1-1-0``).
- **Registry:** ``winreg``, 64-bit view.
- **Lock screen:** ``LockWorkStation``; from the service (session 0) ``rundll32
  user32.dll,LockWorkStation`` started in the console user's session.
"""

import base64
import contextlib
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol

from prohori.endpoint.os.base import (
    FIREWALL_GROUP,
    SKIPPED_FOLDERS,
    Device,
    Direction,
    FirewallRule,
    NotPermittedError,
    OSActionError,
    PathError,
    Priority,
    ProcessChangedError,
    ProcessEntry,
    ProcessNotFoundError,
    ProcessRef,
    ResourceUse,
)

#: Full paths, so a program planted earlier on ``PATH`` is never run with Prohori's rights.
_SYSTEM32 = os.environ.get("SYSTEMROOT", "C:\\Windows") + "\\System32\\"
POWERSHELL = _SYSTEM32 + "WindowsPowerShell\\v1.0\\powershell.exe"
ICACLS = _SYSTEM32 + "icacls.exe"
DATA_VARIABLE = "PROHORI_DATA"
EXPIRES_PREFIX = "prohori-expires="
EVERYONE = "*S-1-1-0"
COMMAND_TIMEOUT = 60.0
#: A rule in the group whose expiry cannot be read counts as long expired.
UNKNOWN_EXPIRY = datetime(1970, 1, 1, tzinfo=UTC)

#: Set by the unit tests' autouse fixture: building a ``WindowsOS`` that would reach the real
#: machine then fails at once instead of acting on the developer's PC.
REAL_MACHINE_BLOCKED = False


class RealMachineBlockedError(RuntimeError):
    """A test tried to use the real Windows backend."""


@dataclass(frozen=True)
class Completed:
    returncode: int
    stdout: str
    stderr: str


class Runner(Protocol):
    def __call__(self, args: list[str], *, env: Mapping[str, str] | None = None) -> Completed:
        """Run ``args`` (a program and its arguments, no shell) with ``env``."""


def run_command(args: list[str], *, env: Mapping[str, str] | None = None) -> Completed:
    """Run a program with an argument list (never a shell) and capture its output."""
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    done = subprocess.run(  # noqa: S603 - fixed executables, argument list
        args,
        env=dict(env) if env is not None else None,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=COMMAND_TIMEOUT,
        check=False,
        creationflags=flags,
    )
    return Completed(done.returncode, done.stdout, done.stderr)


def powershell_args(script: str) -> list[str]:
    """The command line that runs ``script`` (a fixed text; data goes in the environment)."""
    encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    return [
        POWERSHELL,
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-EncodedCommand",
        encoded,
    ]


_PRELUDE = (
    "$ErrorActionPreference = 'Stop'\n"
    "$ProgressPreference = 'SilentlyContinue'\n"
    f"$d = $env:{DATA_VARIABLE} | ConvertFrom-Json\n"
)

ADD_RULE = (
    _PRELUDE
    + """$p = @{
  Name = $d.name; DisplayName = $d.name; Group = $d.group; Direction = $d.direction
  Action = 'Block'; Enabled = 'True'; Profile = 'Any'; Description = $d.description
}
if ($d.program) { $p.Program = $d.program }
if ($d.remote) { $p.RemoteAddress = @($d.remote -split ',') }
New-NetFirewallRule @p | Out-Null
'"ok"'
"""
)

LIST_RULES = (
    _PRELUDE
    + """$rules = @(Get-NetFirewallRule -Group $d.group -ErrorAction SilentlyContinue)
$out = @(foreach ($r in $rules) {
  try {
    $program = [string](($r | Get-NetFirewallApplicationFilter).Program)
    $remote = (@(($r | Get-NetFirewallAddressFilter).RemoteAddress) -join ',')
  } catch {
    # A rule removed since the list was read is skipped. Any other failure is still one.
    if (Get-NetFirewallRule -Name $r.Name -ErrorAction SilentlyContinue) { throw }
    continue
  }
  [pscustomobject]@{
    name = $r.Name
    group = $r.Group
    direction = [string]$r.Direction
    description = $r.Description
    program = $program
    remote = $remote
  }
})
ConvertTo-Json -InputObject $out -Compress -Depth 4
"""
)

REMOVE_RULE = (
    _PRELUDE
    + """$r = Get-NetFirewallRule -Name $d.name -ErrorAction SilentlyContinue
if ($null -eq $r) { '"gone"'; return }
if ($r.Group -ne $d.group) { throw "not a $($d.group) rule" }
Remove-NetFirewallRule -Name $d.name
'"ok"'
"""
)

LIST_DEVICES = (
    _PRELUDE
    + """$out = @(Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue | ForEach-Object {
  [pscustomobject]@{ id = $_.InstanceId; type = [string]$_.Class; name = $_.FriendlyName }
})
ConvertTo-Json -InputObject $out -Compress -Depth 3
"""
)

LIST_ESSENTIALS = (
    _PRELUDE
    + """$out = @(
  Get-NetRoute -DestinationPrefix '0.0.0.0/0', '::/0' -ErrorAction SilentlyContinue |
    ForEach-Object { [string]$_.NextHop }
  Get-DnsClientServerAddress | ForEach-Object { $_.ServerAddresses } | ForEach-Object { [string]$_ }
) | Where-Object { $_ } | Sort-Object -Unique
ConvertTo-Json -InputObject @($out) -Compress
"""
)

_DIRECTIONS = {Direction.INBOUND: "Inbound", Direction.OUTBOUND: "Outbound"}
_VID_PID = re.compile(r"VID_([0-9A-Fa-f]{4}).*PID_([0-9A-Fa-f]{4})")
_VARIABLE = re.compile(r"%([^%\\]+)%")


def _error(text: str) -> OSActionError:
    message = " ".join(text.split())[:500] or "the command failed"
    lowered = message.casefold()
    if "access is denied" in lowered or "permission" in lowered or "not a prohori" in lowered:
        return NotPermittedError(message)
    return OSActionError(message)


def parse_expiry(description: str | None) -> datetime:
    """The expiry Prohori wrote into a rule's description."""
    if description and description.startswith(EXPIRES_PREFIX):
        try:
            return datetime.fromisoformat(description.removeprefix(EXPIRES_PREFIX))
        except ValueError:
            pass
    return UNKNOWN_EXPIRY


def parse_rule(item: Mapping[str, Any]) -> FirewallRule:
    """A rule as ``LIST_RULES`` reports it. Windows writes ``Any`` for an unset filter."""
    direction = Direction(str(item.get("direction", "")).casefold())
    program = str(item.get("program") or "")
    remote = str(item.get("remote") or "")
    return FirewallRule(
        name=str(item["name"]),
        direction=direction,
        expires=parse_expiry(item.get("description")),
        program=None if program in {"", "Any"} else program,
        remote_address=None if remote in {"", "Any"} else remote,
        group=str(item.get("group") or ""),
    )


def parse_device(item: Mapping[str, Any]) -> Device:
    instance = str(item["id"])
    found = _VID_PID.search(instance)
    return Device(
        id=instance,
        type=str(item.get("type") or "unknown"),
        name=item.get("name") or None,
        vendor_id=found.group(1).lower() if found else None,
        product_id=found.group(2).lower() if found else None,
        bus=instance.split("\\", 1)[0].lower() if "\\" in instance else None,
    )


# ---------------------------------------------------------------------- registry

_HIVES = {
    "hkcu": "HKEY_CURRENT_USER",
    "hkey_current_user": "HKEY_CURRENT_USER",
    "hklm": "HKEY_LOCAL_MACHINE",
    "hkey_local_machine": "HKEY_LOCAL_MACHINE",
    "hku": "HKEY_USERS",
    "hkey_users": "HKEY_USERS",
    "\\registry\\machine": "HKEY_LOCAL_MACHINE",
    "\\registry\\user": "HKEY_USERS",
}


def split_registry_path(path: str) -> tuple[str, str]:
    """``HKCU\\Software\\X`` -> (``HKEY_CURRENT_USER``, ``Software\\X``). Sysmon's
    ``\\REGISTRY\\MACHINE\\...`` form is understood too."""
    text = path.strip().replace("/", "\\")
    lowered = text.casefold()
    for prefix in sorted(_HIVES, key=len, reverse=True):
        if lowered == prefix or lowered.startswith(prefix + "\\"):
            return _HIVES[prefix], text[len(prefix) :].lstrip("\\")
    msg = f"{path} does not start with a registry hive Prohori handles"
    raise PathError(msg)


def split_value_path(path: str) -> tuple[str, str, str]:
    """(hive, key, value name) of a value path."""
    hive, rest = split_registry_path(path)
    if "\\" not in rest:
        msg = f"{path} names no value"
        raise PathError(msg)
    key, name = rest.rsplit("\\", 1)
    return hive, key, name


class Registry(Protocol):
    def read(self, path: str) -> str | None:
        """The data of a value, or ``None`` if it is not set."""

    def write(self, path: str, data: str) -> None:
        """Set a string value, creating its key if needed."""

    def delete(self, path: str) -> None:
        """Remove a value; a missing one is not an error."""

    def values(self, key: str) -> list[tuple[str, str]]:
        """The (name, data) pairs of a key, sorted by name."""


class WinRegistry:  # pragma: no cover - Windows only; exercised by the live tests
    """The registry through ``winreg``, in the 64-bit view."""

    def __init__(self, module: Any) -> None:  # noqa: ANN401 - winreg exists only on Windows
        self.winreg = module

    def _open(self, hive: str, key: str, access: int) -> Any:  # noqa: ANN401
        flags = access | self.winreg.KEY_WOW64_64KEY
        return self.winreg.OpenKey(getattr(self.winreg, hive), key, 0, flags)

    def read(self, path: str) -> str | None:
        hive, key, name = split_value_path(path)
        try:
            with self._open(hive, key, self.winreg.KEY_READ) as handle:
                data, _type = self.winreg.QueryValueEx(handle, name)
        except FileNotFoundError:
            return None
        return str(data)

    def write(self, path: str, data: str) -> None:
        hive, key, name = split_value_path(path)
        access = self.winreg.KEY_SET_VALUE | self.winreg.KEY_WOW64_64KEY
        with self.winreg.CreateKeyEx(getattr(self.winreg, hive), key, 0, access) as handle:
            self.winreg.SetValueEx(handle, name, 0, self.winreg.REG_SZ, data)

    def delete(self, path: str) -> None:
        hive, key, name = split_value_path(path)
        try:
            with self._open(hive, key, self.winreg.KEY_SET_VALUE) as handle:
                self.winreg.DeleteValue(handle, name)
        except FileNotFoundError:
            return

    def values(self, key: str) -> list[tuple[str, str]]:
        hive, sub = split_registry_path(key)
        found: list[tuple[str, str]] = []
        try:
            with self._open(hive, sub, self.winreg.KEY_READ) as handle:
                index = 0
                while True:
                    try:
                        name, data, _type = self.winreg.EnumValue(handle, index)
                    except OSError:
                        break
                    found.append((str(name), str(data)))
                    index += 1
        except FileNotFoundError:
            return []
        return sorted(found)


def _real_registry() -> Registry:  # pragma: no cover - Windows only
    if sys.platform == "win32":
        import winreg

        return WinRegistry(winreg)
    else:
        msg = "the registry exists only on Windows"
        raise OSActionError(msg)


#: WTSGetActiveConsoleSessionId's answer when no one is at the console.
NO_CONSOLE_SESSION = 0xFFFFFFFF


@dataclass(frozen=True)
class LockPlan:
    """How to lock the screen: from this process, or by starting ``command`` in ``session``."""

    session: int | None = None
    command: str | None = None


def plan_lock(own_session: int, console_session: int, system32: str) -> LockPlan:
    """Lock from this process when it runs on the user's desktop; from a service (session 0,
    which has no desktop the user sees), start ``rundll32 user32.dll,LockWorkStation`` in the
    session of whoever is at the console."""
    if own_session != 0:
        return LockPlan()
    if console_session in {NO_CONSOLE_SESSION, 0}:
        msg = "no one is signed in at this PC's screen, so there is no screen to lock"
        raise OSActionError(msg)
    rundll32 = f"{system32.rstrip(chr(92))}\\rundll32.exe"
    return LockPlan(console_session, f'"{rundll32}" user32.dll,LockWorkStation')


def _real_lock() -> None:  # pragma: no cover - Windows only, needs a signed-in user
    if sys.platform == "win32":
        import ctypes

        import win32process as process_api
        import win32ts as session_api

        # The pywin32 stubs type these arguments too narrowly (None is valid), hence Any.
        win32ts: Any = session_api
        win32process: Any = process_api
        own = int(win32ts.ProcessIdToSessionId(os.getpid()))
        console = int(win32ts.WTSGetActiveConsoleSessionId())
        plan = plan_lock(own, console, _SYSTEM32)
        if plan.command is None:
            if not ctypes.windll.user32.LockWorkStation():
                msg = "Windows refused to lock the screen"
                raise OSActionError(msg)
            return
        token = win32ts.WTSQueryUserToken(plan.session)
        startup = win32process.STARTUPINFO()
        startup.lpDesktop = "winsta0\\default"
        process, thread, _pid, _tid = win32process.CreateProcessAsUser(
            token,
            None,
            plan.command,
            None,
            None,
            False,
            win32process.CREATE_NO_WINDOW,
            None,
            None,
            startup,
        )
        process.Close()
        thread.Close()
    else:
        msg = "the lock screen exists only on Windows"
        raise OSActionError(msg)


_ON_WINDOWS: bool = sys.platform == "win32"
_BINARY = getattr(os, "O_BINARY", 0) | getattr(os, "O_NOINHERIT", 0)


def _same(a: str, b: str) -> bool:
    return os.path.normcase(a).rstrip("\\/") == os.path.normcase(b).rstrip("\\/")


def _under(path: str, top: str) -> bool:
    """Whether ``path`` is ``top`` or inside it (by name, letter case ignored on Windows)."""
    folder = os.path.normcase(top).rstrip("\\/")
    return _same(path, top) or os.path.normcase(path).startswith(folder + os.sep)


def _plain_folder(folder: str) -> None:
    """Refuse a folder that is a link, a junction or not a folder at all."""
    try:
        info = os.lstat(folder)
    except OSError as error:
        raise PathError(str(error)) from None
    if _is_link(info) or not stat.S_ISDIR(info.st_mode):
        msg = f"{folder} is a link or not a folder"
        raise NotPermittedError(msg)


def handle_path(fd: int, path: str) -> str:
    """Where an open file really is: the handle's final path on Windows, ``/proc`` elsewhere."""
    if _ON_WINDOWS:
        return _final_path(fd, path)
    link = f"/proc/self/fd/{fd}"
    return os.readlink(link) if os.path.exists(link) else os.path.realpath(path)  # noqa: PTH110, PTH115


def _final_path(fd: int, path: str) -> str:  # pragma: no cover - Windows only
    import ctypes
    import ctypes.wintypes
    import msvcrt

    handle = msvcrt.get_osfhandle(fd)  # type: ignore[attr-defined,unused-ignore]
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined,unused-ignore]
    get = kernel32.GetFinalPathNameByHandleW
    types = ctypes.wintypes
    get.argtypes = [types.HANDLE, types.LPWSTR, types.DWORD, types.DWORD]
    get.restype = types.DWORD
    buffer = ctypes.create_unicode_buffer(32768)
    length = get(handle, buffer, len(buffer), 0)
    if not length or length >= len(buffer):
        msg = f"cannot tell where {path} is"
        raise NotPermittedError(msg)
    final = buffer.value
    if final.startswith("\\\\?\\UNC\\"):
        return "\\\\" + final[8:]
    return final.removeprefix("\\\\?\\")


def _is_link(info: os.stat_result) -> bool:
    """A symbolic link, a junction or another reparse point."""
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0) & 0x400)


def _one_name(path: str, info: os.stat_result) -> bool:
    """Whether a file has a single name (``scandir`` on Windows does not fill ``st_nlink``)."""
    if info.st_nlink > 1:
        return False
    if info.st_nlink == 1:
        return True
    try:
        return os.lstat(path).st_nlink <= 1
    except OSError:
        return False


def _psutil() -> Any:  # noqa: ANN401 - an optional module
    try:
        import psutil
    except ImportError:
        msg = 'acting on processes needs the endpoint extra: pip install "prohori[endpoint]"'
        raise OSActionError(msg) from None
    return psutil


# ---------------------------------------------------------------------- the backend


class WindowsOS:
    """The PC Prohori runs on. Every argument exists so the unit tests can replace the part that
    would reach the real machine; leave them out to use the real one."""

    def __init__(
        self,
        *,
        runner: Runner | None = None,
        processes: Any = None,  # noqa: ANN401 - psutil, or a stand-in
        registry: Registry | None = None,
        lock: Callable[[], None] | None = None,
        environ: Mapping[str, str] | None = None,
    ) -> None:
        real = [
            n
            for n, v in (
                ("runner", runner),
                ("processes", processes),
                ("registry", registry),
                ("lock", lock),
            )
            if v is None
        ]
        if real and REAL_MACHINE_BLOCKED:
            msg = f"tests may not use the real Windows backend ({', '.join(real)})"
            raise RealMachineBlockedError(msg)
        self._run: Runner = runner or run_command
        self._ps = processes
        self._registry = registry
        self._lock = lock or _real_lock
        self._environ = environ if environ is not None else os.environ

    # ------------------------------------------------------------------ helpers

    @property
    def ps(self) -> Any:  # noqa: ANN401
        if self._ps is None:
            self._ps = _psutil()
        return self._ps

    @property
    def registry(self) -> Registry:
        if self._registry is None:
            self._registry = _real_registry()
        return self._registry

    def powershell(self, script: str, data: Mapping[str, Any]) -> Any:  # noqa: ANN401 - JSON
        env = {**self._environ, DATA_VARIABLE: json.dumps(data)}
        done = self._run(powershell_args(script), env=env)
        if done.returncode != 0:
            raise _error(done.stderr or done.stdout)
        text = done.stdout.strip()
        return json.loads(text) if text else None

    # ------------------------------------------------------------------ clock and processes

    def now(self) -> datetime:
        return datetime.now(UTC)

    def _entry(self, proc: Any) -> ProcessEntry | None:  # noqa: ANN401
        ps = self.ps
        try:
            with proc.oneshot():
                started = datetime.fromtimestamp(proc.create_time(), UTC)
                name = proc.name()
                try:
                    exe = proc.exe() or None
                except (ps.AccessDenied, ps.ZombieProcess):
                    exe = None
                try:
                    command = proc.cmdline()
                    user = proc.username()
                    priority = _PRIORITY_NAMES.get(proc.nice(), Priority.NORMAL)
                except (ps.AccessDenied, ps.ZombieProcess):
                    command, user, priority = [], None, Priority.NORMAL
                return ProcessEntry(
                    ref=ProcessRef(proc.pid, started),
                    name=name,
                    executable=exe,
                    command_line=subprocess.list2cmdline(command) if command else None,
                    parent_pid=proc.ppid(),
                    user=user,
                    suspended=proc.status() == ps.STATUS_STOPPED,
                    priority=priority,
                )
        except (ps.NoSuchProcess, ps.AccessDenied, ps.ZombieProcess, OSError):
            return None

    def processes(self) -> list[ProcessEntry]:
        found = [self._entry(p) for p in self.ps.process_iter()]
        return sorted((e for e in found if e is not None), key=lambda e: e.pid)

    def resource_use(self) -> list[ResourceUse]:
        found = []
        fields = ["pid", "create_time", "name", "exe", "cpu_times", "memory_info"]
        for process in self.ps.process_iter(fields):
            info = process.info
            times, memory = info.get("cpu_times"), info.get("memory_info")
            if not info.get("pid") or info.get("create_time") is None or not times or not memory:
                continue
            started = datetime.fromtimestamp(info["create_time"], UTC)
            seconds = (times.user + times.system) / (os.cpu_count() or 1)
            ref = ProcessRef(info["pid"], started)
            name, path = info.get("name") or "", info.get("exe") or None
            found.append(ResourceUse(ref, name, path, seconds, int(memory.rss)))
        return found

    def process(self, pid: int) -> ProcessEntry | None:
        try:
            return self._entry(self.ps.Process(pid))
        except self.ps.NoSuchProcess:
            return None

    def _resolve(self, ref: ProcessRef) -> Any:  # noqa: ANN401
        ps = self.ps
        try:
            proc = ps.Process(ref.pid)
            started = datetime.fromtimestamp(proc.create_time(), UTC)
        except ps.NoSuchProcess:
            msg = f"no process {ref.pid}"
            raise ProcessNotFoundError(msg) from None
        except ps.AccessDenied as error:
            raise NotPermittedError(str(error)) from None
        if started != ref.started:
            msg = f"pid {ref.pid} now belongs to a process started at {started}"
            raise ProcessChangedError(msg)
        return proc

    def _act(self, ref: ProcessRef, act: Callable[[Any], None]) -> None:
        ps = self.ps
        proc = self._resolve(ref)
        try:
            act(proc)
        except ps.NoSuchProcess:
            msg = f"process {ref.pid} ended"
            raise ProcessNotFoundError(msg) from None
        except ps.AccessDenied as error:
            msg = f"Windows refused access to process {ref.pid}: {error}"
            raise NotPermittedError(msg) from None

    def process_folder(self, ref: ProcessRef) -> str | None:
        ps = self.ps
        try:
            proc = self._resolve(ref)
            return str(proc.cwd()) or None
        except (OSActionError, ps.NoSuchProcess, ps.AccessDenied, ps.ZombieProcess, OSError):
            return None

    def suspend_process(self, ref: ProcessRef) -> None:
        self._act(ref, lambda p: p.suspend())

    def resume_process(self, ref: ProcessRef) -> None:
        self._act(ref, lambda p: p.resume())

    def kill_process(self, ref: ProcessRef) -> None:
        self._act(ref, lambda p: p.kill())

    def set_priority(self, ref: ProcessRef, priority: Priority) -> None:
        value = getattr(self.ps, _PRIORITY_CLASSES[priority])
        self._act(ref, lambda p: p.nice(value))

    # ------------------------------------------------------------------ firewall

    def firewall_rules(self, group: str = FIREWALL_GROUP) -> list[FirewallRule]:
        items = self.powershell(LIST_RULES, {"group": group}) or []
        if isinstance(items, dict):
            items = [items]
        return sorted((parse_rule(i) for i in items), key=lambda r: r.name)

    def add_firewall_rule(self, rule: FirewallRule) -> None:
        if rule.group != FIREWALL_GROUP:
            msg = f"Prohori only adds rules in the {FIREWALL_GROUP!r} group"
            raise NotPermittedError(msg)
        if rule.expires <= self.now():
            msg = "a firewall rule must expire in the future"
            raise NotPermittedError(msg)
        if rule.program is None and rule.remote_address is None:
            msg = "a rule must name a program or a remote address"
            raise NotPermittedError(msg)
        self.powershell(
            ADD_RULE,
            {
                "name": rule.name,
                "group": rule.group,
                "direction": _DIRECTIONS[rule.direction],
                "description": EXPIRES_PREFIX + rule.expires.isoformat(),
                "program": rule.program,
                "remote": rule.remote_address,
            },
        )

    def remove_firewall_rule(self, name: str) -> None:
        self.powershell(REMOVE_RULE, {"name": name, "group": FIREWALL_GROUP})

    # ------------------------------------------------------------------ files

    def move_file(self, source: str, destination: str) -> None:
        src, dst = Path(source), Path(destination)
        if not src.is_file():
            msg = f"no file {source}"
            raise PathError(msg)
        if dst.exists():
            msg = f"{destination} exists"
            raise PathError(msg)
        try:
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(src, dst)
        except PermissionError as error:
            raise NotPermittedError(str(error)) from None
        except OSError as error:
            raise PathError(str(error)) from None

    def copy_file(self, source: str, destination: str) -> None:
        src, dst = Path(source), Path(destination)
        if not src.is_file():
            msg = f"no file {source}"
            raise PathError(msg)
        if dst.exists():
            msg = f"{destination} exists"
            raise PathError(msg)
        try:
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)
        except PermissionError as error:
            raise NotPermittedError(str(error)) from None
        except OSError as error:
            raise PathError(str(error)) from None

    def file_exists(self, path: str) -> bool:
        return Path(path).is_file()

    def file_sha256(self, path: str) -> str:
        digest = hashlib.sha256()
        try:
            with Path(path).open("rb") as handle:
                for block in iter(lambda: handle.read(1 << 20), b""):
                    digest.update(block)
        except FileNotFoundError:
            msg = f"no file {path}"
            raise PathError(msg) from None
        except PermissionError as error:
            raise NotPermittedError(str(error)) from None
        return digest.hexdigest()

    def write_text(self, path: str, text: str) -> None:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        temporary = target.with_name(target.name + ".tmp")
        temporary.write_text(text, encoding="utf-8", newline="\n")
        temporary.replace(target)

    def read_text(self, path: str, limit: int = 4 * 1024 * 1024) -> str:
        target = Path(path)
        try:
            info = target.lstat()
        except FileNotFoundError:
            msg = f"no file {path}"
            raise PathError(msg) from None
        attributes = getattr(info, "st_file_attributes", 0)
        if target.is_symlink() or attributes & 0x400:  # FILE_ATTRIBUTE_REPARSE_POINT
            msg = f"{path} is a link"
            raise PathError(msg)
        if info.st_size > limit:
            msg = f"{path} is larger than {limit} bytes"
            raise PathError(msg)
        try:
            with target.open(encoding="utf-8", newline="") as handle:
                return handle.read(limit + 1)
        except PermissionError as error:
            raise NotPermittedError(str(error)) from None

    def remove_file(self, path: str) -> None:
        target = Path(path)
        if target.is_symlink():
            msg = f"{path} is a link"
            raise PathError(msg)
        target.unlink(missing_ok=True)

    def list_files(self, folder: str, limit: int) -> list[tuple[str, int]] | None:
        found: list[tuple[str, int]] = []
        pending = [folder]
        while pending:
            top = pending.pop()
            try:
                if _is_link(os.lstat(top)):
                    continue
                entries = list(os.scandir(top))
            except OSError:
                continue
            for entry in entries:
                try:
                    info = entry.stat(follow_symlinks=False)
                except OSError:
                    continue
                if _is_link(info):
                    continue
                if stat.S_ISDIR(info.st_mode):
                    if entry.name.casefold() not in SKIPPED_FOLDERS:
                        pending.append(entry.path)
                elif stat.S_ISREG(info.st_mode) and _one_name(entry.path, info):
                    found.append((entry.path, info.st_size))
                    if len(found) > limit:
                        return None
        return sorted(found)

    def crosses_link(self, root: str, path: str) -> bool:
        # Strings, not Path.resolve(): resolving follows the links this looks for.
        top = os.path.normcase(os.path.abspath(root))  # noqa: PTH100
        target = os.path.normcase(os.path.abspath(path))  # noqa: PTH100
        if not target.startswith(top.rstrip("\\/") + os.sep):
            return True
        folder = os.path.dirname(target)  # noqa: PTH120
        while True:
            try:
                if _is_link(os.lstat(folder)):
                    return True
            except FileNotFoundError:
                pass  # created when the file is put back
            except OSError:
                return True
            if folder == top:
                return False
            folder = os.path.dirname(folder)  # noqa: PTH120

    def copy_into(self, source: str, destination: str, root: str) -> None:
        top, target = os.path.abspath(root), os.path.abspath(destination)  # noqa: PTH100
        if not _under(target, top) or _same(target, top):
            msg = f"{destination} is not inside {root}"
            raise NotPermittedError(msg)
        if not Path(source).is_file():
            msg = f"no file {source}"
            raise PathError(msg)
        _plain_folder(top)
        folder = top
        rest = os.path.relpath(os.path.dirname(target), top)  # noqa: PTH120
        for part in [] if rest == "." else rest.split(os.sep):  # noqa: PTH206
            folder = os.path.join(folder, part)  # noqa: PTH118
            with contextlib.suppress(FileExistsError):
                os.mkdir(folder)  # noqa: PTH102
            _plain_folder(folder)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _BINARY
        try:
            fd = os.open(target, flags)
        except FileExistsError:
            msg = f"{destination} exists"
            raise PathError(msg) from None
        except PermissionError as error:
            raise NotPermittedError(str(error)) from None
        real = target
        try:
            real = handle_path(fd, target)
            if not _under(real, os.path.realpath(top)):
                msg = f"{destination} leads to {real}, outside {root}"
                raise NotPermittedError(msg)
            with Path(source).open("rb") as copied:
                while block := copied.read(1 << 20):
                    view = memoryview(block)
                    while view:
                        view = view[os.write(fd, view) :]
        except BaseException:
            os.close(fd)
            fd = -1
            with contextlib.suppress(OSError):
                os.remove(real)  # noqa: PTH107 - the file this call made (O_EXCL)
            raise
        finally:
            if fd >= 0:
                os.close(fd)

    def remove_within(self, path: str, root: str) -> None:
        top, target = os.path.abspath(root), os.path.abspath(path)  # noqa: PTH100
        if not _under(target, top) or _same(target, top):
            msg = f"{path} is not inside {root}"
            raise NotPermittedError(msg)
        try:
            fd = os.open(target, os.O_RDONLY | _BINARY)
        except FileNotFoundError:
            return
        except PermissionError as error:
            raise NotPermittedError(str(error)) from None
        try:
            real = handle_path(fd, target)
        finally:
            os.close(fd)
        if not _under(real, os.path.realpath(top)):
            msg = f"{path} leads to {real}, outside {root}"
            raise NotPermittedError(msg)
        with contextlib.suppress(FileNotFoundError):
            os.remove(real)  # noqa: PTH107

    def set_execute_denied(self, path: str, denied: bool) -> None:
        if not Path(path).is_file():
            msg = f"no file {path}"
            raise PathError(msg)
        rule = ["/deny", f"{EVERYONE}:(X)"] if denied else ["/remove:d", EVERYONE]
        done = self._run([ICACLS, path, *rule])
        if done.returncode != 0:
            raise _error(done.stderr or done.stdout)

    def expand_path(self, path: str) -> str:
        lookup = {k.casefold(): v for k, v in self._environ.items()}

        def replace(found: re.Match[str]) -> str:
            return lookup.get(found.group(1).casefold(), found.group(0))

        return _VARIABLE.sub(replace, path)

    # ------------------------------------------------------------------ registry

    def registry_read(self, path: str) -> str | None:
        return self.registry.read(path)

    def registry_export(self, key: str) -> str:
        lines = [f"[{key}]"]
        lines += [f"{json.dumps(n)}={json.dumps(d)}" for n, d in self.registry.values(key)]
        return "\n".join(lines) + "\n"

    def registry_set(self, path: str, data: str) -> None:
        try:
            self.registry.write(path, data)
        except PermissionError as error:
            raise NotPermittedError(str(error)) from None

    def registry_delete(self, path: str) -> None:
        try:
            self.registry.delete(path)
        except PermissionError as error:
            raise NotPermittedError(str(error)) from None

    # ------------------------------------------------------------------ devices and screen

    def network_essentials(self) -> frozenset[str]:
        items = self.powershell(LIST_ESSENTIALS, {}) or []
        # A link-local address may carry the network card after a percent sign.
        texts = [items] if isinstance(items, str) else items
        return frozenset(str(item).partition("%")[0].lower() for item in texts)

    def devices(self) -> list[Device]:
        items = self.powershell(LIST_DEVICES, {}) or []
        if isinstance(items, dict):
            items = [items]
        return sorted((parse_device(i) for i in items), key=lambda d: d.id)

    def lock_screen(self) -> None:
        self._lock()


_PRIORITY_CLASSES = {
    Priority.IDLE: "IDLE_PRIORITY_CLASS",
    Priority.BELOW_NORMAL: "BELOW_NORMAL_PRIORITY_CLASS",
    Priority.NORMAL: "NORMAL_PRIORITY_CLASS",
    Priority.ABOVE_NORMAL: "ABOVE_NORMAL_PRIORITY_CLASS",
    Priority.HIGH: "HIGH_PRIORITY_CLASS",
}
#: psutil's Windows priority class values (from the Windows API).
_PRIORITY_NAMES = {
    0x40: Priority.IDLE,
    0x4000: Priority.BELOW_NORMAL,
    0x20: Priority.NORMAL,
    0x8000: Priority.ABOVE_NORMAL,
    0x80: Priority.HIGH,
}
