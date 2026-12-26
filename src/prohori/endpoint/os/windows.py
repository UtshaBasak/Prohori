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
import json
import ntpath
import os
import re
import subprocess
import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol

from prohori.endpoint.os.base import (
    FIREWALL_GROUP,
    Device,
    Direction,
    FirewallRule,
    NotPermittedError,
    OSActionError,
    PathError,
    Priority,
    RegistryData,
)
from prohori.endpoint.os.local import LocalOS, Runner, run_command
from prohori.endpoint.os.local import RealMachineBlockedError as RealMachineBlockedError
from prohori.endpoint.pathstyle import SHORT_NAME
from prohori.endpoint.plainly import long_path

#: Full paths, so a program planted earlier on ``PATH`` is never run with Prohori's rights.
_SYSTEM32 = os.environ.get("SYSTEMROOT", "C:\\Windows") + "\\System32\\"
POWERSHELL = _SYSTEM32 + "WindowsPowerShell\\v1.0\\powershell.exe"
ICACLS = _SYSTEM32 + "icacls.exe"
DATA_VARIABLE = "PROHORI_DATA"
EXPIRES_PREFIX = "prohori-expires="
EVERYONE = "*S-1-1-0"
SCHTASKS = _SYSTEM32 + "schtasks.exe"
_SERVICES = "SYSTEM\\CurrentControlSet\\Services"
#: The account of Windows' installer: nobody else owns Windows' own files.
TRUSTED_INSTALLER = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
#: A rule in the group whose expiry cannot be read counts as long expired.
UNKNOWN_EXPIRY = datetime(1970, 1, 1, tzinfo=UTC)

#: Set by the unit tests' autouse fixture: building a ``WindowsOS`` that would reach the real
#: machine then fails at once instead of acting on the developer's PC.
REAL_MACHINE_BLOCKED = False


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

    def typed(self, path: str) -> tuple[int, object] | None:
        """The type and data of a value, or ``None`` if it is not set."""

    def write(self, path: str, data: object, kind: int = 1) -> None:
        """Set a value (type 1: text), creating its key if needed."""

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

    def typed(self, path: str) -> tuple[int, object] | None:
        hive, key, name = split_value_path(path)
        try:
            with self._open(hive, key, self.winreg.KEY_READ) as handle:
                data, kind = self.winreg.QueryValueEx(handle, name)
        except FileNotFoundError:
            return None
        return int(kind), data

    def write(self, path: str, data: object, kind: int = 1) -> None:
        hive, key, name = split_value_path(path)
        access = self.winreg.KEY_SET_VALUE | self.winreg.KEY_WOW64_64KEY
        with self.winreg.CreateKeyEx(getattr(self.winreg, hive), key, 0, access) as handle:
            self.winreg.SetValueEx(handle, name, 0, kind, data)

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


def _blocked_in_tests() -> None:
    if REAL_MACHINE_BLOCKED:
        msg = "tests may not use the real Windows backend"
        raise RealMachineBlockedError(msg)


def _real_service_start(name: str, start: int) -> None:  # pragma: no cover - Windows only
    """Through the service manager, which then knows it at once, unlike a change of the registry."""
    _blocked_in_tests()
    if sys.platform == "win32":
        import pywintypes
        import win32service

        manager = service = None
        keep: Any = win32service.SERVICE_NO_CHANGE
        nothing: Any = None
        try:
            manager = win32service.OpenSCManager(nothing, nothing, win32service.SC_MANAGER_CONNECT)
            service = win32service.OpenService(manager, name, win32service.SERVICE_CHANGE_CONFIG)
            win32service.ChangeServiceConfig(
                service, keep, start, keep, nothing, nothing, False, nothing, nothing, nothing,
                nothing,
            )  # fmt: skip
        except pywintypes.error as error:
            msg = f"the service {name}: {error.strerror}"
            raise NotPermittedError(msg) from None
        finally:
            for handle in (service, manager):
                if handle is not None:
                    win32service.CloseServiceHandle(handle)
    else:
        msg = "services of Windows exist only on Windows"
        raise OSActionError(msg)


def _real_owner(path: str) -> str:  # pragma: no cover - Windows only
    _blocked_in_tests()
    if sys.platform == "win32":
        import pywintypes
        import win32security

        try:
            found = win32security.GetNamedSecurityInfo(
                path, win32security.SE_FILE_OBJECT, win32security.OWNER_SECURITY_INFORMATION
            )
            return str(win32security.ConvertSidToStringSid(found.GetSecurityDescriptorOwner()))
        except pywintypes.error as error:
            if error.winerror in {2, 3}:
                raise FileNotFoundError(path) from None
            raise OSError(error.winerror, error.strerror) from None
    else:
        msg = "owners by SID exist only on Windows"
        raise OSActionError(msg)


# ---------------------------------------------------------------------- the backend


class WindowsOS(LocalOS):
    """The PC Prohori runs on. Every argument exists so the unit tests can replace the part that
    would reach the real machine; leave them out to use the real one."""

    nothing_program = (
        ntpath.join(os.environ.get("SYSTEMROOT", "C:\\Windows"), "System32", "where.exe"),
        "/q",
        "where.exe",
    )

    def __init__(
        self,
        *,
        runner: Runner | None = None,
        processes: Any = None,  # noqa: ANN401 - psutil, or a stand-in
        registry: Registry | None = None,
        lock: Callable[[], None] | None = None,
        environ: Mapping[str, str] | None = None,
        set_service_start: Callable[[str, int], None] | None = None,
        owner: Callable[[str], str] | None = None,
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
        self._set_service_start = set_service_start or _real_service_start
        self._owner = owner or _real_owner
        self._environ = environ if environ is not None else os.environ

    # ------------------------------------------------------------------ helpers

    system = "Windows"

    def move_file(self, source: str, destination: str) -> None:
        """Move a file while nobody can turn a folder on either way into a link to elsewhere."""
        from prohori.endpoint.os import held  # only when something is moved

        Path(destination).parent.mkdir(parents=True, exist_ok=True)
        with held.folders(source), held.folders(destination) as real:
            super().move_file(source, destination)
            held.verify(destination, real)

    def made_as(self, path: str) -> tuple[str, ...]:
        from prohori.endpoint import programs  # only when somebody asks

        return programs.made_as(path)

    def full_name(self, path: str) -> str:
        return long_path(path) if SHORT_NAME.match(path) else path

    def priority_from(self, value: int) -> Priority:
        return _PRIORITY_NAMES.get(value, Priority.NORMAL)

    def priority_value(self, priority: Priority) -> int:
        return int(getattr(self.ps, _PRIORITY_CLASSES[priority]))

    def join_command(self, arguments: list[str]) -> str:
        return subprocess.list2cmdline(arguments)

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

    def registry_value(self, path: str) -> RegistryData | None:
        found = self.registry.typed(path)
        if found is None:
            return None
        kind, data = found
        if isinstance(data, str | int):
            return RegistryData(kind, data)
        if isinstance(data, list):
            return RegistryData(kind, [str(item) for item in data])
        msg = f"{path} holds binary data"
        raise PathError(msg)

    def registry_put(self, path: str, value: RegistryData) -> None:
        try:
            self.registry.write(path, value.data, value.kind)
        except PermissionError as error:
            raise NotPermittedError(str(error)) from None

    # ------------------------------------------------------------------ services and tasks

    def service_start(self, name: str) -> int | None:
        found = self.registry_value(f"HKLM\\{_SERVICES}\\{name}\\Start")
        return found.data if found is not None and isinstance(found.data, int) else None

    def set_service_start(self, name: str, start: int) -> None:
        self._set_service_start(name, start)

    def task_enabled(self, name: str) -> bool | None:
        done = self._run([SCHTASKS, "/query", "/tn", name, "/xml"])
        if done.returncode != 0:
            return None
        settings = done.stdout.partition("<Settings>")[2].partition("</Settings>")[0]
        return re.search(r"<Enabled>\s*false\s*</Enabled>", settings) is None

    def set_task_enabled(self, name: str, *, enabled: bool) -> None:
        done = self._run([SCHTASKS, "/change", "/tn", name, "/enable" if enabled else "/disable"])
        if done.returncode != 0:
            raise _error(done.stderr or done.stdout)

    def belongs_to_system(self, path: str) -> bool:
        windows = self.expand_path("%SystemRoot%").rstrip("\\").casefold() + "\\"
        if not path.casefold().startswith(windows):
            return False
        try:
            return self._owner(path) == TRUSTED_INSTALLER
        except FileNotFoundError:
            return False
        except OSError:
            return True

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
