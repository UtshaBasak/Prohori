# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``FakeOS``: a scripted, in-memory Windows machine for tests (safety rule R8).

It has two sides:

- **The** :class:`~prohori.endpoint.os.base.OperatingSystem` **interface**, which endpoint code
  uses to read and act. Every call is recorded in :attr:`FakeOS.calls` (reads included, the
  clock excepted), so a test can assert exactly what was done, and what was not.
- **Scripted activity** (:meth:`FakeOS.start_process`, :meth:`FakeOS.write_file`, ...), which a
  test uses to make things happen. Each activity changes the machine and queues the
  :class:`~prohori.schema.Event` a sensor would report; :meth:`FakeOS.take_events` hands them
  out in order.

The machine starts with the processes a real Windows PC always runs (System, lsass, explorer,
Defender, ...), so tests can check that those are never touched. Time moves only when a test
calls :meth:`FakeOS.advance`. Process ids are multiples of 4, as on Windows, and the ids of
processes that ended are reused first, so pid reuse is easy to test. Paths are compared without
regard to letter case, as on Windows, and kept as written for display.
"""

import hashlib
import json
import ntpath
from collections import deque
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta

from prohori.endpoint.os.base import (
    FIREWALL_GROUP,
    SKIPPED_FOLDERS,
    Device,
    FirewallRule,
    NotPermittedError,
    PathError,
    Priority,
    ProcessChangedError,
    ProcessEntry,
    ProcessNotFoundError,
    ProcessRef,
    RegistryData,
    ResourceUse,
)
from prohori.schema import Event, PowerState

#: When a FakeOS machine starts, unless a test says otherwise.
DEFAULT_START = datetime(2026, 10, 24, 8, 0, tzinfo=UTC)
LOG_SOURCE = "endpoint"
FIRST_PID = 1000

_SYSTEM32 = "C:\\Windows\\System32\\"
_DEFENDER = "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.25110.5-0\\"
_MICROSOFT = "Microsoft Windows"

#: (pid, name, executable, parent pid, user, signer, protected by Windows)
_BOOT_PROCESSES: tuple[tuple[int, str, str | None, int | None, str, str | None, bool], ...] = (
    (4, "System", None, 0, "SYSTEM", None, True),
    (120, "Registry", None, 4, "SYSTEM", None, True),
    (412, "smss.exe", _SYSTEM32 + "smss.exe", 4, "SYSTEM", _MICROSOFT, True),
    (560, "csrss.exe", _SYSTEM32 + "csrss.exe", 412, "SYSTEM", _MICROSOFT, True),
    (640, "wininit.exe", _SYSTEM32 + "wininit.exe", 412, "SYSTEM", _MICROSOFT, True),
    (700, "services.exe", _SYSTEM32 + "services.exe", 640, "SYSTEM", _MICROSOFT, True),
    (712, "lsass.exe", _SYSTEM32 + "lsass.exe", 640, "SYSTEM", _MICROSOFT, True),
    (820, "svchost.exe", _SYSTEM32 + "svchost.exe", 700, "SYSTEM", _MICROSOFT, False),
    (868, "winlogon.exe", _SYSTEM32 + "winlogon.exe", 412, "SYSTEM", _MICROSOFT, True),
    (904, "dwm.exe", _SYSTEM32 + "dwm.exe", 868, "DWM-1", _MICROSOFT, False),
    (936, "MsMpEng.exe", _DEFENDER + "MsMpEng.exe", 700, "SYSTEM", "Microsoft Corporation", True),
    (4312, "explorer.exe", "C:\\Windows\\explorer.exe", 868, "me", _MICROSOFT, False),
)


@dataclass(frozen=True)
class Call:
    """One call through the ``OperatingSystem`` interface."""

    name: str
    args: tuple[object, ...] = ()


#: What ``FakeOS.expand_path`` replaces, compared without regard to letter case.
_VARIABLES = {
    "%systemroot%": "C:\\Windows",
    "%windir%": "C:\\Windows",
    "%programfiles%": "C:\\Program Files",
    "%programfiles(x86)%": "C:\\Program Files (x86)",
    "%programdata%": "C:\\ProgramData",
    "%userprofile%": "C:\\Users\\me",
    "%appdata%": "C:\\Users\\me\\AppData\\Roaming",
    "%localappdata%": "C:\\Users\\me\\AppData\\Local",
    "%temp%": "C:\\Users\\me\\AppData\\Local\\Temp",
}


@dataclass(frozen=True)
class FakeFile:
    path: str
    size: int = 0
    entropy: float | None = None
    data: bytes = b""
    execute_denied: bool = False

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.data).hexdigest()


def _filler(path: str, size: int) -> bytes:
    """Content for a file a test did not give content to: fixed by its path and size."""
    seed = hashlib.sha256(_key(path).encode()).digest()
    return (seed * (size // len(seed) + 1))[:size]


def _key(path: str) -> str:
    return path.replace("/", "\\").casefold()


class FakeOS:
    """A scripted Windows machine in memory. Not thread-safe; one test drives it."""

    def __init__(self, *, start: datetime = DEFAULT_START, host: str = "pc01") -> None:
        self._now = start.astimezone(UTC)
        self.host = host
        #: The router and DNS servers; a test may set others.
        self.essentials: frozenset[str] = frozenset({"192.0.2.1"})
        self.calls: list[Call] = []
        self._processes: dict[int, ProcessEntry] = {}
        self._use: dict[ProcessRef, tuple[float, int]] = {}
        self._protected: set[int] = set()
        self._held: dict[ProcessRef, int] = {}
        self._free_pids: deque[int] = deque()
        self._next_pid = FIRST_PID
        self._files: dict[str, FakeFile] = {}
        #: What :meth:`made_as` answers, by path in lower case.
        self.makers_names: dict[str, tuple[str, ...]] = {}
        #: Working folders of the processes started with one.
        self._folders: dict[int, str] = {}
        #: Folders a test made into links (keys as :func:`_key` gives them).
        self._links: set[str] = set()
        self._registry: dict[str, tuple[str, str]] = {}
        #: Values that are no plain text, by key; the rest is in ``_registry`` alone.
        self._typed: dict[str, RegistryData] = {}
        #: Services by name (lower case) with their start type, and tasks with their state.
        self.services: dict[str, int] = {}
        self.tasks: dict[str, bool] = {}
        #: Files of Windows' own, as :meth:`belongs_to_system` tells.
        self.system_files: set[str] = set()
        self._firewall: dict[str, FirewallRule] = {}
        self._devices: dict[str, Device] = {}
        self._events: list[Event] = []
        self._sequence = 0
        self.locked = False
        #: Names of programs the whole PC waits for: while one is frozen, nothing starts.
        self.waited_for: set[str] = set()
        boot = self._now - timedelta(hours=1)
        for pid, name, exe, parent, user, signer, protected in _BOOT_PROCESSES:
            self._processes[pid] = ProcessEntry(
                ref=ProcessRef(pid, boot),
                name=name,
                executable=exe,
                parent_pid=parent,
                user=user,
                signer=signer,
            )
            if protected:
                self._protected.add(pid)

    # ------------------------------------------------------------------ clock

    def now(self) -> datetime:
        return self._now

    def advance(self, seconds: float = 0.0, *, milliseconds: float = 0.0) -> datetime:
        """Move the clock forward and return the new time."""
        step = timedelta(seconds=seconds, milliseconds=milliseconds)
        if step < timedelta(0):
            msg = "time only moves forward"
            raise ValueError(msg)
        self._now += step
        return self._now

    # ---------------------------------------------------- the OperatingSystem interface

    def _record(self, name: str, *args: object) -> None:
        self.calls.append(Call(name, args))

    def processes(self) -> list[ProcessEntry]:
        self._record("processes")
        return [self._processes[pid] for pid in sorted(self._processes)]

    def process(self, pid: int) -> ProcessEntry | None:
        self._record("process", pid)
        return self._processes.get(pid)

    def _resolve(self, ref: ProcessRef) -> ProcessEntry:
        entry = self._processes.get(ref.pid)
        if entry is None:
            msg = f"no process {ref.pid}"
            raise ProcessNotFoundError(msg)
        if entry.ref.started != ref.started:
            msg = f"pid {ref.pid} now belongs to {entry.name}, started at {entry.ref.started}"
            raise ProcessChangedError(msg)
        return entry

    def _set_suspended(self, ref: ProcessRef, suspended: bool) -> None:
        entry = self._resolve(ref)
        if ref.pid in self._protected:
            msg = f"Windows protects {entry.name} ({ref.pid}); access is denied"
            raise NotPermittedError(msg)
        # As Windows does it: suspended twice, it has to be resumed twice.
        count = self._held.get(ref, 0) + (1 if suspended else -1)
        self._held[ref] = max(0, count)
        self._processes[ref.pid] = replace(entry, suspended=self._held[ref] > 0)

    def resource_use(self) -> list[ResourceUse]:
        self._record("resource_use")
        return [
            ResourceUse(p.ref, p.name, p.executable, *self._use.get(p.ref, (0.0, 0)))
            for p in self._processes.values()
        ]

    def use(self, pid: int, *, cpu_seconds: float, memory_bytes: int) -> None:
        """A process uses more processor time, and this much memory now (a test's script)."""
        ref = self._processes[pid].ref
        self._use[ref] = (self._use.get(ref, (0.0, 0))[0] + cpu_seconds, memory_bytes)

    def suspend_process(self, ref: ProcessRef) -> None:
        self._record("suspend_process", ref)
        self._set_suspended(ref, suspended=True)

    def resume_process(self, ref: ProcessRef) -> None:
        self._record("resume_process", ref)
        self._set_suspended(ref, suspended=False)

    def _changeable(self, ref: ProcessRef) -> ProcessEntry:
        entry = self._resolve(ref)
        if ref.pid in self._protected:
            msg = f"Windows protects {entry.name} ({ref.pid}); access is denied"
            raise NotPermittedError(msg)
        return entry

    def kill_process(self, ref: ProcessRef) -> None:
        self._record("kill_process", ref)
        self._changeable(ref)
        self._exit(ref.pid)

    def set_priority(self, ref: ProcessRef, priority: Priority) -> None:
        self._record("set_priority", ref, priority)
        entry = self._changeable(ref)
        self._processes[ref.pid] = replace(entry, priority=priority)

    def process_folder(self, ref: ProcessRef) -> str | None:
        self._record("process_folder", ref)
        entry = self._processes.get(ref.pid)
        if entry is None or entry.ref.started != ref.started:
            return None
        return self._folders.get(ref.pid)

    def firewall_rules(self, group: str = FIREWALL_GROUP) -> list[FirewallRule]:
        self._record("firewall_rules", group)
        return [r for name, r in sorted(self._firewall.items()) if r.group == group]

    def add_firewall_rule(self, rule: FirewallRule) -> None:
        self._record("add_firewall_rule", rule)
        if rule.group != FIREWALL_GROUP:
            msg = f"Prohori only adds rules in the {FIREWALL_GROUP!r} group"
            raise NotPermittedError(msg)
        if rule.expires <= self._now:
            msg = "a firewall rule must expire in the future"
            raise NotPermittedError(msg)
        if rule.program is None and rule.remote_address is None:
            msg = "a rule must name a program or a remote address"
            raise NotPermittedError(msg)
        if rule.name in self._firewall:
            msg = f"a firewall rule named {rule.name!r} exists"
            raise NotPermittedError(msg)
        self._firewall[rule.name] = rule

    def remove_firewall_rule(self, name: str) -> None:
        self._record("remove_firewall_rule", name)
        rule = self._firewall.get(name)
        if rule is None:
            return
        if rule.group != FIREWALL_GROUP:
            msg = f"{name!r} is not a {FIREWALL_GROUP} rule"
            raise NotPermittedError(msg)
        del self._firewall[name]

    def move_file(self, source: str, destination: str) -> None:
        self._record("move_file", source, destination)
        found = self._files.get(_key(source))
        if found is None:
            msg = f"no file {source}"
            raise PathError(msg)
        if _key(destination) in self._files:
            msg = f"{destination} exists"
            raise PathError(msg)
        del self._files[_key(source)]
        self._files[_key(destination)] = replace(found, path=destination)

    def copy_file(self, source: str, destination: str) -> None:
        self._record("copy_file", source, destination)
        found = self._files.get(_key(source))
        if found is None:
            msg = f"no file {source}"
            raise PathError(msg)
        if _key(destination) in self._files:
            msg = f"{destination} exists"
            raise PathError(msg)
        self._files[_key(destination)] = replace(found, path=destination, execute_denied=False)

    def file_exists(self, path: str) -> bool:
        self._record("file_exists", path)
        return _key(path) in self._files

    def made_as(self, path: str) -> tuple[str, ...]:
        return self.makers_names.get(_key(path), ())

    def file_sha256(self, path: str) -> str:
        self._record("file_sha256", path)
        found = self._files.get(_key(path))
        if found is None:
            msg = f"no file {path}"
            raise PathError(msg)
        return found.sha256

    def write_text(self, path: str, text: str) -> None:
        self._record("write_text", path)
        data = text.encode()
        self._files[_key(path)] = FakeFile(path, len(data), data=data)

    def replace_text(self, path: str, text: str) -> None:
        self._record("replace_text", path)
        data = text.encode()
        self._files[_key(path)] = FakeFile(path, len(data), data=data)

    def read_text(self, path: str, limit: int = 4 * 1024 * 1024) -> str:
        self._record("read_text", path)
        found = self._files.get(_key(path))
        if found is None:
            msg = f"no file {path}"
            raise PathError(msg)
        if len(found.data) > limit:
            msg = f"{path} is larger than {limit} bytes"
            raise PathError(msg)
        return found.data.decode("utf-8")

    def remove_file(self, path: str) -> None:
        self._record("remove_file", path)
        self._files.pop(_key(path), None)

    def list_files(self, folder: str, limit: int) -> list[tuple[str, int]] | None:
        self._record("list_files", folder, limit)
        top = _key(folder).rstrip("\\")
        if self._linked(top):
            return []
        found: list[tuple[str, int]] = []
        for key, file in sorted(self._files.items()):
            if not key.startswith(top + "\\"):
                continue
            parts = key[len(top) + 1 :].split("\\")[:-1]
            if any(part in SKIPPED_FOLDERS for part in parts) or self._linked(
                key.rsplit("\\", 1)[0], above=top
            ):
                continue
            found.append((file.path, file.size))
            if len(found) > limit:
                return None
        return found

    def crosses_link(self, root: str, path: str) -> bool:
        self._record("crosses_link", root, path)
        return self._crossing(root, path)

    def copy_into(self, source: str, destination: str, root: str) -> None:
        self._record("copy_into", source, destination, root)
        if self._crossing(root, destination):
            msg = f"{destination} is not inside {root}, or a link is on the way"
            raise NotPermittedError(msg)
        found = self._files.get(_key(source))
        if found is None:
            msg = f"no file {source}"
            raise PathError(msg)
        if _key(destination) in self._files:
            msg = f"{destination} exists"
            raise PathError(msg)
        self._files[_key(destination)] = replace(found, path=destination, execute_denied=False)

    def remove_within(self, path: str, root: str) -> None:
        self._record("remove_within", path, root)
        if self._crossing(root, path):
            msg = f"{path} is not inside {root}, or a link is on the way"
            raise NotPermittedError(msg)
        self._files.pop(_key(path), None)

    def _crossing(self, root: str, path: str) -> bool:
        top, key = _key(root).rstrip("\\"), _key(path)
        if not key.startswith(top + "\\"):
            return True
        return self._linked(key.rsplit("\\", 1)[0], above=top) or self._linked(top)

    def _linked(self, folder: str, *, above: str | None = None) -> bool:
        """Whether ``folder`` or a folder above it (down from ``above``) is a test's link."""
        while True:
            if folder in self._links:
                return True
            if above is None or folder == above or "\\" not in folder:
                return False
            folder = folder.rsplit("\\", 1)[0]

    def set_execute_denied(self, path: str, denied: bool) -> None:
        self._record("set_execute_denied", path, denied)
        found = self._files.get(_key(path))
        if found is None:
            msg = f"no file {path}"
            raise PathError(msg)
        self._files[_key(path)] = replace(found, execute_denied=denied)

    def expand_path(self, path: str) -> str:
        self._record("expand_path", path)
        head, sep, rest = path.partition("\\")
        expanded = _VARIABLES.get(head.casefold())
        return path if expanded is None else expanded + sep + rest

    def registry_read(self, path: str) -> str | None:
        self._record("registry_read", path)
        found = self._registry.get(_key(path))
        return found[1] if found else None

    def registry_export(self, key: str) -> str:
        self._record("registry_export", key)
        prefix = _key(key).rstrip("\\") + "\\"
        values = sorted(
            (shown, data) for k, (shown, data) in self._registry.items() if k.startswith(prefix)
        )
        lines = [f"[{key}]"]
        lines += [
            f"{json.dumps(ntpath.basename(shown))}={json.dumps(data)}" for shown, data in values
        ]
        return "\n".join(lines) + "\n"

    def registry_value(self, path: str) -> RegistryData | None:
        self._record("registry_value", path)
        if (typed := self._typed.get(_key(path))) is not None:
            return typed
        found = self._registry.get(_key(path))
        return RegistryData(1, found[1]) if found else None

    def registry_put(self, path: str, value: RegistryData) -> None:
        self._record("registry_put", path, value)
        self._registry[_key(path)] = (path, str(value.data))
        self._typed.pop(_key(path), None)
        if value.kind != 1:
            self._typed[_key(path)] = value

    def service_start(self, name: str) -> int | None:
        self._record("service_start", name)
        return self.services.get(name.casefold())

    def set_service_start(self, name: str, start: int) -> None:
        self._record("set_service_start", name, start)
        self.services[name.casefold()] = start

    def task_enabled(self, name: str) -> bool | None:
        self._record("task_enabled", name)
        return self.tasks.get(name.casefold())

    def set_task_enabled(self, name: str, *, enabled: bool) -> None:
        self._record("set_task_enabled", name, enabled)
        self.tasks[name.casefold()] = enabled

    def belongs_to_system(self, path: str) -> bool:
        self._record("belongs_to_system", path)
        return _key(path) in {_key(p) for p in self.system_files}

    def registry_delete(self, path: str) -> None:
        self._record("registry_delete", path)
        self._registry.pop(_key(path), None)
        self._typed.pop(_key(path), None)

    def network_essentials(self) -> frozenset[str]:
        self._record("network_essentials")
        return self.essentials

    def devices(self) -> list[Device]:
        self._record("devices")
        return [self._devices[k] for k in sorted(self._devices)]

    def starts_programs(self, within: float) -> bool:
        self._record("starts_programs", within)
        return not any(p.suspended and p.name in self.waited_for for p in self._processes.values())

    def lock_screen(self) -> None:
        self._record("lock_screen")
        self.locked = True
        self._emit_power(PowerState.LOCK)

    # ------------------------------------------------------------------ test helpers

    def file(self, path: str) -> FakeFile | None:
        """A file's state (not recorded as a call)."""
        return self._files.get(_key(path))

    def take_events(self) -> list[Event]:
        """The events queued since the last call, oldest first."""
        events, self._events = self._events, []
        return events

    def actions(self) -> list[Call]:
        """Calls that changed something (reads left out)."""
        reads = {
            "processes",
            "process",
            "firewall_rules",
            "file_exists",
            "file_sha256",
            "expand_path",
            "registry_read",
            "registry_export",
            "registry_value",
            "service_start",
            "task_enabled",
            "belongs_to_system",
            "devices",
            "process_folder",
            "list_files",
            "crosses_link",
        }
        return [c for c in self.calls if c.name not in reads]

    # ------------------------------------------------------------------ scripted activity

    def _emit(self, action: str, category: str, **groups: object) -> Event:
        self._sequence += 1
        raw = json.dumps(
            {"seq": self._sequence, "action": action, **groups}, sort_keys=True, default=str
        )
        event = Event.model_validate(
            {
                "timestamp": self._now,
                "log_source": LOG_SOURCE,
                "event": {"action": action, "category": category, "outcome": "success"},
                "host": self.host,
                "raw": raw,
                **groups,
            }
        )
        self._events.append(event)
        return event

    def _actor(self, pid: int) -> dict[str, object]:
        entry = self._processes.get(pid)
        if entry is None:
            msg = f"no process {pid}"
            raise ProcessNotFoundError(msg)
        fields: dict[str, object] = {"pid": pid, "name": entry.name}
        if entry.executable:
            fields["executable"] = entry.executable
        if entry.command_line:
            fields["command_line"] = entry.command_line
        if entry.signer:
            fields["signer"] = entry.signer
        return fields

    def _new_pid(self) -> int:
        if self._free_pids:
            return self._free_pids.popleft()
        pid = self._next_pid
        self._next_pid += 4
        return pid

    def start_process(
        self,
        executable: str,
        *,
        parent: int = 4312,
        command_line: str | None = None,
        user: str = "me",
        signer: str | None = None,
        folder: str | None = None,
    ) -> ProcessEntry:
        """Start a program (in ``folder``, its working folder); queues ``process.created``."""
        # process.parent has no signer field.
        parent_fields = {k: v for k, v in self._actor(parent).items() if k != "signer"}
        pid = self._new_pid()
        entry = ProcessEntry(
            ref=ProcessRef(pid, self._now),
            name=ntpath.basename(executable),
            executable=executable,
            command_line=command_line or f'"{executable}"',
            parent_pid=parent,
            user=user,
            signer=signer,
        )
        self._processes[pid] = entry
        self._folders.pop(pid, None)
        if folder is not None:
            self._folders[pid] = folder
        self._emit(
            "process.created",
            "process",
            process={**self._actor(pid), "parent": parent_fields},
            user={"name": user},
        )
        return entry

    def end_process(self, pid: int) -> None:
        """A process exits; its pid becomes free for reuse. Queues ``process.terminated``."""
        if pid in self._protected or pid < FIRST_PID:
            self._actor(pid)
            msg = "the boot processes do not exit in a FakeOS"
            raise NotPermittedError(msg)
        self._exit(pid)

    def _exit(self, pid: int) -> None:
        actor = self._actor(pid)
        del self._processes[pid]
        self._free_pids.append(pid)
        self._emit("process.terminated", "process", process=actor)

    def write_file(
        self,
        path: str,
        *,
        by: int,
        size: int = 1024,
        entropy: float | None = None,
        data: bytes | None = None,
    ) -> FakeFile:
        """A process creates or overwrites a file; queues ``file.created`` or ``file.modified``.

        Without ``data`` the content is ``size`` bytes fixed by the path; with it, ``size`` is
        its length.
        """
        actor = self._actor(by)
        action = "file.modified" if _key(path) in self._files else "file.created"
        content = _filler(path, size) if data is None else data
        size = len(content)
        written = FakeFile(path, size, entropy, data=content)
        self._files[_key(path)] = written
        name = ntpath.basename(path)
        extension = ntpath.splitext(name)[1].lstrip(".").lower() or None
        file_fields: dict[str, object] = {"path": path, "name": name, "size": size}
        if extension:
            file_fields["extension"] = extension
        if entropy is not None:
            file_fields["entropy"] = entropy
        self._emit(action, "file", process=actor, file=file_fields)
        return written

    def make_link(self, folder: str) -> None:
        """Make ``folder`` a link (a junction) that listing does not enter."""
        self._links.add(_key(folder).rstrip("\\"))

    def delete_file(self, path: str, *, by: int) -> None:
        """A process deletes a file; queues ``file.deleted``."""
        actor = self._actor(by)
        if self._files.pop(_key(path), None) is None:
            msg = f"no file {path}"
            raise PathError(msg)
        self._emit(
            "file.deleted",
            "file",
            process=actor,
            file={"path": path, "name": ntpath.basename(path)},
        )

    def set_registry(self, path: str, data: str, *, by: int) -> None:
        """A process writes a registry value; queues ``registry.value_set``."""
        actor = self._actor(by)
        self._registry[_key(path)] = (path, data)
        self._typed.pop(_key(path), None)
        self._emit(
            "registry.value_set",
            "registry",
            process=actor,
            registry={"path": path, "value": ntpath.basename(path), "data": data},
        )

    def connect(self, ip: str, port: int, *, by: int, domain: str | None = None) -> None:
        """A process opens a connection; queues ``network.connection``."""
        destination: dict[str, object] = {"ip": ip, "port": port}
        if domain:
            destination["domain"] = domain
        self._emit(
            "network.connection", "network", process=self._actor(by), destination=destination
        )

    def resolve(self, name: str, *, by: int, answers: tuple[str, ...] = ()) -> None:
        """A process looks up a name; queues ``dns.query`` (with Sysmon's ``query_results``
        when ``answers`` are given)."""
        extra = {"query_results": "".join(f"{a};" for a in answers)} if answers else {}
        self._emit("dns.query", "dns", process=self._actor(by), dns={"question": name}, extra=extra)

    def run_script(self, text: str, *, by: int) -> None:
        """A PowerShell process runs a script; queues ``powershell.script_block``, which names the
        process as the service does (step 62b)."""
        self._emit(
            "powershell.script_block", "process", process=self._actor(by), script={"text": text}
        )

    def plug_device(self, device: Device) -> None:
        """A device is connected; queues ``device.connected``."""
        self._devices[device.id] = device
        self._emit("device.connected", "device", device=_device_fields(device))

    def unplug_device(self, device_id: str) -> None:
        """A device is removed; queues ``device.removed``."""
        device = self._devices.pop(device_id, None)
        if device is None:
            msg = f"no device {device_id}"
            raise PathError(msg)
        self._emit("device.removed", "device", device=_device_fields(device))

    def power(self, state: PowerState) -> None:
        """The machine sleeps, wakes, locks, ...; queues ``host.<state>``."""
        if state is PowerState.LOCK:
            self.locked = True
        elif state is PowerState.UNLOCK:
            self.locked = False
        self._emit_power(state)

    def _emit_power(self, state: PowerState) -> None:
        self._emit(f"host.{state.value}", "host", power={"state": state.value})


def _device_fields(device: Device) -> dict[str, object]:
    fields = {
        "id": device.id,
        "type": device.type,
        "name": device.name,
        "vendor_id": device.vendor_id,
        "product_id": device.product_id,
        "bus": device.bus,
    }
    return {k: v for k, v in fields.items() if v is not None}
