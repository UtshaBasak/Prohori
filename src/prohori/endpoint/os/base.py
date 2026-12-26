# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The interface between Prohori and the operating system (ADR-0061).

Everything the endpoint features do to the machine goes through :class:`OperatingSystem`, so
every one of them can be tested on :class:`~prohori.endpoint.os.fake.FakeOS` (safety rule R8)
and the real backends stay small.

**Processes are named by pid and start time.** Windows reuses process ids, so "suspend 6120"
sent after process 6120 exited could hit an unrelated program that got the same id. Every
action takes a :class:`ProcessRef` and fails with :class:`ProcessChangedError` when the process now
holding that pid started at a different time.
"""

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Protocol, runtime_checkable

#: The firewall rule group every rule Prohori adds must carry (R3), so the recovery script can
#: find and remove them all.
FIREWALL_GROUP = "Prohori"


#: Folders :meth:`OperatingSystem.list_files` does not enter: packages and caches a tool can
#: download or build again, which would fill a snapshot of a project folder.
SKIPPED_FOLDERS = frozenset(
    {
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        ".tox",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".next",
        ".gradle",
    }
)


class OSActionError(Exception):
    """An operating-system action failed; nothing was changed."""


class ProcessNotFoundError(OSActionError):
    """No process has that pid."""


class ProcessChangedError(OSActionError):
    """The pid now belongs to another process (it started at a different time)."""


class NotPermittedError(OSActionError):
    """The request breaks a safety rule or the operating system refused it."""


class PathError(OSActionError):
    """A file or registry path does not exist, or the destination already does."""


@dataclass(frozen=True, order=True)
class ProcessRef:
    """One process, for its whole life: its pid and when it started (UTC)."""

    pid: int
    started: datetime


class Priority(StrEnum):
    """Scheduling priority. Real-time is left out: it can freeze the machine."""

    IDLE = "idle"
    BELOW_NORMAL = "below_normal"
    NORMAL = "normal"
    ABOVE_NORMAL = "above_normal"
    HIGH = "high"


@dataclass(frozen=True)
class ProcessEntry:
    """A running process as the operating system lists it."""

    ref: ProcessRef
    name: str
    executable: str | None = None
    command_line: str | None = None
    parent_pid: int | None = None
    user: str | None = None
    signer: str | None = None
    suspended: bool = False
    priority: Priority = Priority.NORMAL

    @property
    def pid(self) -> int:
        return self.ref.pid


@dataclass(frozen=True)
class ResourceUse:
    """What a process has used until now."""

    ref: ProcessRef
    name: str
    executable: str | None
    #: Processor time in seconds of the whole PC: one of eight processors for 8 s counts 1.
    cpu_seconds: float
    memory_bytes: int


@dataclass(frozen=True)
class RegistryData:
    """A registry value's data with its type, so that it can be put back exactly. Binary data is
    not handled: nothing that starts by itself is stored so."""

    #: Windows' number of the type: 1 text, 2 text with variables, 4 number, 7 list of texts.
    kind: int
    data: str | int | list[str]


class Direction(StrEnum):
    INBOUND = "inbound"
    OUTBOUND = "outbound"


@dataclass(frozen=True)
class FirewallRule:
    """A blocking firewall rule. Prohori only ever adds blocks, in its own group, with an
    expiry (R3); ``program`` or ``remote_address`` (or both) say what is blocked."""

    name: str
    direction: Direction
    expires: datetime
    program: str | None = None
    remote_address: str | None = None
    group: str = FIREWALL_GROUP


@dataclass(frozen=True)
class Device:
    """A device the operating system knows about. Its name and ids are what the device claims."""

    id: str
    type: str
    name: str | None = None
    vendor_id: str | None = None
    product_id: str | None = None
    bus: str | None = None


@runtime_checkable
class OperatingSystem(Protocol):
    """What Prohori may read from and do to the machine.

    Implementations raise :class:`OSActionError` subclasses and change nothing when an action
    cannot be done in full.
    """

    def now(self) -> datetime:
        """The current time in UTC (the only clock endpoint code reads)."""

    def processes(self) -> list[ProcessEntry]:
        """Every running process, ordered by pid."""

    def process(self, pid: int) -> ProcessEntry | None:
        """The process holding ``pid`` now, if any."""

    def resource_use(self) -> list[ResourceUse]:
        """What every process has used, as far as it can be read."""

    def suspend_process(self, ref: ProcessRef) -> None:
        """Suspend every thread of the process; suspending a suspended process is a no-op."""

    def resume_process(self, ref: ProcessRef) -> None:
        """Resume a suspended process; resuming a running one is a no-op."""

    def kill_process(self, ref: ProcessRef) -> None:
        """End the process. It cannot be undone, so no default playbook uses it."""

    def set_priority(self, ref: ProcessRef, priority: Priority) -> None:
        """Change the scheduling priority of a running process."""

    def process_folder(self, ref: ProcessRef) -> str | None:
        """The process's working folder, or ``None`` if it has ended or cannot be read."""

    def firewall_rules(self, group: str = FIREWALL_GROUP) -> list[FirewallRule]:
        """The firewall rules in ``group``, ordered by name."""

    def add_firewall_rule(self, rule: FirewallRule) -> None:
        """Add a block in the ``Prohori`` group; a rule of that name must not exist."""

    def remove_firewall_rule(self, name: str) -> None:
        """Remove a ``Prohori`` rule; removing one that is gone is a no-op."""

    def move_file(self, source: str, destination: str) -> None:
        """Move a file; the destination must not exist."""

    def copy_file(self, source: str, destination: str) -> None:
        """Copy a file; the destination must not exist."""

    def file_exists(self, path: str) -> bool:
        """Whether a file exists at ``path``."""

    def made_as(self, path: str) -> tuple[str, ...]:
        """The names a program's maker wrote into it, which stay when the file is renamed; empty
        when there are none or they cannot be read (and always on Linux and macOS)."""

    def file_sha256(self, path: str) -> str:
        """The SHA-256 of a file's content, in lower-case hex."""

    def write_text(self, path: str, text: str) -> None:
        """Write a small UTF-8 file Prohori owns (a quarantine record, a registry export),
        replacing it if it exists."""

    def replace_text(self, path: str, text: str) -> None:
        """Write a small text file that is somebody else's anew, with its owner and rights kept and
        without following a link."""

    def set_execute_denied(self, path: str, denied: bool) -> None:
        """Deny (or allow again) running a file, through its access list."""

    def read_text(self, path: str, limit: int = 4 * 1024 * 1024) -> str:
        """A small UTF-8 file's text exactly as stored (line endings kept); raises
        :class:`PathError` if it is missing, larger than ``limit`` or a link."""

    def remove_file(self, path: str) -> None:
        """Delete a file Prohori wrote (nothing happens if it is not there; a link is refused)."""

    def list_files(self, folder: str, limit: int) -> list[tuple[str, int]] | None:
        """Every plain file under ``folder`` with its size, ordered by path, or ``None`` if
        there are more than ``limit``. Links, junctions and :data:`SKIPPED_FOLDERS` are not
        entered; files with more than one name (hard links) are left out."""

    def copy_into(self, source: str, destination: str, root: str) -> None:
        """Copy ``source`` to ``destination`` under ``root`` without following a link: missing
        folders are made one at a time, the new file is opened before anything is written, and
        its real place is checked to be under ``root``; otherwise :class:`NotPermittedError`
        and nothing is written. The destination must not exist."""

    def remove_within(self, path: str, root: str) -> None:
        """Delete a file Prohori put under ``root``, after checking its real place is under
        ``root`` (:class:`NotPermittedError` if not; nothing happens if it is gone)."""

    def crosses_link(self, root: str, path: str) -> bool:
        """Whether ``root``, or any folder between it and ``path``, is a link or junction, or
        ``path`` is not under ``root`` (a file put back there could land somewhere else)."""

    def expand_path(self, path: str) -> str:
        """``path`` with ``%SystemRoot%``-style variables expanded."""

    def registry_read(self, path: str) -> str | None:
        """The data of a registry value (``HKCU\\...\\Run\\Name``), or ``None`` if unset."""

    def registry_export(self, key: str) -> str:
        """A key and its values as text, for a backup before anything changes."""

    def registry_value(self, path: str) -> RegistryData | None:
        """A registry value with its type, or ``None`` if unset."""

    def registry_put(self, path: str, value: RegistryData) -> None:
        """Write a registry value (used to put back what Prohori removed or replaced)."""

    def service_start(self, name: str) -> int | None:
        """How a service starts (2 by itself, 3 when asked, 4 never), ``None`` without one."""

    def set_service_start(self, name: str, start: int) -> None:
        """Change how a service starts. A running one runs on."""

    def task_enabled(self, name: str) -> bool | None:
        """Whether a scheduled task is switched on; ``None`` when there is no such task."""

    def set_task_enabled(self, name: str, *, enabled: bool) -> None:
        """Switch a scheduled task on or off."""

    def belongs_to_system(self, path: str) -> bool:
        """Whether the file is a part of the operating system: under its folder and owned by its
        installer. A file that cannot be looked at counts as one."""

    def registry_delete(self, path: str) -> None:
        """Remove a registry value; removing one that is gone is a no-op."""

    def network_essentials(self) -> frozenset[str]:
        """The addresses the PC cannot do without: its routers and DNS servers."""

    def devices(self) -> list[Device]:
        """Connected devices, ordered by id."""

    def starts_programs(self, within: float) -> bool:
        """Whether a small program can still be started and ends within so many seconds. After a
        freeze this tells whether the rest of the PC waits for what was frozen."""

    def lock_screen(self) -> None:
        """Show the Windows lock screen; the user signs in again as usual (R7)."""
