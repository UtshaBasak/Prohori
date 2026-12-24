# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Which running processes belong to an AI agent: the agent's process and all it started.

The service sees what every process does (step 46), but not which program asked for it: an
agent without a hook runs ``cmd.exe``, which runs ``python.exe``, which deletes the files.
:class:`Attribution` follows the tree:

- **Roots.** A process :func:`~prohori.endpoint.attribution.known.identify` recognises starts a
  tree, unless its parent is in one already (an agent an agent started belongs to the first).
- **Members.** A new process joins its parent's tree when the parent is tracked, started no
  later than the child (within :data:`START_TOLERANCE`), and has the executable the event names
  for the parent. Windows reuses process ids; without these checks a program that got an
  agent's old id would hand the tag to its own children.
- **Exits.** A member stays tagged after its parent exits, so the tree survives an agent that
  starts a helper and quits. A member is dropped when its id shows up with another start time
  or another executable (it was reused), and when :meth:`Attribution.refresh` finds it gone.
- **Events.** Every event of a member gets ``extra.agent`` (the agent's id) and
  ``extra.agent_root`` (``pid@start``, naming the tree), which the rules group by and the
  response actions use. Those two fields are removed from every other event, so a log line cannot
  claim to be an agent's. The paths a tree deletes are kept (up to :data:`MAX_DELETED`) for
  :data:`~prohori.endpoint.policy.Action.RESTORE_AGENT_FILES`.

**Limits** (``docs/ENDPOINT.md``): a process started on the agent's behalf by another program
(a scheduled task, a service, WMI, an editor's terminal) has another parent and is not tagged;
the tree is followed from process events, so with process events missing (no Sysmon and no
process auditing) only :meth:`Attribution.refresh` from the process list finds members.
"""

from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from prohori.endpoint.attribution.folders import FolderSnapshots, Snapshot, snapshot_id
from prohori.endpoint.attribution.known import KNOWN_AGENTS, KnownAgent, identify
from prohori.endpoint.attribution.watch import (
    DESTINATION_FIELD,
    OUTSIDE_FIELD,
    TreeState,
    TreeWatch,
    project_of,
)
from prohori.endpoint.os import OperatingSystem, ProcessEntry, ProcessRef
from prohori.endpoint.pathstyle import path_key
from prohori.schema import Event
from prohori.schema.types import MAX_EXTRA_KEYS

AGENT_FIELD = "agent"
ROOT_FIELD = "agent_root"
#: Start times from events and from the process list differ by rounding.
START_TOLERANCE = timedelta(seconds=1)
MAX_MEMBERS = 20_000
MAX_DELETED = 20_000
#: A tree whose processes are all gone is forgotten this long after its last event.
KEEP_ENDED = timedelta(hours=1)
#: At most this many processes are suspended as one tree.
MAX_TREE = 200


#: Fields only the tracker sets: removed from every event first, so a log line cannot claim them.
_OWN_FIELDS = frozenset({AGENT_FIELD, ROOT_FIELD, OUTSIDE_FIELD, DESTINATION_FIELD})


def root_key(ref: ProcessRef) -> str:
    """``1000@2026-12-17T09:15:00+00:00``: the tree's name in events and alerts."""
    return f"{ref.pid}@{ref.started.isoformat()}"


def _same_program(a: str | None, b: str | None) -> bool:
    return a is None or b is None or path_key(a) == path_key(b)


@dataclass
class Root:
    """One agent's tree."""

    agent: KnownAgent
    ref: ProcessRef
    name: str
    executable: str | None
    #: The agent's working folder when it started, if it could be read.
    folder: str | None
    last_seen: datetime
    deleted: list[str] = field(default_factory=list)
    deleted_total: int = 0
    snapshot: Snapshot | None = None
    #: What happened to the copy of the folder (or why there is none).
    snapshot_note: str = "no copy: the policy cannot restore files"
    #: Its project folder, hosts and outside folders (step 53c).
    watch: TreeState = field(default_factory=TreeState)

    @property
    def key(self) -> str:
        return root_key(self.ref)


@dataclass(frozen=True)
class Member:
    ref: ProcessRef
    root: ProcessRef
    name: str
    executable: str | None


class Attribution:
    """Tracks agents' process trees on ``machine`` and tags their events."""

    def __init__(
        self,
        machine: OperatingSystem,
        known: tuple[KnownAgent, ...] = KNOWN_AGENTS,
        *,
        snapshots: FolderSnapshots | None = None,
        watch: TreeWatch | None = None,
    ) -> None:
        self.machine = machine
        self.known = known
        #: Copies working folders of new agents when set (only when the policy can restore).
        self.snapshots = snapshots
        #: Tags writes outside the project and new destinations when set (step 53c).
        self.watch = watch
        self.members: dict[int, Member] = {}
        self.roots: dict[ProcessRef, Root] = {}
        #: Processes not tracked because :data:`MAX_MEMBERS` was reached.
        self.dropped = 0

    # ------------------------------------------------------------------ following processes

    def seed(self, running: list[ProcessEntry] | None = None) -> None:
        """Take in the processes running now (``running``, as the process list gave them)."""
        listed = self.machine.processes() if running is None else running
        entries = sorted(listed, key=lambda e: (e.ref.started, e.pid))
        for entry in entries:
            self._started(
                entry.ref,
                entry.name,
                entry.executable,
                entry.command_line,
                entry.parent_pid,
                None,
                entry.ref.started,
            )

    def refresh(self, running: list[ProcessEntry] | None = None) -> None:
        """Drop members that are gone, find ones whose start was missed, forget old trees."""
        now = self.machine.now()
        listed = self.machine.processes() if running is None else running
        live = {e.pid: e for e in listed}
        for pid, member in list(self.members.items()):
            entry = live.get(pid)
            if entry is None or abs(entry.ref.started - member.ref.started) > START_TOLERANCE:
                del self.members[pid]
        self.seed(listed)
        alive = {m.root for m in self.members.values()}
        for ref, root in list(self.roots.items()):
            if ref not in alive and now - root.last_seen > KEEP_ENDED:
                del self.roots[ref]

    def _started(
        self,
        ref: ProcessRef,
        name: str,
        executable: str | None,
        command_line: str | None,
        parent_pid: int | None,
        parent_executable: str | None,
        now: datetime,
    ) -> None:
        old = self.members.get(ref.pid)
        if old is not None:
            if abs(old.ref.started - ref.started) <= START_TOLERANCE:
                return
            del self.members[ref.pid]  # the id was reused
        parent = self.members.get(parent_pid) if parent_pid else None
        if parent is not None and (
            parent.ref.started - START_TOLERANCE > ref.started
            or not _same_program(parent.executable, parent_executable)
        ):
            if not _same_program(parent.executable, parent_executable):
                self.members.pop(parent.ref.pid, None)
            parent = None
        if parent is None:
            agent = identify(executable, command_line, self.known)
            if agent is None:
                return
            if len(self.members) >= MAX_MEMBERS:
                self.dropped += 1
                return
            self.members[ref.pid] = Member(ref, ref, name, executable)
            self.roots[ref] = self._new_root(agent, ref, name, executable, now)
            return
        if len(self.members) >= MAX_MEMBERS:
            self.dropped += 1
            return
        self.members[ref.pid] = Member(ref, parent.root, name, executable)
        root = self.roots.get(parent.root)
        if root is not None:
            root.last_seen = max(root.last_seen, now)

    def _new_root(
        self, agent: KnownAgent, ref: ProcessRef, name: str, executable: str | None, now: datetime
    ) -> Root:
        live = self.machine.process(ref.pid)
        folder = None
        if live is not None and abs(live.ref.started - ref.started) <= START_TOLERANCE:
            folder = self.machine.process_folder(live.ref)
        root = Root(agent, ref, name, executable, folder, now)
        root.watch.project, root.watch.home = project_of(folder, self.machine.file_exists)
        if self.snapshots is not None:
            if folder is None:
                root.snapshot_note = "no copy: the agent's working folder could not be read"
            else:
                snapshot, note = self.snapshots.take(
                    snapshot_id(agent.id, ref.pid, ref.started), folder
                )
                root.snapshot = snapshot
                root.snapshot_note = note if snapshot else f"no copy: {note}"
        return root

    # ------------------------------------------------------------------ events

    def observe(self, event: Event) -> Event:
        """Follow ``event`` and return it, tagged if an agent's process did it."""
        process = event.process
        if event.event.action == "process.created" and process is not None and process.pid:
            parent = process.parent
            self._started(
                ProcessRef(process.pid, event.timestamp),
                process.name or "",
                process.executable,
                process.command_line,
                parent.pid if parent else None,
                parent.executable if parent else None,
                event.timestamp,
            )
        member = self.members.get(process.pid) if process is not None and process.pid else None
        if (
            member is not None
            and process is not None
            and (
                not _same_program(member.executable, process.executable)
                or event.timestamp < member.ref.started - START_TOLERANCE
            )
        ):
            del self.members[member.ref.pid]  # the id was reused
            member = None
        root = self.roots.get(member.root) if member is not None else None
        if self.watch is not None:
            self.watch.lookup(event, root.watch if root is not None else None)
        if event.event.action == "process.terminated" and member is not None:
            del self.members[member.ref.pid]
        return self._tagged(event, root)

    def _tagged(self, event: Event, root: Root | None) -> Event:
        extra = {k: v for k, v in event.extra.items() if k not in _OWN_FIELDS}
        if root is not None:
            root.last_seen = max(root.last_seen, event.timestamp)
            if event.event.action == "file.deleted" and event.file and event.file.path:
                root.deleted_total += 1
                if len(root.deleted) < MAX_DELETED:
                    root.deleted.append(event.file.path)
            if len(extra) + 2 <= MAX_EXTRA_KEYS:
                extra |= {AGENT_FIELD: root.agent.id, ROOT_FIELD: root.key}
                watched = self.watch.tags(event, root.agent.id, root.watch) if self.watch else {}
                if watched and len(extra) + len(watched) <= MAX_EXTRA_KEYS:
                    extra |= watched
        if extra == event.extra:
            return event
        return event.model_copy(update={"extra": extra})

    def feed(self, events: Iterable[Event]) -> list[Event]:
        return [self.observe(e) for e in events]

    # ------------------------------------------------------------------ for the response engine

    def root_named(self, key: str) -> Root | None:
        """The tree an alert's ``extra.agent_root`` names."""
        for root in self.roots.values():
            if root.key == key.strip():
                return root
        return None

    def tree(self, root: Root) -> list[ProcessEntry]:
        """The tree's processes running now, the agent first: the tracked members still alive,
        and their children the events have not shown yet. At most :data:`MAX_TREE`."""
        live = {e.pid: e for e in self.machine.processes()}
        found: dict[int, ProcessEntry] = {}
        for member in self.members.values():
            entry = live.get(member.ref.pid)
            if (
                member.root == root.ref
                and entry is not None
                and abs(entry.ref.started - member.ref.started) <= START_TOLERANCE
                and _same_program(member.executable, entry.executable)
            ):
                found[entry.pid] = entry
        grew = True
        while grew and len(found) < MAX_TREE:
            grew = False
            for entry in live.values():
                parent = found.get(entry.parent_pid or -1)
                if (
                    entry.pid not in found
                    and parent is not None
                    and entry.ref.started + START_TOLERANCE >= parent.ref.started
                ):
                    found[entry.pid] = entry
                    grew = True
        ordered = sorted(found.values(), key=lambda e: (e.pid != root.ref.pid, e.ref.started))
        return ordered[:MAX_TREE]
