# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Separate alerts become one story: what started it, and what it touched (step 74a, ADR-0139).

:class:`Stories` follows the processes of the live events. An alert belongs to the story of the
process tree it names; two trees are one story when one runs, or is given, a file the other wrote.
An alert that names no process joins the story that wrote the file it names.

A tree ends at the programs that start everything (:data:`STARTERS`): what the user opens from the
desktop is not one story because the desktop opened it.

A device names no process, so one that was plugged in shortly before or during a story is listed
with it: a stick or a false keyboard is where many attacks on a home PC begin. It may be chance.

A story lists what its processes did as far as the sensors report it, also before the first alert
and after it. It decides nothing and changes nothing on the PC.
"""

import ntpath
from collections import OrderedDict, deque
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from prohori.endpoint.os.base import ProcessEntry
from prohori.schema import Alert, Event, Severity

RECORD_KIND = "story"
#: An alert this long after the last one starts a new story, even in the same tree.
GAP = timedelta(hours=2)
#: How long a file a story wrote still leads back to it: what starts at the next sign-in belongs
#: to what put it there.
FILE_MEMORY = timedelta(days=7)
MAX_PROCESSES = 5000
MAX_DEPTH = 40
MAX_STORIES = 50
MAX_ALERTS = 100
#: Things of one kind that are listed; more are counted.
MAX_LISTED = 40
MAX_COUNTED = 2000
MAX_TEXT = 200
#: A device plugged in this close to a story's start or one of its alerts is listed with it.
NEAR = timedelta(minutes=2)
MAX_DEVICES = 50
#: Which process an event was about is kept for the last events: an alert follows at once.
MAX_EVENTS = 5000
#: How often a story that goes on is written to the audit log without a new alert.
SAVE_EVERY = timedelta(minutes=1)

#: Programs that start whatever the user or Windows wants, by the folder they really are in.
STARTERS = {
    "\\windows\\": frozenset(
        {
            "explorer.exe",
            "services.exe",
            "svchost.exe",
            "winlogon.exe",
            "wininit.exe",
            "userinit.exe",
            "smss.exe",
            "csrss.exe",
            "sihost.exe",
            "taskhostw.exe",
            "runtimebroker.exe",
            "conhost.exe",
        }
    ),
    "\\program files": frozenset(
        {
            "chrome.exe",
            "msedge.exe",
            "firefox.exe",
            "brave.exe",
            "opera.exe",
            "windowsterminal.exe",
            "openconsole.exe",
        }
    ),
}
LOG_SOURCE = "prohori-story"
GROWN = "prohori.story.grown"
#: So many different kinds of signs in one story are told as one attack.
SIGNS_OF_ATTACK = 3
#: What a rule is a sign of. Rules that see the same act from two sides are one sign.
SIGNS = {
    "PRH-PROC": "unusual start",
    "PRH-EXEC": "unusual start",
    "PRH-INJ": "deeper rights",
    "PRH-PRIV": "deeper rights",
    "PRH-DRV": "deeper rights",
    "PRH-BOOT": "deeper rights",
    "PRH-RANSOM": "attack on files",
    "PRH-SPREAD": "other computers",
    "PRH-C2": "takes orders",
    "PRH-SPY": "spying",
    "PRH-PROC-003": "starts by itself",
    "PRH-PROC-004": "spying",
    "PRH-EXEC-011": "protection weakened",
    "PRH-WIN-005": "protection weakened",
    "PRH-WIN-007": "protection weakened",
    "PRH-WIN-008": "protection weakened",
    "PRH-WIN-009": "protection weakened",
    "PRH-WIN-014": "spying",
    "PRH-WIN-018": "unknown origin",
    "PRH-WIN-020": "unknown origin",
    "PRH-WIN-021": "starts by itself",
    "PRH-WIN-022": "starts by itself",
    "PRH-WIN-023": "a way to come back",
    "PRH-WIN-004": "a way to come back",
    "PRH-WIN-024": "unknown origin",
    "PRH-WIN-025": "a way to come back",
    "PRH-WIN-026": "a way to come back",
    "PRH-WIN-027": "takes orders",
    "PRH-WIN-028": "unusual start",
}
_PLUGGED_IN = {"device.connected", "prohori.device.new", "prohori.device.keyboard"}
_WRITTEN = {"file.created", "file.modified", "file.deleted"}
_RANK = {severity: rank for rank, severity in enumerate(Severity)}
_MEDIUM = _RANK[Severity.MEDIUM]
#: A path shorter than this is found in too many texts.
_SHORTEST = 8


def sign_of(rule: str) -> str | None:
    return SIGNS.get(rule) or SIGNS.get(rule.rpartition("-")[0])


def is_starter(executable: str | None) -> bool:
    path = (executable or "").casefold()
    name = ntpath.basename(path)
    return any(folder in path and name in names for folder, names in STARTERS.items())


class Touched:
    """What was touched, by kind, in the order it was seen; each thing once."""

    KINDS = ("programs", "files", "registry", "connections", "devices")

    def __init__(self) -> None:
        self.seen: dict[str, dict[str, None]] = {kind: {} for kind in self.KINDS}
        #: Things that were read back from the audit log as a number only.
        self.more = dict.fromkeys(self.KINDS, 0)

    def add(self, kind: str, what: str) -> bool:
        seen = self.seen[kind]
        what = what[:MAX_TEXT]
        if not what or what in seen or len(seen) >= MAX_COUNTED:
            return False
        seen[what] = None
        return True

    def update(self, other: "Touched") -> None:
        for kind in self.KINDS:
            for what in other.seen[kind]:
                self.add(kind, what)
            self.more[kind] += other.more[kind]

    def as_dict(self) -> dict[str, Any]:
        return {
            kind: {
                "count": len(self.seen[kind]) + self.more[kind],
                "listed": list(self.seen[kind])[:MAX_LISTED],
            }
            for kind in self.KINDS
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Touched":
        made = cls()
        for kind in cls.KINDS:
            part = data.get(kind) or {}
            listed = [str(x) for x in part.get("listed") or []]
            for what in listed:
                made.add(kind, what)
            made.more[kind] = max(0, int(part.get("count") or 0) - len(made.seen[kind]))
        return made


@dataclass
class _Process:
    pid: int
    started: datetime
    name: str
    executable: str
    command_line: str
    parent: "_Process | None" = None
    #: Who started it, when that is one of :data:`STARTERS` or was not seen.
    starter: str = ""
    touched: Touched = field(default_factory=Touched)

    def root(self) -> "_Process":
        process = self
        for _ in range(MAX_DEPTH):
            if process.parent is None:
                break
            process = process.parent
        return process


@dataclass
class Story:
    id: str
    began: datetime
    last_alert: datetime
    #: What started it: the first program of the tree, and what that was started by.
    program: str = ""
    starter: str = ""
    alerts: list[dict[str, str]] = field(default_factory=list)
    alert_count: int = 0
    touched: Touched = field(default_factory=Touched)
    #: Told as one attack already.
    raised: bool = False
    #: The process of the last alert that named one.
    last_process: _Process | None = None
    #: Not everything is written yet.
    changed: bool = False
    saved: datetime | None = None

    @property
    def severity(self) -> Severity:
        return max((Severity(a["severity"]) for a in self.alerts), key=_RANK.__getitem__)

    @property
    def families(self) -> tuple[str, ...]:
        """The kinds of rules that agree, such as ``EXEC`` and ``C2``."""
        return tuple(sorted({a["rule"].split("-")[1] for a in self.alerts if "-" in a["rule"]}))

    @property
    def signs(self) -> tuple[str, ...]:
        """The different signs of an attack. Low alerts are not one: they come every day."""
        serious = (a["rule"] for a in self.alerts if _RANK[Severity(a["severity"])] >= _MEDIUM)
        return tuple(sorted({sign for sign in map(sign_of, serious) if sign}))

    @property
    def sign_rules(self) -> tuple[str, ...]:
        """The rules behind :attr:`signs`."""
        serious = (a["rule"] for a in self.alerts if _RANK[Severity(a["severity"])] >= _MEDIUM)
        return tuple(sorted({rule for rule in serious if sign_of(rule)}))

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "began": self.began.isoformat(),
            "last_alert": self.last_alert.isoformat(),
            "severity": self.severity.value,
            "program": self.program,
            "starter": self.starter,
            "families": list(self.families),
            "signs": list(self.signs),
            "raised": self.raised,
            "alert_count": self.alert_count,
            "alerts": self.alerts,
            "touched": self.touched.as_dict(),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Story":
        return cls(
            id=str(data["id"]),
            began=datetime.fromisoformat(data["began"]),
            last_alert=datetime.fromisoformat(data["last_alert"]),
            program=str(data.get("program") or ""),
            starter=str(data.get("starter") or ""),
            alerts=[{str(k): str(v) for k, v in a.items()} for a in data["alerts"]],
            alert_count=int(data.get("alert_count") or 0),
            raised=bool(data.get("raised")),
            touched=Touched.from_dict(data.get("touched") or {}),
        )

    def wrote(self, texts: Iterable[str]) -> bool:
        """Whether one of the texts is, or names, a file this story wrote."""
        whole = "\n".join(texts).casefold()
        files = self.touched.seen["files"]
        return any(len(path) >= _SHORTEST and path.casefold() in whole for path in files)


class Stories:
    def __init__(self) -> None:
        self.stories: OrderedDict[str, Story] = OrderedDict()
        self._processes: OrderedDict[int, _Process] = OrderedDict()
        self._events: OrderedDict[str, _Process] = OrderedDict()
        #: Devices that were plugged in lately: when, and what they call themselves.
        self._devices: deque[tuple[datetime, str]] = deque(maxlen=MAX_DEVICES)
        #: The first process of a tree -> its story.
        self._trees: dict[tuple[int, datetime], str] = {}
        self._number = 0
        #: Story -> the one that became part of it, until that is written down.
        self._joined: dict[str, str] = {}

    # ------------------------------------------------------------------ following processes

    def load(self, records: Iterable[dict[str, Any]]) -> None:
        """Take the stories from the audit log. Their trees are not known any more."""
        for record in records:
            data = record.get("data")
            if record.get("kind") != RECORD_KIND or not isinstance(data, dict):
                continue
            try:
                story = Story.from_dict(data)
                number = int(story.id.rpartition("-")[2])
            except (KeyError, TypeError, ValueError):
                continue  # written by another version
            self.stories.pop(str(data.get("joined") or ""), None)
            self.stories[story.id] = story
            self._number = max(self._number, number)
            self._forget()

    def seed(self, running: Iterable[ProcessEntry]) -> None:
        """Take in the processes that run already."""
        for entry in sorted(running, key=lambda e: e.ref.started):
            if entry.pid not in self._processes:
                self._start(
                    entry.pid,
                    entry.ref.started,
                    entry.executable or entry.name,
                    entry.command_line or "",
                    entry.parent_pid,
                    "",
                )

    def _start(
        self,
        pid: int,
        started: datetime,
        executable: str,
        command_line: str,
        parent_pid: int | None,
        parent_executable: str,
    ) -> _Process:
        parent = self._processes.get(parent_pid) if parent_pid else None
        if parent is not None and (
            parent.started > started
            or (parent_executable and not _same(parent.executable, parent_executable))
        ):
            parent = None  # the number was used again
        starter = parent.executable if parent is not None else parent_executable
        if parent is not None and is_starter(parent.executable):
            parent = None
        process = _Process(
            pid, started, ntpath.basename(executable), executable, command_line, parent
        )
        if parent is None:
            process.starter = starter[:MAX_TEXT]
        self._processes.pop(pid, None)
        self._processes[pid] = process
        while len(self._processes) > MAX_PROCESSES:
            self._processes.popitem(last=False)
        self._touch(process, "programs", executable)
        return process

    # ------------------------------------------------------------------ events

    def observe(self, events: Iterable[Event]) -> None:
        """Note who did what. Call before the rules see the events."""
        for event in events:
            if event.event.action in _PLUGGED_IN:
                self._plugged_in(event)
            process = self._process_of(event)
            if process is None:
                continue
            self._events[event.id] = process
            while len(self._events) > MAX_EVENTS:
                self._events.popitem(last=False)
            action = event.event.action
            if action in _WRITTEN and event.file and event.file.path:
                self._touch(process, "files", event.file.path)
            elif action.startswith("registry.") and event.registry and event.registry.path:
                self._touch(process, "registry", event.registry.path)
            elif action == "network.connection" and event.destination:
                to = event.destination
                where = str(to.domain or to.ip or "")
                self._touch(process, "connections", f"{where}:{to.port}" if to.port else where)

    def _plugged_in(self, event: Event) -> None:
        words = _device_words(event)
        if any(known == words and event.timestamp - at <= NEAR for at, known in self._devices):
            return  # two sensors told of it
        self._devices.append((event.timestamp, words))
        for story in self.stories.values():
            soon = timedelta(0) <= event.timestamp - story.last_alert <= NEAR
            if soon and story.touched.add("devices", words):
                story.changed = True

    def _process_of(self, event: Event) -> _Process | None:
        info = event.process
        if info is None or not info.pid:
            return None
        if event.event.action == "process.created":
            known = self._processes.get(info.pid)
            if (
                known is not None
                and _same(known.executable, info.executable or "")
                and abs(known.started - event.timestamp) <= timedelta(seconds=2)
            ):
                return known  # two sensors told of the same start
            parent = info.parent
            return self._start(
                info.pid,
                event.timestamp,
                info.executable or info.name or "",
                info.command_line or "",
                parent.pid if parent else None,
                (parent.executable or "") if parent else "",
            )
        process = self._processes.get(info.pid)
        if process is None or (info.executable and not _same(process.executable, info.executable)):
            return self._start(
                info.pid, event.timestamp, info.executable or info.name or "", "", None, ""
            )
        return process

    def _touch(self, process: _Process, kind: str, what: str) -> None:
        if not process.touched.add(kind, what):
            return
        story = self._story_of(process)
        if story is not None and story.touched.add(kind, what):
            story.changed = True

    def _story_of(self, process: _Process) -> Story | None:
        root = process.root()
        return self.stories.get(self._trees.get((root.pid, root.started), ""))

    # ------------------------------------------------------------------ alerts

    def alert(self, alert: Alert, *, repeat: bool = False) -> Story | None:
        """Put an alert into its story. ``None`` for one that belongs to none: it names neither a
        process nor a file a story wrote. A ``repeat`` tells the story nothing new."""
        now = alert.last_seen
        process = self._alerted(alert)
        if process is None:
            story = self._writer(alert.entities.values(), now)
            if story is None:
                return None
        else:
            story = self._for_process(process, now)
        story.last_alert = max(story.last_alert, now)
        if repeat and any(a["rule"] == alert.detector_id for a in story.alerts):
            return story
        story.alert_count += 1
        if len(story.alerts) < MAX_ALERTS:
            story.alerts.append(
                {
                    "id": alert.id,
                    "rule": alert.detector_id,
                    "severity": alert.severity.value,
                    "title": alert.title[:MAX_TEXT],
                    "time": now.isoformat(),
                    "program": (process.executable if process else "")[:MAX_TEXT],
                }
            )
        if process is not None:
            story.last_process = process
        for at, words in self._devices:
            if story.began - NEAR <= at <= now:
                story.touched.add("devices", words)
        story.changed = True
        self.stories.move_to_end(story.id)
        return story

    def grown(self, now: datetime) -> list[Event]:
        """An event for each story that has become an attack, once."""
        found = []
        for story in self.stories.values():
            if story.raised or len(story.signs) < SIGNS_OF_ATTACK:
                continue
            story.raised = story.changed = True
            found.append(_grown_event(story, now))
        return found

    def _alerted(self, alert: Alert) -> _Process | None:
        for event in alert.event_ids:
            if event in self._events:
                return self._events[event]
        pid = alert.entities.get("process.pid", "")
        return self._processes.get(int(pid)) if pid.isdecimal() else None

    def who(self, alert: Alert) -> dict[str, str]:
        """The process an alert is about, also when its rule does not name one."""
        process = self._alerted(alert)
        if process is None:
            return {}
        return {
            "process.pid": str(process.pid),
            "process.executable": process.executable[:MAX_TEXT],
        }

    def _writer(self, texts: Iterable[str], now: datetime) -> Story | None:
        """The latest story that wrote a file named in ``texts``."""
        texts = list(texts)
        for story in reversed(self.stories.values()):
            if now - story.last_alert <= FILE_MEMORY and story.wrote(texts):
                return story
        return None

    def _for_process(self, process: _Process, now: datetime) -> Story:
        root = process.root()
        key = (root.pid, root.started)
        own = self.stories.get(self._trees.get(key, ""))
        if own is not None and now - own.last_alert > GAP:
            own = None
        line, step = [], process
        for _ in range(MAX_DEPTH):  # the alerted process and those that led to it
            line += [step.executable, step.command_line]
            if step.parent is None:
                break
            step = step.parent
        writer = self._writer(line, now)
        if own is None:
            own = writer or self._new(root, now)
        elif writer is not None and writer is not own:
            own = self._join(writer, own)
        self._trees[key] = own.id
        for other in self._processes.values():
            if other.root() is root:
                own.touched.update(other.touched)
        return own

    def _new(self, root: _Process, now: datetime) -> Story:
        self._number += 1
        story = Story(
            f"story-{self._number}",
            min(root.started, now),
            now,
            program=root.executable[:MAX_TEXT],
            starter=root.starter,
        )
        self.stories[story.id] = story
        self._forget()
        return story

    def _join(self, first: Story, second: Story) -> Story:
        """``first`` wrote what ``second`` runs: one story from now on, told from its start."""
        first.alerts = sorted(first.alerts + second.alerts, key=lambda a: a["time"])[:MAX_ALERTS]
        first.alert_count += second.alert_count
        first.last_alert = max(first.last_alert, second.last_alert)
        first.touched.update(second.touched)
        first.raised = first.raised or second.raised
        first.last_process = second.last_process or first.last_process
        self._joined[first.id] = second.id
        del self.stories[second.id]
        for key, story_id in self._trees.items():
            if story_id == second.id:
                self._trees[key] = first.id
        return first

    def _forget(self) -> None:
        while len(self.stories) > MAX_STORIES:
            gone, _story = self.stories.popitem(last=False)
            self._trees = {k: v for k, v in self._trees.items() if v != gone}

    # ------------------------------------------------------------------ the audit log

    def unsaved(self, now: datetime, *, wait: bool = True) -> list[dict[str, Any]]:
        """What to write to the audit log: at once after an alert (``wait=False``), and at most
        every :data:`SAVE_EVERY` while a story only goes on."""
        found = []
        for story in self.stories.values():
            if not story.changed:
                continue
            if wait and story.saved is not None and now - story.saved < SAVE_EVERY:
                continue
            story.changed, story.saved = False, now
            data = story.as_dict()
            joined = self._joined.pop(story.id, None)
            if joined is not None:
                data["joined"] = joined
            found.append(data)
        return found


def _device_words(event: Event) -> str:
    """What a device calls itself. It may lie about its name."""
    device, extra = event.device, event.extra
    kind = str((device.type if device else None) or extra.get("kind") or "device")
    name = str((device.name if device else None) or extra.get("name") or extra.get("model") or "")
    return f'{kind.replace("_", " ")} "{name}"' if name else kind.replace("_", " ")


def _grown_event(story: Story, now: datetime) -> Event:
    signs = ", ".join(story.signs)
    process = story.last_process
    named = {}
    if process is not None:
        named["process"] = {
            "pid": process.pid,
            "name": process.name or None,
            "executable": process.executable or None,
        }
    return Event.model_validate(
        {
            "timestamp": now,
            "log_source": LOG_SOURCE,
            "event": {"action": GROWN, "category": "process", "outcome": "success"},
            "raw": f"{now.isoformat()} {story.id}: {signs}",
            "extra": {
                "story": story.id,
                "signs": signs,
                "sign_rules": ", ".join(story.sign_rules),
                "program": story.program,
            },
            **named,
        }
    )


def _same(a: str, b: str) -> bool:
    """Whether two paths name the same program; one may be the name only."""
    a, b = a.casefold(), b.casefold()
    return a == b or not a or not b or ntpath.basename(a) == b or a == ntpath.basename(b)
