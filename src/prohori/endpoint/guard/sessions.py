# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""What an agent session did, in plain words (step 54a, ``prohori agents session ID``).

A session is put together from what the guard already keeps: the session log (every command and
change, :mod:`~prohori.endpoint.guard.sessionlog`), the snapshots and staged deletes that carry
the session's id, and, when a folder of it is given, the service's signed audit log. Nothing here
looks at the files themselves, so the story does not change when they do.

It says only what is known. A call the guard asked about counts as done when something shows that
it ran: the hook after the call, or the staged delete. Without either it is listed as asked, with
the answer not recorded.
"""

import re
from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import asdict, dataclass, field, replace
from datetime import UTC, datetime, tzinfo
from typing import Any

from prohori.endpoint.guard.sessionlog import Row
from prohori.endpoint.guard.snapshot import Snapshot
from prohori.endpoint.guard.staging import Staging

SHELL_TOOLS = frozenset({"Bash", "PowerShell", "Cmd"})
AGENT_NAMES = {
    "claude-code": "Claude Code",
    "cursor": "Cursor",
    "gemini": "Gemini CLI",
    "codex": "Codex CLI",
    "cline": "Cline",
}
#: An audit record and a session-log row of one call are written within this many seconds.
SAME_CALL_SECONDS = 10.0
#: More files than this are summed up per folder.
MAX_FILES_LISTED = 20
MAX_WHAT = 200

#: How a call ended. ``ALLOWED``: no objection, and no hook runs after the call to say more.
RAN, FAILED, STARTED, STAGED = "ran", "failed", "started", "staged"
REFUSED, ASKED, ALLOWED, UNFINISHED = "refused", "asked", "allowed", "not finished"
ROLLED_BACK = "rolled back"
_DONE = frozenset({RAN, FAILED, STARTED, STAGED, ALLOWED})


class SessionError(Exception):
    """No session, or more than one, goes by the id given."""


@dataclass(frozen=True)
class Step:
    """One thing that happened in a session, linked to the records that show it."""

    at: float
    tool: str
    what: str
    outcome: str
    reason: str = ""
    checks: tuple[str, ...] = ()
    hosts: tuple[str, ...] = ()
    items: tuple[Mapping[str, Any], ...] = ()
    left: Mapping[str, str] = field(default_factory=dict)
    not_kept: int = 0
    unknown: int = 0
    snapshot: str | None = None
    staging: str | None = None
    #: The number of its record in the audit log, when that was read.
    audit: int | None = None

    @property
    def is_command(self) -> bool:
        return self.tool in SHELL_TOOLS

    @property
    def done(self) -> bool:
        return self.outcome in _DONE


@dataclass(frozen=True)
class FileChange:
    path: str
    #: ``created``, ``changed``, ``deleted``, ``created and deleted``, ``deleted (staged)``, or
    #: ``touched`` (a command named it, and what it left is not known).
    change: str
    added: int | None = None
    removed: int | None = None


@dataclass(frozen=True)
class Session:
    id: str
    agent: str
    project: str
    steps: tuple[Step, ...]
    #: Whether the audit log was read too.
    audited: bool = False

    @property
    def start(self) -> float:
        return self.steps[0].at

    @property
    def end(self) -> float:
        return self.steps[-1].at

    @property
    def one_session(self) -> bool:
        """Whether the id is one the agent gave; a stand-in collects unrelated work."""
        return not (self.id in ("unknown", "shell", "exec") or self.id.endswith(":unknown"))

    def files(self) -> list[FileChange]:
        """Every file the session is known to have changed, by path."""
        found: dict[str, _Track] = {}
        for step in self.steps:
            if step.outcome == ROLLED_BACK or not step.done:
                continue
            for item in step.items:
                if item.get("kind") == "file":
                    path = str(item.get("target", ""))
                    found.setdefault(path, _Track()).add(item, step)
        changes = [t.change(path) for path, t in found.items()]
        return sorted((c for c in changes if c), key=lambda c: c.path.lower())

    def hosts(self) -> dict[str, int]:
        """Each host the session's calls that were not refused named, with how many did."""
        return dict(Counter(h for s in self.steps if s.done for h in s.hosts))

    def count(self, *outcomes: str) -> int:
        return sum(s.outcome in outcomes for s in self.steps)

    def commands(self) -> int:
        return sum(s.is_command and s.done for s in self.steps)


class _Track:
    """One path's changes through a session."""

    def __init__(self) -> None:
        self.first: str | None = None
        self.left: str | None = None
        self.changed = self.staged = False
        self.counted = True
        self.added = self.removed = 0

    def add(self, item: Mapping[str, Any], step: Step) -> None:
        left = step.left.get(str(item.get("target")))
        if self.first is None:
            self.first = str(item.get("type") or "?")
        if left == "unchanged":
            return
        self.changed = True
        self.staged = step.outcome == STAGED
        self.left = left
        if item.get("diff_sha256"):
            self.added += int(item.get("added") or 0)
            self.removed += int(item.get("removed") or 0)
            self.left = left or "changed"
        else:
            self.counted = False

    def change(self, path: str) -> FileChange | None:
        if not self.changed:
            return None
        if self.staged:
            return FileChange(path, "deleted (staged)")
        if self.left == "missing":
            return FileChange(path, "created and deleted" if self.first == "missing" else "deleted")
        word = "touched" if self.left is None else "changed"
        if self.first == "missing" and self.left is not None:
            word = "created"
        if not self.counted:
            return FileChange(path, word)
        return FileChange(path, word, self.added, self.removed)


# ---------------------------------------------------------------- putting sessions together


def build(
    rows: Iterable[Row],
    snapshots: Iterable[Snapshot] = (),
    stagings: Iterable[Staging] = (),
    audit: Iterable[Mapping[str, Any]] | None = None,
) -> list[Session]:
    """Every session found, the one active last first."""
    grouped: dict[str, _Parts] = {}

    def parts(session: str) -> _Parts:
        return grouped.setdefault(session or "unknown", _Parts())

    for row in rows:
        parts(row.session).rows.append(row)
    for snapshot in snapshots:
        parts(snapshot.session).snapshots.append(snapshot)
    for staging in stagings:
        parts(staging.session).stagings.append(staging)
    for item in audit or ():
        data = item.get("data")
        if item.get("kind") == "agent" and isinstance(data, Mapping):
            parts(str(data.get("session", ""))).audit.append(item)
    sessions = [p.session(name, audited=audit is not None) for name, p in grouped.items()]
    return sorted((s for s in sessions if s.steps), key=lambda s: s.end, reverse=True)


@dataclass
class _Parts:
    rows: list[Row] = field(default_factory=list)
    snapshots: list[Snapshot] = field(default_factory=list)
    stagings: list[Staging] = field(default_factory=list)
    audit: list[Mapping[str, Any]] = field(default_factory=list)

    def session(self, name: str, *, audited: bool) -> Session:
        # Which kinds of calls have a hook that runs after them: only there does silence mean
        # that a call did not finish.
        followed = {r.data.get("tool") in SHELL_TOOLS for r in self.rows if r.result}
        stagings = sorted(self.stagings, key=lambda s: s.created)
        audit = list(self.audit)
        steps = []
        for row in sorted(self.rows, key=lambda r: r.at):
            staging = _staging_of(row, stagings)
            step = _step(row, staging, (row.data.get("tool") in SHELL_TOOLS) in followed)
            steps.append(replace(step, audit=_take_audit(row, audit)))
        known: set[str | None] = {s.snapshot for s in steps}
        for item in audit:  # calls the session log does not have
            step = _audit_step(item)
            steps.append(step)
            known.add(step.snapshot)
        steps += [_snapshot_step(s) for s in self.snapshots if s.id not in known]
        steps += [_staging_step(s) for s in stagings]
        steps.sort(key=lambda s: s.at)
        datas = [r.data for r in self.rows] + [i["data"] for i in self.audit]
        agent = next((str(d["agent"]) for d in datas if d.get("agent")), "")
        if not agent and name.split(":")[0] in AGENT_NAMES:
            agent = name.split(":")[0]
        project = next((str(d["project"]) for d in datas if d.get("project")), "")
        if not project:
            folders = [str(d.get("cwd", "")) for d in datas]
            folders += [s.cwd for s in self.snapshots] + [s.cwd for s in self.stagings]
            project = next((f for f in folders if f), "")
        return Session(name, agent, project, tuple(steps), audited)


def _seconds(text: str) -> float:
    try:
        moment = datetime.fromisoformat(text)
    except ValueError:
        return 0.0
    return (moment if moment.tzinfo else moment.replace(tzinfo=UTC)).timestamp()


def _staging_of(row: Row, stagings: list[Staging]) -> Staging | None:
    """The staging a rewritten delete made (taken out of ``stagings``): the first after it."""
    if not row.data.get("staged") or row.data.get("verdict") != "ask":
        return None
    until = row.ended if row.ended is not None else float("inf")
    for index, staging in enumerate(stagings):
        # Stagings are dated when they start; allow for clocks read a moment apart.
        if row.at - 1 <= _seconds(staging.created) <= until + 1:
            return stagings.pop(index)
    return None


def _take_audit(row: Row, audit: list[Mapping[str, Any]]) -> int | None:
    """The number of the audit record of the same call, which is taken out of ``audit``."""
    for index, item in enumerate(audit):
        data = item["data"]
        same = all(
            data.get(k) == row.data.get(k)
            for k in ("tool", "verdict", "snapshot", "command_sha256", "checks")
        )
        if same and abs(_seconds(str(item.get("time", ""))) - row.at) <= SAME_CALL_SECONDS:
            audit.pop(index)
            return int(item["seq"])
    return None


def _outcome(row: Row, staging: Staging | None, followed: bool) -> str:
    verdict = row.data.get("verdict")
    if verdict == "deny":
        return REFUSED
    if staging is not None:
        return STAGED
    if row.result in (RAN, FAILED, STARTED):
        return row.result
    if verdict == "ask":
        return ASKED
    return UNFINISHED if followed else ALLOWED


def _step(row: Row, staging: Staging | None, followed: bool) -> Step:
    data = row.data
    step = _from_data(row.at, data, _outcome(row, staging, followed))
    step = replace(step, reason=str(data.get("reason") or ""), left=row.left)
    return step if staging is None else replace(step, **_staged_fields(staging))


def _from_data(at: float, data: Mapping[str, Any], outcome: str) -> Step:
    items = tuple(i for i in data.get("items") or () if isinstance(i, Mapping))
    tool = str(data.get("tool", ""))
    what = str(data.get("command") or "")
    if not what:
        targets = [str(i.get("target", "")) for i in items]
        what = ", ".join(targets or [str(h) for h in data.get("hosts") or ()])
    return Step(
        at=at,
        tool=tool,
        what=what,
        outcome=outcome,
        checks=tuple(str(c) for c in data.get("checks") or ()),
        hosts=tuple(str(h) for h in data.get("hosts") or ()),
        items=items,
        not_kept=int(data.get("not_kept") or 0),
        unknown=int(data.get("unknown") or 0),
        snapshot=data.get("snapshot"),
    )


def _audit_step(item: Mapping[str, Any]) -> Step:
    data = item["data"]
    outcome = {"deny": REFUSED, "ask": ASKED}.get(str(data.get("verdict")), ALLOWED)
    step = _from_data(_seconds(str(item.get("time", ""))), data, outcome)
    return replace(step, audit=int(item["seq"]))


def _snapshot_step(snapshot: Snapshot) -> Step:
    """A snapshot with no logged call: taken before a rollback, by ``prohori guard exec``, or by
    a version of Prohori without the session log."""
    rollback = snapshot.origin == "rollback"
    items = tuple(
        {"kind": i.kind, "target": i.target, "type": i.data.get("type"), **_diff(i.data)}
        for i in snapshot.items
    )
    what = snapshot.summary
    if rollback:
        what = what.removeprefix("before rollback of ")
    elif snapshot.tool not in SHELL_TOOLS:
        what = ", ".join(i.target for i in snapshot.items)
    return Step(
        at=_seconds(snapshot.created),
        tool=snapshot.tool,
        what=what,
        outcome=ROLLED_BACK if rollback else ALLOWED,
        items=items,
        not_kept=len(snapshot.not_kept),
        unknown=len(snapshot.unknown),
        snapshot=snapshot.id,
    )


def _diff(data: Mapping[str, Any]) -> dict[str, Any]:
    return {k: data.get(k) for k in ("diff_sha256", "added", "removed")}


def _staged_fields(staging: Staging) -> dict[str, Any]:
    moved = [i for i in staging.items if i.state not in ("failed", "pending")]
    items = tuple({"kind": "file", "target": i.original, "type": i.kind} for i in moved)
    return {"outcome": STAGED, "staging": staging.id, "items": items}


def _staging_step(staging: Staging) -> Step:
    """A staged delete with no logged call (the agent ran ``prohori guard rm`` itself)."""
    step = Step(_seconds(staging.created), "prohori guard rm", "", STAGED)
    step = replace(step, **_staged_fields(staging))
    return replace(step, what=", ".join(str(i["target"]) for i in step.items))


def find(sessions: Iterable[Session], wanted: str) -> Session:
    """The session with this id, or whose id (with or without the agent before it) starts so."""
    found = list(sessions)
    exact = [s for s in found if s.id == wanted]
    if exact:
        return exact[0]
    close = [s for s in found if wanted and wanted in (s.id[: len(wanted)], _bare(s.id, wanted))]
    if len(close) == 1:
        return close[0]
    if not close:
        raise SessionError(f"no session {wanted!r} (prohori agents sessions lists them)")
    names = ", ".join(s.id for s in close[:5])
    raise SessionError(f"{len(close)} sessions start with {wanted!r}: {names}")


def _bare(session: str, wanted: str) -> str:
    return session.partition(":")[2][: len(wanted)]


# ---------------------------------------------------------------- in words


def _many(count: int, one: str, more: str = "") -> str:
    return f"{count} {one if count == 1 else more or one + 's'}"


def folder_name(path: str) -> str:
    """The last part of a Windows or POSIX path."""
    return next((p for p in reversed(re.split(r"[\\/]", path)) if p), path)


def clock(at: float, zone: tzinfo | None, style: str = "%H:%M") -> str:
    """A time in ``zone`` (``None``: this PC's)."""
    return datetime.fromtimestamp(at, UTC).astimezone(zone).strftime(style)


def headline(session: Session, zone: tzinfo | None = None) -> str:
    """The session in one sentence."""
    agent = AGENT_NAMES.get(session.agent, session.agent or "An AI agent")
    start = clock(session.start, zone, "%Y-%m-%d %H:%M")
    same_day = start[:10] == clock(session.end, zone, "%Y-%m-%d")
    end = clock(session.end, zone, "%H:%M" if same_day else "%Y-%m-%d %H:%M")
    did = [
        f"changed {_many(len(session.files()), 'file')}",
        f"ran {_many(session.commands(), 'command')}",
    ]
    for count, words in (
        (session.count(REFUSED), "{} refused"),
        (session.count(ASKED), "{} asked about (answer not recorded)"),
        (session.count(UNFINISHED), "{} not seen to finish"),
        (session.count(STAGED), "{} staged"),
        (session.count(ROLLED_BACK), "{} by you"),
    ):
        if count:
            what = {"{} staged": "delete", "{} by you": "rollback"}.get(words)
            did.append(words.format(_many(count, what) if what else count))
    where = f"project {folder_name(session.project)}" if session.project else "project not known"
    return f"{agent}, {start}-{end}, {where}: {', '.join(did)}"


def file_lines(session: Session, *, every: bool = False) -> list[str]:
    """The files changed, relative to the project; more than :data:`MAX_FILES_LISTED` are summed
    up per folder unless ``every``."""
    changes = session.files()
    if every or len(changes) <= MAX_FILES_LISTED:
        return [_file_line(c, session.project) for c in changes]
    folders: dict[str, Counter[str]] = {}
    for change in changes:
        shown = _relative(change.path, session.project)
        folder = re.sub(r"[^\\/]*$", "", shown) or "(project folder)"
        folders.setdefault(folder, Counter())[change.change] += 1
    ordered = sorted(folders.items(), key=lambda f: (-f[1].total(), f[0].lower()))
    lines = [
        f"{folder}: {_many(kinds.total(), 'file')} "
        f"({', '.join(f'{n} {word}' for word, n in sorted(kinds.items()))})"
        for folder, kinds in ordered[:MAX_FILES_LISTED]
    ]
    if len(ordered) > MAX_FILES_LISTED:
        lines.append(f"and {_many(len(ordered) - MAX_FILES_LISTED, 'more folder')}")
    return lines


def _file_line(change: FileChange, project: str) -> str:
    counts = "" if change.added is None else f", +{change.added} -{change.removed} lines"
    return f"{_relative(change.path, project)}: {change.change}{counts}"


def _relative(path: str, project: str) -> str:
    folder = project.rstrip("\\/")
    windows = re.match(r"^[A-Za-z]:", folder) is not None
    same = path[: len(folder)] == folder or (
        windows and path[: len(folder)].lower() == folder.lower()
    )
    inside = folder and same and path[len(folder) : len(folder) + 1] in ("\\", "/")
    return path[len(folder) + 1 :] if inside else path


def step_line(step: Step, project: str) -> str:
    """What one step did, without its time."""
    text = step.what if step.is_command else _relative(step.what, project)
    text = " ".join(text.split())  # one line, however the command was written
    text = text if len(text) <= MAX_WHAT else text[: MAX_WHAT - 3] + "..."
    if step.outcome == ROLLED_BACK:
        return f"you rolled back snapshot {text}"
    return text if step.is_command else f"{step.tool} {text}".rstrip()


def step_notes(step: Step) -> list[str]:
    """The lines under a step: why the guard objected, and the records behind the step."""
    notes = []
    if step.reason or step.checks:
        checks = f" [{', '.join(step.checks)}]" if step.checks else ""
        notes.append(f"why: {step.reason or 'see the checks'}{checks}")
    if step.outcome == ASKED:
        notes.append("you were asked; the answer is not recorded")
    if step.hosts:
        notes.append(f"network: {', '.join(step.hosts)}")
    if step.staging:
        notes.append(f"bring it back: prohori guard restore {step.staging}")
    elif step.snapshot and (step.done or step.outcome == ROLLED_BACK):
        undo = "undo that rollback" if step.outcome == ROLLED_BACK else "put it back"
        notes.append(f"{undo}: prohori guard rollback {step.snapshot}")
    if step.done and (step.not_kept or step.unknown):
        missing = _many(step.not_kept + step.unknown, "thing")
        notes.append(f"{missing} it changed could not be copied first")
    if step.audit is not None:
        notes.append(f"audit record {step.audit}")
    return notes


def as_dict(session: Session, *, steps: bool = True) -> dict[str, Any]:
    """The session for ``-f json``; times are UTC."""

    def when(at: float) -> str:
        return datetime.fromtimestamp(at, UTC).isoformat()

    data: dict[str, Any] = {
        "id": session.id,
        "agent": session.agent,
        "project": session.project,
        "start": when(session.start),
        "end": when(session.end),
        "summary": headline(session, UTC),
        "files_changed": len(session.files()),
        "commands": session.commands(),
        "refused": session.count(REFUSED),
        "asked": session.count(ASKED),
        "not_finished": session.count(UNFINISHED),
        "staged": session.count(STAGED),
        "rollbacks": session.count(ROLLED_BACK),
    }
    if steps:
        data["files"] = [asdict(c) for c in session.files()]
        data["hosts"] = session.hosts()
        data["steps"] = [
            {
                "time": when(s.at),
                "tool": s.tool,
                "what": s.what,
                "outcome": s.outcome,
                "reason": s.reason,
                "checks": list(s.checks),
                "hosts": list(s.hosts),
                "snapshot": s.snapshot,
                "staging": s.staging,
                "audit": s.audit,
            }
            for s in session.steps
        ]
    return data
