# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The service's own look at the AI agent's files (step 49d, ADR-0081).

The guard's hook (step 49c) checks the agent's instruction, memory and settings files from
inside the user's session. A script that strips the hook from the only settings file holding it
also stops the hook from saying so. The service checks those files too, from outside the
session.

- **Whose files.** The installing user's profile (the SID the installer stored, mapped to its
  folder through the ``ProfileList`` key), as :func:`watched` lists them: the ``.claude`` folder
  (instructions, settings, each project's memory, agents, commands, skills), and the project
  folders the guard has seen, if they are inside the profile.
- **Read-only, and never through a link.** Nothing is written into the profile. A folder or
  file that is a link, a junction or another reparse point is not entered or read, nor is a file
  with more than one name (a hard link); after opening, the handle's real path must still be
  inside the profile (:func:`read_within`). The service runs as SYSTEM: a link must not let it
  read another user's files.
- **When.** A few minutes after each start, then every :data:`EVERY`, and on request
  (``agent_files_run``). Reading takes milliseconds and holds no lock.
- **The baseline is the service's own**, kept in its audit log (``agent_files`` records), never
  the guard's record in the profile, which the agent could write. A record is written on the
  first look and then only when a file was added, changed or removed (hashes, sizes and what
  was found, never the text).
- **Alerts** (PRH-WIN-011), each once, as the file changes:

  - a settings file that held Prohori's hook no longer does, or is gone;
  - a settings file is no longer valid JSON;
  - an instruction or memory file carries signs of hidden instructions it did not carry before
    (on the first look: any signs).

  Other changes (memory grows all the time) are recorded, not alerted.
"""

# Paths stay strings, as the guard's paths do.
# ruff: noqa: PTH110, PTH112, PTH115, PTH117, PTH118, PTH119, PTH206

import ctypes.wintypes
import hashlib
import json
import os
import stat
import threading
from collections.abc import Callable, Iterable
from contextlib import AbstractContextManager
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from prohori.endpoint.content.injection import Sign
from prohori.endpoint.guard import agentfiles
from prohori.schema import Event

RECORD_KIND = "agent_files"
LOG_SOURCE = "prohori-agent-files"
TAMPERED = "prohori.agent_file.tampered"
#: How long after a start the first look waits.
FIRST_DELAY = timedelta(minutes=3)
#: How often it looks while the service runs.
EVERY = timedelta(minutes=30)
#: The shortest time between a finished look and one started on request.
REQUEST_GAP = timedelta(seconds=30)
#: At most this many project folders, files and folder levels are looked at.
MAX_PROJECTS = 50
MAX_FILES = 2000
MAX_DEPTH = 6
_REPARSE = 0x400  # FILE_ATTRIBUTE_REPARSE_POINT


class RefusedError(Exception):
    """A path the service does not follow: a link, a reparse point, or one leading out."""


class BusyError(Exception):
    """A look is going on, or one finished a moment ago."""


@dataclass(frozen=True)
class Profile:
    """A user's profile folder, and the user's SID (``None`` in tests)."""

    home: str
    sid: str | None = None


# ---------------------------------------------------------------- reading safely


def _linked(info: os.stat_result) -> bool:
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0) & _REPARSE)


def _inside(path: str, root: str) -> bool:
    path, root = os.path.normcase(path), os.path.normcase(root)
    return path == root or path.startswith(root.rstrip("\\/") + os.sep)


def _final_path(fd: int, path: str) -> str:
    """Where an open file really is (Windows: the handle's final path)."""
    try:
        import msvcrt  # Windows only

        handle = msvcrt.get_osfhandle(fd)  # type: ignore[attr-defined,unused-ignore]
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined,unused-ignore]
    except (ImportError, AttributeError, OSError):
        proc = f"/proc/self/fd/{fd}"
        return os.readlink(proc) if os.path.exists(proc) else os.path.realpath(path)
    get = kernel32.GetFinalPathNameByHandleW
    types = ctypes.wintypes
    get.argtypes = [types.HANDLE, types.LPWSTR, types.DWORD, types.DWORD]
    get.restype = types.DWORD
    buffer = ctypes.create_unicode_buffer(32768)
    length = get(handle, buffer, len(buffer), 0)
    if not length or length >= len(buffer):
        raise RefusedError(path)
    final = buffer.value
    if final.startswith("\\\\?\\UNC\\"):
        return "\\\\" + final[8:]
    return final.removeprefix("\\\\?\\")


def read_within(path: str, root: str) -> bytes | None:
    """A plain file's bytes (up to :data:`agentfiles.MAX_BYTES`), ``None`` if it is missing.

    ``root`` is the real path of the folder the file must be in. Raises :class:`RefusedError` for a
    link or reparse point, a file with more than one name, or one whose open handle is not
    inside ``root`` (a folder on the way was swapped for a junction).
    """
    try:
        info = os.lstat(path)
    except OSError:
        return None
    if _linked(info) or not stat.S_ISREG(info.st_mode):
        raise RefusedError(path)
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOINHERIT", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return None
    try:
        opened = os.fstat(fd)
        if opened.st_nlink > 1 or not stat.S_ISREG(opened.st_mode):
            raise RefusedError(path)
        if not _inside(_final_path(fd, path), root):
            raise RefusedError(path)
        chunks, size = [], 0
        while size < agentfiles.MAX_BYTES:
            chunk = os.read(fd, agentfiles.MAX_BYTES - size)
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


@dataclass
class _Walk:
    files: list[tuple[str, str]] = field(default_factory=list)
    refused: list[str] = field(default_factory=list)
    seen: set[str] = field(default_factory=set)

    def add(self, path: str) -> None:
        kind = agentfiles.kind_of(path)
        key = os.path.normcase(path)
        if kind in {None, "mcp"} or key in self.seen or len(self.files) >= MAX_FILES:
            return
        try:
            info = os.lstat(path)
        except OSError:
            return
        if _linked(info):
            self.refused.append(path)
        elif stat.S_ISREG(info.st_mode):
            self.seen.add(key)
            self.files.append((path, kind))

    def folder(self, top: str, depth: int = MAX_DEPTH) -> None:
        """Every agent file under ``top``, entering no link or reparse point."""
        try:
            info = os.lstat(top)
        except OSError:
            return
        if _linked(info):
            self.refused.append(top)
            return
        if not stat.S_ISDIR(info.st_mode):
            return
        try:
            entries = sorted(os.scandir(top), key=lambda e: e.name)
        except OSError:
            return
        for entry in entries:
            if len(self.files) >= MAX_FILES:
                return
            try:
                entry_info = entry.stat(follow_symlinks=False)
            except OSError:
                continue
            if _linked(entry_info):
                if agentfiles.kind_of(entry.path) or stat.S_ISDIR(entry_info.st_mode):
                    self.refused.append(entry.path)
            elif stat.S_ISDIR(entry_info.st_mode):
                if depth > 1:
                    self.folder(entry.path, depth - 1)
            else:
                self.add(entry.path)


def watched(home: str, projects: Iterable[str]) -> tuple[list[tuple[str, str]], list[str]]:
    """The agent files in a profile and its projects, as ``(path, kind)``, and the paths not
    followed (links and reparse points)."""
    walk = _Walk()
    claude = os.path.join(home, ".claude")
    try:
        linked = _linked(os.lstat(claude))
    except OSError:
        linked = False  # no .claude folder: its files are simply missing
    if linked:
        return [], [claude]
    for name in ("CLAUDE.md", "settings.json", "settings.local.json"):
        walk.add(os.path.join(claude, name))
    for sub in ("agents", "commands", "skills"):
        walk.folder(os.path.join(claude, sub))
    memory_roots = os.path.join(claude, "projects")
    try:
        names = sorted(e.name for e in os.scandir(memory_roots))
    except OSError:
        names = []
    for name in names[:500]:  # each project's memory folder, not its transcripts
        project = os.path.join(memory_roots, name)
        try:
            if _linked(os.lstat(project)):
                walk.refused.append(project)
                continue
        except OSError:
            continue
        walk.folder(os.path.join(project, "memory"))
    for project in projects:
        for name in agentfiles.PROJECT_FILES:
            walk.add(os.path.join(project, name))
        for sub in (".claude", ".cursor"):
            walk.folder(os.path.join(project, sub), depth=3)
    return walk.files, walk.refused


def guard_projects(home: str, root: str) -> list[str]:
    """The project folders the guard has seen (from its record in the profile), if they are
    folders inside the profile that are not links; at most :data:`MAX_PROJECTS`."""
    record = os.path.join(home, ".prohori", "guard", "integrity", "integrity.json")
    try:
        data = read_within(record, root)
        raw = json.loads(data or b"{}")
    except (RefusedError, ValueError):
        return []
    listed = raw.get("projects") if isinstance(raw, dict) else None
    chosen: list[str] = []
    for item in listed if isinstance(listed, list) else []:
        if len(chosen) >= MAX_PROJECTS:
            break
        if not isinstance(item, str) or not os.path.isabs(item):
            continue
        folder = os.path.normpath(item)
        if not _inside(folder, home) or os.path.normcase(folder) == os.path.normcase(home):
            continue
        if _plain_folders(home, folder):
            chosen.append(folder)
    return chosen


def _plain_folders(home: str, folder: str) -> bool:
    """Whether every folder from ``home`` down to ``folder`` is a plain folder."""
    rest = os.path.relpath(folder, home)
    current = home
    for part in rest.split(os.sep):
        if part in {"", ".", ".."}:
            return False
        current = os.path.join(current, part)
        try:
            info = os.lstat(current)
        except OSError:
            return False
        if _linked(info) or not stat.S_ISDIR(info.st_mode):
            return False
    return True


# ---------------------------------------------------------------- what a file holds


def _sign_key(sign: Sign) -> str:
    return f"{sign.kind}:{hashlib.sha256(sign.detail.encode()).hexdigest()[:12]}"


@dataclass(frozen=True)
class Seen:
    """One agent file as the service read it (no text from it)."""

    kind: str
    sha256: str
    size: int
    hook: bool = False
    broken: bool = False
    signs: tuple[str, ...] = ()
    #: Where the signs are, for people: ``kind`` at ``line``.
    where: tuple[tuple[str, int], ...] = ()

    def as_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "sha256": self.sha256,
            "size": self.size,
            "hook": self.hook,
            "broken": self.broken,
            "signs": list(self.signs),
            "where": [{"kind": k, "line": n} for k, n in self.where],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Seen":
        where = data.get("where") or []
        return cls(
            str(data["kind"]),
            str(data["sha256"]),
            int(data.get("size", 0)),
            bool(data.get("hook")),
            bool(data.get("broken")),
            tuple(str(s) for s in data.get("signs") or []),
            tuple((str(w["kind"]), int(w["line"])) for w in where if isinstance(w, dict)),
        )


def seen(kind: str, data: bytes) -> Seen:
    """What the service records about a file's content."""
    found = agentfiles.problems(kind, data)
    hook = False
    if kind == "wiring" and not found.broken:
        try:
            hook = agentfiles.has_hook(json.loads(data.decode("utf-8", errors="replace") or "{}"))
        except ValueError:
            hook = False
    return Seen(
        kind,
        hashlib.sha256(data).hexdigest(),
        len(data),
        hook=hook,
        broken=bool(found.broken),
        signs=tuple(sorted({_sign_key(s) for s in found.signs})),
        where=tuple((s.kind, s.line) for s in found.signs[:10]),
    )


@dataclass
class Reading:
    """One look at a profile."""

    files: dict[str, Seen]
    refused: list[str]
    error: str | None = None


def read_profile(profile: Profile) -> Reading:
    """Look at a profile's agent files (read-only)."""
    home = os.path.normpath(profile.home)
    if not os.path.isdir(home):
        return Reading({}, [], f"no profile folder at {profile.home}")
    root = os.path.realpath(home)  # what an open file's real path must be inside
    projects = guard_projects(home, root)
    files, refused = watched(home, projects)
    found: dict[str, Seen] = {}
    for path, kind in files:
        try:
            data = read_within(path, root)
        except RefusedError:
            refused.append(path)
            continue
        if data is not None:
            found[path] = seen(kind, data)
    return Reading(found, sorted(set(refused)))


# ---------------------------------------------------------------- comparing


def why_alert(before: Seen | None, after: Seen | None) -> str | None:
    """Why a change to one file is alerted, or ``None``."""
    if after is None:
        return "settings file with Prohori's hook removed" if before and before.hook else None
    if after.kind == "wiring":
        if before is not None and before.hook and not after.hook:
            return "Prohori's hook removed from settings" if not after.broken else "settings broken"
        if after.broken and (before is None or not before.broken):
            return "settings no longer valid JSON"
        return None
    new = set(after.signs) - set(before.signs if before is not None else ())
    return "signs of hidden instructions" if new else None


def tampered_event(path: str, why: str, after: Seen | None, at: datetime) -> Event:
    """The event a change is alerted from (PRH-WIN-011)."""
    kinds = sorted({k for k, _ in after.where}) if after is not None else []
    return Event.model_validate(
        {
            "timestamp": at,
            "log_source": LOG_SOURCE,
            "event": {"action": TAMPERED, "category": "file", "outcome": "success"},
            "raw": f"{at.isoformat()} agent file {path}: {why}"[:4000],
            "file": {"path": path[:1000], "name": os.path.basename(path)[:200]},
            "extra": {
                "path": path[:400],
                "why": why,
                "file_kind": after.kind if after is not None else "wiring",
                "signs": ",".join(kinds)[:200],
            },
        }
    )


# ---------------------------------------------------------------- the runs


@dataclass
class AgentWatch:
    """The looks of one service run."""

    look: Callable[[], Reading]
    record: Callable[[dict[str, Any]], str]
    feed: Callable[[list[Event]], None]
    lock: AbstractContextManager[Any]
    clock: Callable[[], datetime]
    every: timedelta = EVERY
    first_delay: timedelta = FIRST_DELAY
    request_gap: timedelta = REQUEST_GAP

    def __post_init__(self) -> None:
        self.started = self.clock()
        #: The files as last recorded; ``None`` until a look was ever recorded.
        self.known: dict[str, Seen] | None = None
        self.refused: list[str] = []
        self.latest: dict[str, Any] | None = None
        self.last_look: datetime | None = None
        self.looked_since_start = False
        self.stopping = False
        self._running: str | None = None
        self._finished: datetime | None = None
        self._thread: threading.Thread | None = None
        self._guard = threading.Lock()

    def load(self, records: Iterable[dict[str, Any]]) -> None:
        """Replay the audit log: the files as the last records left them."""
        for record in records:
            data = record.get("data")
            if record.get("kind") != RECORD_KIND or not isinstance(data, dict):
                continue
            known = {} if data.get("baseline") else dict(self.known or {})
            for change in data.get("changes") or []:
                try:
                    path = str(change["path"])
                    after = change.get("after")
                    if isinstance(after, dict):
                        known[path] = Seen.from_dict(after)
                    else:
                        known.pop(path, None)
                except (KeyError, TypeError, ValueError):
                    continue
            if "error" not in data:
                self.known = known

    @property
    def running(self) -> str | None:
        return self._running

    def due(self, now: datetime) -> str | None:
        if self._running is not None or self.stopping:
            return None
        if not self.looked_since_start:
            return "start" if now - self.started >= self.first_delay else None
        if self.last_look is not None and now - self.last_look >= self.every:
            return "every"
        return None

    def tick(self, now: datetime) -> None:
        trigger = self.due(now)
        if trigger is not None:
            self.start(trigger)

    def request(self) -> dict[str, Any]:
        if self._running is not None:
            msg = "a look at the agent files is running; ask again when it has finished"
            raise BusyError(msg)
        if self._finished is not None and self.clock() - self._finished < self.request_gap:
            seconds = int(self.request_gap.total_seconds())
            msg = f"the agent files were looked at less than {seconds} s ago; that look is shown"
            raise BusyError(msg)
        self.start("request")
        return {"running": "request"}

    def start(self, trigger: str) -> None:
        with self._guard:
            if self._running is not None or self.stopping:
                return
            self._running = trigger
            self.looked_since_start = True
            self._thread = threading.Thread(
                target=self.run, args=(trigger,), name="prohori-agent-files", daemon=True
            )
            self._thread.start()

    def run(self, trigger: str) -> None:
        """Read (no lock), then compare, record and alert (under the core's lock)."""
        self._running = trigger
        self.looked_since_start = True
        try:
            try:
                reading = self.look()
            except Exception as failure:  # a failed read is recorded, never a failed service
                reading = Reading({}, [], f"{type(failure).__name__}: {str(failure)[:200]}")
            with self.lock:
                if not self.stopping:
                    self._finish(trigger, reading)
        finally:
            self._running = None
            self._finished = self.clock()

    def _finish(self, trigger: str, reading: Reading) -> None:
        at = self.clock()
        if reading.error is not None:
            self.record({"trigger": trigger, "error": reading.error})
            self.last_look = at
            self.latest = {"time": at.isoformat(), "trigger": trigger, "error": reading.error}
            return
        baseline = self.known is None
        known = self.known or {}
        changes, alerted, events = [], [], []
        for path in sorted(set(known) | set(reading.files)):
            before, after = known.get(path), reading.files.get(path)
            if before == after:
                continue
            change = "added" if before is None else "gone" if after is None else "changed"
            why = why_alert(before, after)
            changes.append(
                {"path": path, "change": change, "after": after.as_dict() if after else None}
            )
            if why is not None:
                alerted.append({"path": path, "why": why})
                events.append(tampered_event(path, why, after, at))
        refused_new = sorted(set(reading.refused) - set(self.refused))
        time = at.isoformat()
        if baseline or changes or refused_new:
            data: dict[str, Any] = {
                "trigger": trigger,
                "files": len(reading.files),
                "changes": changes,
                "alerted": alerted,
                "refused": reading.refused[:50],
            }
            if baseline:
                data["baseline"] = True
            time = self.record(data)
        self.known = dict(reading.files)
        self.refused = list(reading.refused)
        self.last_look = at
        self.latest = {
            "time": time,
            "trigger": trigger,
            "files": [{"path": p, **s.as_dict()} for p, s in sorted(reading.files.items())],
            "changes": [{"path": c["path"], "change": c["change"]} for c in changes],
            "alerted": alerted,
            "refused": reading.refused,
        }
        if events:
            self.feed(events)

    def stop(self) -> None:
        """No look records anything from now on (call under the core's lock)."""
        self.stopping = True

    def wait(self, timeout: float | None = None) -> None:
        thread = self._thread
        if thread is not None:
            thread.join(timeout)

    def status(self) -> dict[str, Any]:
        latest = self.latest or {}
        files = latest.get("files")
        return {
            "running": self._running,
            "last_look": self.last_look.isoformat() if self.last_look else None,
            "files": len(files) if isinstance(files, list) else None,
            "with_problems": _with_problems(files) if isinstance(files, list) else None,
            "error": latest.get("error"),
        }


def _with_problems(files: list[dict[str, Any]]) -> int:
    return sum(1 for f in files if f.get("signs") or f.get("broken"))
