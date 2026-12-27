# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Files and folders you named are watched for any change (step 88b, ADR-0173).

The policy names them (``watch``): a contract, the settings of a server, a folder of photos that
nobody changes any more. Every minute the service compares what is there with what was, by size
and time, and by content where these differ; a file that is only touched is not told. A path is
taken as it is when the policy names it first. What is known lies in the service's own folder, so
a change made while the PC was off is told at the next start.

Told is PRH-FILE-001, with the program that did it when Sysmon or Windows' auditing named one.
"""

import hashlib
import json
import os
import stat
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, ClassVar

from prohori.endpoint import moving
from prohori.endpoint.pathstyle import basename
from prohori.endpoint.plainly import blocks
from prohori.endpoint.service.looks import Looks
from prohori.schema import Event

ACTION = "prohori.file.watched"
EVERY = timedelta(minutes=1)
FIRST_DELAY = timedelta(seconds=15)
MAX_FILES = 2000
#: Of larger files only size and time are compared.
MAX_HASHED = 64 * 1024 * 1024
MAX_EVENTS = 10
#: How long it is remembered who wrote a watched file.
REMEMBERED = timedelta(minutes=5)

#: Path -> [size, time of the last change, SHA-256 or empty]
Known = dict[str, list[Any]]


@dataclass
class Seen:
    """One look: what is there below each named path."""

    files: dict[str, Known] = field(default_factory=dict)
    #: Named paths that could not be read, or hold too many files.
    not_read: dict[str, str] = field(default_factory=dict)


def look_at(paths: Iterable[str], before: dict[str, Known]) -> Seen:
    """What is there now; the content is read only where size or time differ from ``before``."""
    seen = Seen()
    for named in paths:
        old = before.get(named, {})
        try:
            seen.files[named] = _below(named, old)
        except OSError as error:
            seen.not_read[named] = (error.strerror or str(error))[:200]
    return seen


def _below(named: str, old: Known) -> Known:
    found: Known = {}
    top = os.lstat(named) if os.path.lexists(named) else None
    if top is None:
        parent = Path(named).parent
        if not parent.is_dir():  # its drive or folder is away: that says nothing about the file
            raise FileNotFoundError(2, "the folder it lies in cannot be found")
        return found
    waiting = [named] if stat.S_ISDIR(top.st_mode) else []
    if not waiting and stat.S_ISREG(top.st_mode):
        found[named] = _state(named, top, old)
    while waiting:
        folder = waiting.pop()
        with os.scandir(folder) as entries:
            for entry in entries:
                try:
                    info = os.lstat(entry.path)
                except FileNotFoundError:
                    continue  # gone meanwhile: one short-lived file must not end the whole look
                if entry.is_symlink() or getattr(info, "st_file_attributes", 0) & 0x400:
                    continue  # a link leads elsewhere
                if stat.S_ISDIR(info.st_mode):
                    waiting.append(entry.path)
                elif stat.S_ISREG(info.st_mode):
                    if len(found) >= MAX_FILES:
                        raise OSError(0, f"it holds more than {MAX_FILES} files")
                    found[entry.path] = _state(entry.path, info, old)
    return found


def _state(path: str, info: os.stat_result, old: Known) -> list[Any]:
    before = old.get(path)
    if before is not None and before[:2] == [info.st_size, info.st_mtime_ns]:
        return before
    digest = ""
    if info.st_size <= MAX_HASHED:
        try:
            hashed = hashlib.sha256()
            for block in blocks(path, MAX_HASHED):
                hashed.update(block)
            digest = hashed.hexdigest()
        except OSError:  # held by a program at this moment: compared at the next look
            return before if before is not None else [info.st_size, 0, ""]
    return [info.st_size, info.st_mtime_ns, digest]


@dataclass
class FileWatch(Looks[Seen]):
    paths: Callable[[], tuple[str, ...]] = tuple
    #: Where what is known is kept; ``None`` keeps it in memory only.
    store: Path | None = None
    every: timedelta = EVERY
    first_delay: timedelta = FIRST_DELAY

    what: ClassVar[str] = "the files you named"
    thread_name: ClassVar[str] = "prohori-files"

    def __post_init__(self) -> None:
        super().__post_init__()
        self.known: dict[str, Known] = {}
        self.not_read: dict[str, str] = {}
        self._writers: dict[str, tuple[datetime, str]] = {}
        self._told_blind: set[str] = set()
        if self.store is not None:
            try:
                data = json.loads(self.store.read_text(encoding="utf-8"))
                self.known = {str(k): dict(v) for k, v in data.items()}
            except (OSError, ValueError, AttributeError, TypeError):
                self.known = {}

    def observe(self, events: Iterable[Event]) -> None:
        """Remember who wrote or deleted a file below a named path (with the core's lock)."""
        named = [p.casefold() for p in self.paths()]
        if not named:
            return
        for event in events:
            path = ((event.file.path if event.file else None) or "").casefold()
            program = event.process.executable if event.process is not None else None
            writes = event.event.action in {"file.created", "file.deleted", "file.modified"}
            if program and writes and any(path.startswith(n) for n in named):
                self._writers[path] = (self.clock(), program)
                while len(self._writers) > MAX_FILES:
                    self._writers.pop(next(iter(self._writers)))

    def _failed(self, error: str) -> Seen:
        return Seen(not_read={"": error})

    def _finish(self, _trigger: str, reading: Seen) -> None:
        now = self.clock()
        self.last_look = now
        named = set(self.paths())
        changes: list[tuple[str, str]] = []
        moved = set(self.known) - named
        for path in moved:
            del self.known[path]
        for path, found in reading.files.items():
            before = self.known.get(path)
            if before != found:
                moved.add(path)
            if before is not None:
                changes += _changes(before, found)
            self.known[path] = found
        self.not_read = reading.not_read
        self.latest = {"time": now.isoformat(), "files": sum(map(len, self.known.values()))}
        if moved and self.store is not None:
            self._save(self.store)
        if changes:
            self.feed(
                [self._event(path, what, len(changes), now) for path, what in changes[:MAX_EVENTS]]
            )
        blind = [p for p in reading.not_read if p in named and p not in self._told_blind]
        self._told_blind = {p for p in reading.not_read if p in named}
        known = [p for p in blind if self.known.get(p)]
        if known:  # it could be read before: too many files, or its rights were changed
            self.feed([self._event(p, "not readable", len(known), now) for p in known[:MAX_EVENTS]])

    def _save(self, store: Path) -> None:
        temporary = store.with_name(store.name + ".tmp")
        try:
            store.parent.mkdir(parents=True, exist_ok=True)
            temporary.write_text(json.dumps(self.known), encoding="utf-8")
            moving.replace(temporary, store)
        except OSError as error:
            self.not_read[str(store)] = (error.strerror or str(error))[:200]

    def _event(self, path: str, what: str, count: int, now: datetime) -> Event:
        when, program = self._writers.get(path.casefold(), (None, ""))
        extra: dict[str, Any] = {"change": what, "changes": count}
        if when is not None and now - when <= REMEMBERED:
            extra["by"] = program
        return Event.model_validate(
            {
                "timestamp": now,
                "log_source": "prohori",
                "event": {"action": ACTION, "category": "file", "outcome": "success"},
                "file": {"path": path, "name": basename(path)},
                "extra": extra,
                "raw": f"{ACTION} {what} {path} {now.isoformat()}",
            }
        )

    def status(self) -> dict[str, Any]:
        return {**(self.latest or {}), "paths": list(self.paths()), "not_read": self.not_read}


def _changes(before: Known, now: Known) -> list[tuple[str, str]]:
    """What changed first, then what is gone, then what is new: only the first few are told, and new
    files must not hide a changed one."""
    found: list[tuple[str, str]] = []
    for path, state in now.items():
        old = before.get(path)
        if old is None or old == state or not old[1]:  # it could not be read when it came
            continue
        # The same content with another time is no change; without a content, any difference is.
        if not old[2] or not state[2] or old[2] != state[2] or old[0] != state[0]:
            found.append((path, "changed"))
    found += [(path, "gone") for path in before if path not in now]
    found += [(path, "new") for path in now if path not in before]
    return found
