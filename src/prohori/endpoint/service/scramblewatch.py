# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Notices that documents are replaced by unreadable files (step 83b, ADR-0161).

Deleting a dozen documents within a minute is nothing: people tidy up, photo programs replace
pictures, builds throw things away. Ransomware does it too, but what it leaves in the same folder
is **random**: an encrypted file has nearly 8 bits of chance in every byte and none of the marks
by which programs know their files. So when one program deleted :data:`SOME` documents, the newest
files of those folders are looked at, and only when most are random the program is told
(PRH-RANSOM-005).

On Linux the kernel also tells which program wrote over a document or renamed it to something that
is none (:mod:`prohori.endpoint.sensors.linux_files`); those count like deleted ones.

Only the first 64 KB of at most :data:`LOOKED_AT` files are read, on a thread of its own, and
nothing is kept of them. Compressed files are random as well, so files that begin like an archive,
picture, film, music or office file do not count.
"""

import math
import os
import stat
import threading
from collections import Counter, OrderedDict, deque
from collections.abc import Callable, Iterable
from contextlib import AbstractContextManager
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from prohori.endpoint.documents import DOCUMENTS, ending
from prohori.endpoint.pathstyle import basename
from prohori.endpoint.plainly import open_plain
from prohori.schema import Event

ACTION = "prohori.files.scrambled"
#: Documents one program deletes within :data:`WINDOW` before anybody looks.
SOME = 12
WINDOW = timedelta(minutes=1)
#: After a look at a program that found nothing, it is left alone for this long.
AGAIN = timedelta(seconds=20)
LOOKED_AT = 12
FOLDERS = 5
#: Files changed longer ago were not written by what is going on.
FRESH_SECONDS = 180.0
READ = 64 * 1024
SMALLEST = 512
#: So many random files, and this share of those looked at.
ENOUGH = 5
MOST = 0.6
MAX_PROCESSES = 200
#: How files begin whose content looks random although nobody encrypted them.
_KNOWN = (
    b"PK", b"\xff\xd8", b"\x89PNG", b"GIF8", b"%PDF", b"7z\xbc\xaf", b"Rar!", b"\x1f\x8b", b"BZh",
    b"\xfd7zXZ", b"ID3", b"\xff\xfb", b"\xff\xf3", b"RIFF", b"OggS", b"\x28\xb5\x2f\xfd",
    b"\xd0\xcf\x11\xe0", b"\x1aE\xdf\xa3", b"fLaC", b"MSCF", b"wOF2", b"II*\x00", b"MM\x00*",
    b"SQLite", b"BM", b"\x00\x00\x01\x00",
)  # fmt: skip


def entropy(data: bytes) -> float:
    """Bits of chance in a byte: 0 for one repeated byte, 8 for perfect chance."""
    if not data:
        return 0.0
    total = len(data)
    return -sum(n / total * math.log2(n / total) for n in Counter(data).values())


def is_random(data: bytes) -> bool:
    """Whether ``data`` is as random as encrypted data of this length, and no known kind of file."""
    if len(data) < SMALLEST or data.startswith(_KNOWN) or data[4:8] == b"ftyp":
        return False
    # A short sample cannot show all 256 bytes equally often, even if it is perfectly random.
    expected = 8 - 255 / (2 * len(data) * math.log(2))
    return entropy(data) >= expected - 0.2


@dataclass
class _Seen:
    deletes: deque[tuple[datetime, str]] = field(default_factory=lambda: deque(maxlen=500))
    looked: datetime | None = None
    told: bool = False
    process: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Look:
    """What the newest files of some folders are like."""

    seen: int = 0
    random: int = 0
    example: str = ""

    @property
    def scrambled(self) -> bool:
        return self.random >= ENOUGH and self.random >= self.seen * MOST


def look_at(folders: Iterable[str], now: float) -> Look:
    """The newest files in ``folders``, without following links."""
    fresh: list[tuple[float, str]] = []
    for folder in folders:
        try:
            with os.scandir(folder) as entries:
                for entry in entries:
                    try:
                        info = os.lstat(entry.path)
                    except FileNotFoundError:
                        continue  # renamed meanwhile, which is just what is looked for
                    linked = getattr(info, "st_file_attributes", 0) & 0x400  # a link or online only
                    new = now - info.st_mtime <= FRESH_SECONDS
                    if stat.S_ISREG(info.st_mode) and not linked and new:
                        fresh.append((info.st_mtime, entry.path))
        except OSError:
            continue
    seen, chance, example = 0, 0, ""
    for _when, path in sorted(fresh, reverse=True)[:LOOKED_AT]:
        try:
            with os.fdopen(open_plain(path), "rb") as file:
                data = file.read(READ)
        except OSError:
            continue
        if len(data) < SMALLEST:
            continue
        seen += 1
        if is_random(data):
            chance += 1
            example = path
    return Look(seen, chance, example)


class ScrambleWatch:
    def __init__(
        self,
        feed: Callable[[list[Event]], None],
        lock: AbstractContextManager[Any],
        clock: Callable[[], datetime],
        look: Callable[[Iterable[str], float], Look] = look_at,
    ) -> None:
        self._feed = feed
        self._lock = lock
        self._clock = clock
        self._look = look
        self._programs: OrderedDict[int, _Seen] = OrderedDict()
        self._thread: threading.Thread | None = None
        self.looks = 0

    def observe(self, events: Iterable[Event]) -> None:
        """Count deleted documents by program (called with the core's lock held)."""
        for event in events:
            if event.process is None or event.file is None or not _lost(event):
                continue
            path, pid = event.file.path or "", event.process.pid
            if pid is None or ending(basename(path)) not in DOCUMENTS:
                continue
            seen = self._programs.setdefault(pid, _Seen())
            self._programs.move_to_end(pid)
            while len(self._programs) > MAX_PROCESSES:
                self._programs.popitem(last=False)
            started = {k: v for k, v in event.process.model_dump(mode="json").items() if v}
            if started.get("executable") != seen.process.get("executable"):
                seen = self._programs[pid] = _Seen()  # the number belongs to another one now
            seen.process = started
            folder = path[: -len(basename(path))].rstrip("\\/")
            seen.deletes.append((event.timestamp, folder))
            self._judge(pid, seen, event.timestamp)

    def _judge(self, pid: int, seen: _Seen, now: datetime) -> None:
        recent = [folder for when, folder in seen.deletes if now - when <= WINDOW]
        waiting = seen.looked is not None and now - seen.looked < AGAIN
        if len(recent) < SOME or waiting or seen.told:
            return
        if self._thread is not None and self._thread.is_alive():
            return
        seen.looked = now
        folders = list(dict.fromkeys(reversed(recent)))[:FOLDERS]
        self._thread = threading.Thread(
            target=self._run, args=(pid, folders, len(recent)), name="prohori-scramble", daemon=True
        )
        self._thread.start()

    def _run(self, pid: int, folders: list[str], deleted: int) -> None:
        now = self._clock()
        found = self._look(folders, now.timestamp())
        self.looks += 1
        if not found.scrambled:
            return
        with self._lock:
            seen = self._programs.get(pid)
            if seen is None or seen.told:
                return
            seen.told = True
            self._feed([_event(seen.process, found, deleted, self._clock())])

    def wait(self, timeout: float | None = None) -> None:
        if self._thread is not None:
            self._thread.join(timeout)


def _lost(event: Event) -> bool:
    """Whether what a document held may be gone: deleted, written over, or renamed to something that
    is none. The last two are told on Linux only; Windows' journal names no program."""
    action = event.event.action
    if action == "file.renamed":
        return ending(str(event.extra.get("new_name") or "")) not in DOCUMENTS
    return action in {"file.deleted", "file.modified"}


def _event(process: dict[str, Any], found: Look, deleted: int, now: datetime) -> Event:
    return Event.model_validate(
        {
            "timestamp": now,
            "log_source": "prohori",
            "event": {"action": ACTION, "category": "file", "outcome": "success"},
            "process": process,
            "file": {"path": found.example, "name": basename(found.example)},
            "extra": {"deleted": deleted, "looked_at": found.seen, "random": found.random},
            "raw": f"{ACTION} {process.get('pid')} {found.random} of {found.seen}",
        }
    )
