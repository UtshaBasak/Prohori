# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Notices that documents get a strange ending in great numbers (step 85b, ADR-0165).

Much ransomware writes over a document in place and then renames it. Nothing is deleted, so neither
the count of deletions nor :mod:`.scramblewatch` sees it, and a decoy may be the last file it comes
to. The drive's own journal tells of every rename (:mod:`prohori.endpoint.journal`).

When :data:`SOME` documents got an ending that belongs to no document within a minute, the newest
files of their folders are looked at, as after many deletions. Only when most are random this is
told (PRH-RANSOM-007). The journal does not say which program it was, so the alert cannot freeze
one; it names the program that wrote most to the disk meanwhile as a hint.
"""

import threading
from collections import deque
from collections.abc import Callable, Iterable, Mapping
from contextlib import AbstractContextManager
from datetime import datetime, timedelta
from pathlib import PureWindowsPath
from typing import Any

from prohori.endpoint.documents import DOCUMENTS
from prohori.endpoint.journal import Journal, Rename
from prohori.endpoint.pathstyle import basename
from prohori.endpoint.service.scramblewatch import FOLDERS, Look, look_at
from prohori.schema import Event

ACTION = "prohori.files.renamed"
SOME = 12
WINDOW = timedelta(minutes=1)
AGAIN = timedelta(seconds=20)
#: One alert for one raid.
QUIET = timedelta(minutes=30)
#: How long it is measured who writes.
MEASURED_SECONDS = 1.0
#: The hint is only given when one program wrote this share of everything.
MOST = 0.5


def strange(rename: Rename) -> bool:
    """Whether a document got an ending that belongs to no document."""
    old, new = _ending(rename.old), _ending(rename.new)
    return old in DOCUMENTS and new != old and new not in DOCUMENTS


def _ending(name: str) -> str:
    return PureWindowsPath(name).suffix[1:].casefold()


class RenameWatch:
    def __init__(
        self,
        journal: Journal,
        feed: Callable[[list[Event]], None],
        lock: AbstractContextManager[Any],
        clock: Callable[[], datetime],
        written: Callable[[], Mapping[str, int]] = dict,
        look: Callable[[Iterable[str], float], Look] = look_at,
    ) -> None:
        self.journal = journal
        self._feed = feed
        self._lock = lock
        self._clock = clock
        #: Bytes written so far, by program.
        self._written = written
        self._look = look
        self._pause = threading.Event()
        self._recent: deque[tuple[datetime, int, str]] = deque(maxlen=2000)
        self._looked: datetime | None = None
        self._told: datetime | None = None
        self._thread: threading.Thread | None = None
        #: Why nothing is read, empty while it works.
        self.problem = ""
        self.stopping = False

    def tick(self, now: datetime) -> None:
        """Called about once a second, with the core's lock held."""
        try:
            renames = self.journal.renames()
            self.problem = ""
        except OSError as error:
            self.problem = (error.strerror or str(error))[:200]
            return
        self._recent.extend((now, r.folder, r.new) for r in renames if strange(r))
        while self._recent and now - self._recent[0][0] > WINDOW:
            self._recent.popleft()
        if len(self._recent) < SOME or self.stopping:
            return
        if self._looked is not None and now - self._looked < AGAIN:
            return
        if self._told is not None and now - self._told < QUIET:
            return
        if self._thread is not None and self._thread.is_alive():
            return
        self._looked = now
        folders = list(dict.fromkeys(folder for _when, folder, _new in reversed(self._recent)))
        endings = [_ending(new) for _when, _folder, new in self._recent]
        self._thread = threading.Thread(
            target=self._run,
            args=(folders[:FOLDERS], len(self._recent), max(set(endings), key=endings.count)),
            name="prohori-renames",
            daemon=True,
        )
        self._thread.start()

    def _run(self, folders: list[int], renamed: int, ending: str) -> None:
        before = self._written()
        paths = [path for folder in folders if (path := self.journal.path_of(folder))]
        found = self._look(paths, self._clock().timestamp())
        if not found.scrambled:
            return
        self._pause.wait(MEASURED_SECONDS)
        writer = busiest(before, self._written())
        with self._lock:
            if self.stopping:
                return
            self._told = self._clock()
            self._feed([_event(found, renamed, ending, writer, self._told)])

    def stop(self) -> None:
        self.stopping = True
        self._pause.set()

    def wait(self, timeout: float | None = None) -> None:
        if self._thread is not None:
            self._thread.join(timeout)


def busiest(before: Mapping[str, int], after: Mapping[str, int]) -> str:
    """The program that wrote most of everything written in between, if one did."""
    wrote = {name: count - before.get(name, 0) for name, count in after.items()}
    wrote = {name: count for name, count in wrote.items() if count > 0}
    if not wrote:
        return ""
    name = max(wrote, key=lambda key: wrote[key])
    return name if wrote[name] >= MOST * sum(wrote.values()) else ""


def _event(found: Look, renamed: int, ending: str, writer: str, now: datetime) -> Event:
    return Event.model_validate(
        {
            "timestamp": now,
            "log_source": "prohori",
            "event": {"action": ACTION, "category": "file", "outcome": "success"},
            "file": {"path": found.example, "name": basename(found.example)},
            "extra": {
                "renamed": renamed,
                "new_ending": ending[:40],
                "looked_at": found.seen,
                "random": found.random,
                **({"busiest_writer": writer} if writer else {}),
            },
            "raw": f"{ACTION} {renamed} .{ending[:40]} {found.random} of {found.seen}",
        }
    )
