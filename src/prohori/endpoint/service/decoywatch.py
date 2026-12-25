# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Tells the rules which file events are about a decoy (step 83a, ADR-0160).

Which files are decoys is looked up on the disk every few minutes, by their names and content. An
event about one gets ``extra.decoy``: ``changed`` when it was written, renamed or deleted, ``read``
when false passwords or keys were opened. That a decoy among documents was only read is no sign:
backups and searches read everything.
"""

import re
import threading
from collections.abc import Callable, Mapping
from datetime import datetime, timedelta
from pathlib import Path

from prohori.endpoint import decoys
from prohori.endpoint.decoys import MARKER, Kind
from prohori.endpoint.pathstyle import basename
from prohori.schema import Event

EVERY = timedelta(minutes=5)
#: Rights of Security event 4663: write, append, delete, and reading the data.
_CHANGES = 0x2 | 0x4 | 0x10000
_READS = 0x1
#: What a decoy is called for the moment in which the user's own command takes it away.
_DRAFT = re.compile(r"\.[0-9a-f]{12}\.tmp")
#: Not on another computer, where the service would sign in as this PC.
_ON_THIS_PC = re.compile(r"[A-Za-z]:\\|/(?!/)")
_CHANGED = frozenset({"file.created", "file.modified", "file.deleted", "file.renamed"})


def _mask(event: Event) -> int:
    try:
        return int(str(event.extra.get("access_mask") or "0"), 0)
    except ValueError:
        return 0


def what_happened(event: Event, kind: Kind) -> str | None:
    """``changed``, ``read`` or ``None`` for an event about a decoy."""
    action = event.event.action
    if action == "file.renamed" and _DRAFT.fullmatch(str(event.extra.get("new_name") or "")):
        return None  # `prohori decoys remove`; whatever encrypts writes or deletes as well
    if action in _CHANGED:
        return "changed"
    if action != "file.accessed":
        return None
    mask = _mask(event)
    if mask & _CHANGES:
        return "changed"
    return "read" if mask & _READS and kind is Kind.LURE else None


class DecoyWatch:
    def __init__(
        self,
        find: Callable[[], Mapping[str, Kind]],
        clock: Callable[[], datetime],
        own_pids: frozenset[int] = frozenset(),
        disturbed: Callable[[Path], bool] = decoys.disturbed,
    ) -> None:
        self._disturbed = disturbed
        self._find = find
        self._clock = clock
        self._own = own_pids
        self._last: datetime | None = None
        self._thread: threading.Thread | None = None
        self.known: dict[str, Kind] = {}

    def tick(self, now: datetime) -> None:
        """Look again when it is time, on a thread: a folder may lie on a sleeping disk."""
        if self._last is not None and now - self._last < EVERY:
            return
        if self._thread is not None and self._thread.is_alive():
            return
        self._last = now
        self._thread = threading.Thread(target=self.look, name="prohori-decoys", daemon=True)
        self._thread.start()

    def soon(self) -> None:
        """Look at the next tick: the user just placed or removed some."""
        self._last = None

    def look(self) -> None:
        try:
            found = dict(self._find())
        except OSError:
            return  # what was known stays
        # A decoy that is gone was deleted a moment ago, and its event may still be on the way.
        self.known = {**found, **{p: k for p, k in self.known.items() if p not in found}}
        while len(self.known) > MAX_KNOWN:
            self.known.pop(next(iter(self.known)))

    def feed(self, events: list[Event]) -> list[Event]:
        return [self._tagged(event) for event in events]

    def _tagged(self, event: Event) -> Event:
        path = event.file.path if event.file is not None else None
        kind = self.known.get(path.casefold()) if path else None
        if kind is None and path and MARKER in basename(path):
            return self._named_like_one(event, path)
        if kind is None:
            return event
        if event.process is not None and event.process.pid in self._own:
            return event
        happened = what_happened(event, kind)
        if happened is None:
            return event
        return event.model_copy(update={"extra": {**event.extra, "decoy": happened}})

    def _named_like_one(self, event: Event, path: str) -> Event:
        """A file with a decoy's name in a folder nobody told of: it counts when it was one."""
        happened = what_happened(event, Kind.DECOY)
        if happened is None or _DRAFT.fullmatch(basename(path)):
            told = "unknown"
        else:
            told = (
                happened if _ON_THIS_PC.match(path) and self._disturbed(Path(path)) else "unknown"
            )
        return event.model_copy(update={"extra": {**event.extra, "decoy": told}})

    def status(self) -> dict[str, int]:
        kinds = list(self.known.values())
        return {kind.value: kinds.count(kind) for kind in Kind}


MAX_KNOWN = 200
