# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Notices when a program begins to wait for calls from the network (step 86b, ADR-0168).

A back door opens a port and waits. So do servers, games and tools for developers, so only programs
are told that nobody vouches for and that lie where any program may write, and those of Windows
that run what somebody else wrote (PRH-NET-004). A port only this PC can reach does not count. What
waited at the first look ever is the baseline; what is known is kept in the audit log.
"""

import ntpath
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, ClassVar

from prohori.endpoint.audit.fitting import parts
from prohori.endpoint.connections import Row, only_here
from prohori.endpoint.lookback.places import OPEN_PLACE
from prohori.endpoint.os.provenance import Signature
from prohori.endpoint.service.loadwatch import RUNNERS
from prohori.endpoint.service.looks import Looks
from prohori.schema import Event

RECORD_KIND = "listeners"
LOG_SOURCE = "prohori-network"
WAITS = "prohori.network.waits"
EVERY = timedelta(seconds=20)
FIRST_DELAY = timedelta(seconds=20)
MAX_KNOWN = 2000
#: Told of one look; the others are in the record.
MAX_EVENTS = 50
#: The same on Linux: shells, and programs that pass a connection on to one.
LINUX_RUNNERS = frozenset(
    {"sh", "bash", "dash", "zsh", "nc", "ncat", "netcat", "nc.openbsd", "socat"}
)


@dataclass
class ListenWatch(Looks[list[Row]]):
    signature: Callable[[str], Signature] = lambda _path: Signature.UNKNOWN
    every: timedelta = EVERY
    first_delay: timedelta = FIRST_DELAY

    what: ClassVar[str] = "the programs that wait for calls"
    thread_name: ClassVar[str] = "prohori-listeners"

    def __post_init__(self) -> None:
        super().__post_init__()
        #: Programs told or there from the start, lower case; ``None`` before the first look.
        self.known: dict[str, None] | None = None  # in the order they came

    def load(self, records: Iterable[dict[str, Any]]) -> None:
        """Replay the audit log."""
        for record in records:
            data = record.get("data")
            if record.get("kind") == RECORD_KIND and isinstance(data, dict):
                programs = dict.fromkeys(str(p) for p in data.get("programs") or [])
                self.known = {**(self.known or {}), **programs}

    def _failed(self, error: str) -> list[Row]:
        self.latest = {"error": error}
        return []

    def _finish(self, _trigger: str, reading: list[Row]) -> None:
        now = self.clock()
        self.last_look = now
        waiting = [r for r in reading if r.waits and r.program and not only_here(r.here)]
        if not waiting:
            return
        first, known = self.known is None, self.known or {}
        new: dict[str, Row] = {}
        for row in waiting:
            if row.program.casefold() not in known:
                new.setdefault(row.program.casefold(), row)
        # Only odd ones are remembered one by one; an update moves honest ones every week.
        odd = {key: row for key, row in new.items() if self._odd(row.program)}
        if first or odd:
            self.known = {**known, **dict.fromkeys(odd)}
            while len(self.known) > MAX_KNOWN:  # the oldest may be told a second time
                del self.known[next(iter(self.known))]
            names = sorted(odd)
            for part in parts(names):
                self.record({"programs": part, "baseline": first})
        self.latest = {"time": now.isoformat(), "waiting": len({r.program for r in waiting})}
        if odd and not first:
            self.feed([_event(row, now) for row in list(odd.values())[:MAX_EVENTS]])

    def _odd(self, program: str) -> bool:
        if ntpath.basename(program).lower() in RUNNERS | LINUX_RUNNERS:
            return True
        return bool(OPEN_PLACE.match(program)) and self.signature(program) is not Signature.VALID


def _event(row: Row, now: datetime) -> Event:
    return Event.model_validate(
        {
            "timestamp": now,
            "log_source": LOG_SOURCE,
            "event": {"action": WAITS, "category": "network", "outcome": "success"},
            "process": {
                "pid": row.pid,
                "name": ntpath.basename(row.program),
                "executable": row.program,
            },
            "extra": {"port": row.port},
            "raw": f"{WAITS} {row.pid} {row.port} {now.isoformat()}",
        }
    )
