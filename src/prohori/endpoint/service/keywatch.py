# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Tells when a program nobody vouches for follows the keyboard (step 85c, ADR-0166).

Many honest programs do: for shortcuts, for games, for people who cannot see the screen. So only
those are told (PRH-SPY-007) that have no trusted signature and lie where any program may write, and
those that run what somebody else wrote, such as PowerShell or Python. Each program is told once
until the service starts again or ten minutes went by.
"""

import ntpath
from collections import OrderedDict
from collections.abc import Callable, Iterable
from datetime import datetime, timedelta

from prohori.endpoint.keys import WORDS, KeySource, KeyUse, Way
from prohori.endpoint.os import ProcessEntry
from prohori.endpoint.os.provenance import Signature
from prohori.endpoint.programs import made_as
from prohori.endpoint.service.loadwatch import LANGUAGES, RUNNERS
from prohori.endpoint.service.trust import installed
from prohori.schema import Event

ACTION = "prohori.keyboard.followed"
AGAIN = timedelta(minutes=10)
MAX_TOLD = 500


class KeyWatch:
    def __init__(
        self,
        source: KeySource,
        process: Callable[[int], ProcessEntry | None],
        signature: Callable[[str], Signature],
        clock: Callable[[], datetime],
    ) -> None:
        self.source = source
        self._process = process
        self.signature = signature
        self._clock = clock
        self._told: OrderedDict[tuple[str, Way], datetime] = OrderedDict()

    def poll(self) -> list[Event]:
        """Called about once a second."""
        return list(self._judged(dict.fromkeys(self.source.take())))

    def _judged(self, uses: Iterable[KeyUse]) -> Iterable[Event]:
        for use in uses:
            entry = self._process(use.pid)
            program = entry.executable if entry is not None else None
            if entry is None or not program or not self._new(program, use.way):
                continue
            if self._vouched(program):
                continue
            yield _event(entry, use.way, self._clock())

    def _vouched(self, program: str) -> bool:
        names = {ntpath.basename(p).lower() for p in (program, *made_as(program))}  # renamed, too
        if any(name in RUNNERS or name in LANGUAGES for name in names):
            return False
        return installed(program) or self.signature(program) is Signature.VALID

    def _new(self, program: str, way: Way) -> bool:
        now, key = self._clock(), (program.casefold(), way)
        last = self._told.get(key)
        if last is not None and now - last < AGAIN:
            return False
        self._told[key] = now
        self._told.move_to_end(key)
        while len(self._told) > MAX_TOLD:
            self._told.popitem(last=False)
        return True


def _event(entry: ProcessEntry, way: Way, now: datetime) -> Event:
    return Event.model_validate(
        {
            "timestamp": now,
            "log_source": "prohori",
            "event": {"action": ACTION, "category": "process", "outcome": "success"},
            "process": {"pid": entry.pid, "name": entry.name, "executable": entry.executable},
            "extra": {"way": WORDS[way]},
            "raw": f"{ACTION} {entry.pid} {way.value} {now.isoformat()}",
        }
    )
