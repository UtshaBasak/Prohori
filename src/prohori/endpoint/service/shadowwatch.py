# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Notices that Windows' shadow copies vanished, whoever removed them and how (step 83b, ADR-0161).

PRH-RANSOM-001 knows the usual commands for it. There are others: a program can ask Windows
itself, or shrink the room for the copies until none fits. So the service remembers which copies
there were. When all of them are gone and no new one took their place, that is told
(PRH-RANSOM-006). Windows throws the oldest away when room is short, one after the other; that is
not.
"""

import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any, ClassVar

from prohori.endpoint.service.looks import Looks
from prohori.schema import Event

RECORD_KIND = "shadows"
ACTION = "prohori.shadows.gone"
EVERY = timedelta(minutes=15)
FIRST_DELAY = timedelta(minutes=2)
MAX_COPIES = 512
_ID = re.compile(r"\{[0-9A-Fa-f-]{36}\}")


def ids_in(text: str) -> list[str]:
    """The ids of the copies in what Windows answered."""
    return sorted({found.upper() for found in _ID.findall(text)})[:MAX_COPIES]


@dataclass
class ShadowWatch(Looks[list[str] | None]):
    """``look`` gives the ids of the copies, or ``None`` when Windows could not be asked."""

    every: timedelta = field(default=EVERY)
    first_delay: timedelta = field(default=FIRST_DELAY)
    what: ClassVar[str] = "Windows' shadow copies"
    thread_name: ClassVar[str] = "prohori-shadows"

    def __post_init__(self) -> None:
        super().__post_init__()
        self.known: list[str] | None = None

    def load(self, records: Iterable[dict[str, Any]]) -> None:
        for record in records:
            data = record.get("data")
            if record.get("kind") != RECORD_KIND or not isinstance(data, dict):
                continue
            if isinstance(copies := data.get("copies"), list):
                self.known = [str(c) for c in copies]

    def _failed(self, error: str) -> list[str] | None:
        return None

    def _finish(self, trigger: str, reading: list[str] | None) -> None:
        self.last_look = self.clock()
        if reading is None or reading == self.known:
            return
        before, self.known = self.known or [], reading
        self.record({"trigger": trigger, "copies": reading})
        if before and not reading:
            now = self.last_look
            self.feed(
                [
                    Event.model_validate(
                        {
                            "timestamp": now,
                            "log_source": "prohori",
                            "event": {"action": ACTION, "category": "file", "outcome": "success"},
                            "extra": {"copies_before": len(before)},
                            "raw": f"{ACTION} {len(before)} at {now.isoformat()}",
                        }
                    )
                ]
            )

    def status(self) -> dict[str, Any]:
        return {"copies": len(self.known) if self.known is not None else None}


Reader = Callable[[], list[str] | None]
