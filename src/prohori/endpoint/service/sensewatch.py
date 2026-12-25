# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The service tells when a program uses the camera or microphone (step 70, ADR-0132).

Every :data:`EVERY` it reads Windows' notes (:mod:`prohori.endpoint.senses`). Each new use of a
device by a program that nobody vouches for, in a folder where any program may put files, is
``prohori.sense.used`` with ``extra.trusted: false`` (PRH-SPY-003). The first use of a device by any
other program that was never seen with it is told once (``true``, PRH-SPY-004).

The first look is a baseline. What is known is kept in the audit log.
"""

import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, ClassVar

from prohori.endpoint.audit.fitting import parts
from prohori.endpoint.lookback.places import OPEN_PLACE
from prohori.endpoint.os import ProcessEntry
from prohori.endpoint.os.provenance import Signature
from prohori.endpoint.senses import Use
from prohori.endpoint.service.looks import Looks
from prohori.schema import Event

RECORD_KIND = "senses"
LOG_SOURCE = "prohori-senses"
USED = "prohori.sense.used"
EVERY = timedelta(seconds=5)
FIRST_DELAY = timedelta(seconds=20)
MAX_KNOWN = 2000
_NUMBER = re.compile(r"\d+")
_NOBODY = frozenset({Signature.NONE, Signature.BROKEN, Signature.UNTRUSTED})


def _key(use: Use) -> str:
    """Device and program. Numbers do not count: many programs get a new folder, named after the
    version, with each update, and would be new every time."""
    program = _NUMBER.sub("*", use.program[:400])
    return f"{use.sense.value}|{program}".casefold()


@dataclass
class SenseWatch(Looks[list[Use]]):
    signature: Callable[[str], Signature] = lambda _path: Signature.UNKNOWN
    processes: Callable[[], list[ProcessEntry]] = list
    every: timedelta = EVERY
    first_delay: timedelta = FIRST_DELAY

    what: ClassVar[str] = "who uses the camera and microphone"
    thread_name: ClassVar[str] = "prohori-senses"

    def __post_init__(self) -> None:
        super().__post_init__()
        #: Device and program -> when its last known use began; ``None`` before the first look.
        self.known: dict[str, str] | None = None

    def load(self, records: Iterable[dict[str, Any]]) -> None:
        """Replay the audit log."""
        for record in records:
            data = record.get("data")
            if record.get("kind") == RECORD_KIND and isinstance(data, dict):
                self.known = self.known or {}
                for key, began in (data.get("uses") or {}).items():
                    self.known[str(key)] = str(began)

    def _failed(self, error: str) -> list[Use]:
        self.latest = {"error": error}
        return []

    def _finish(self, _trigger: str, reading: list[Use]) -> None:
        now = self.clock()
        self.last_look = now
        baseline = self.known is None
        known = self.known if self.known is not None else {}
        news: dict[str, str] = {}
        events: list[Event] = []
        for use in reading:
            key = _key(use)
            began = use.began.isoformat()
            if known.get(key, "") >= began:  # also another version's older note
                continue
            first = key not in known
            known[key] = began
            trusted = self._trusted(use)
            if first or not trusted:  # an ordinary program's daily calls are not written down
                news[key] = began
            if not baseline and (first or not trusted):
                events.append(self._event(use, trusted, now))
        while len(known) > MAX_KNOWN:
            known.pop(next(iter(known)))
        if baseline and not reading and self.latest and "error" in self.latest:
            return  # nothing could be read: the next look is the baseline
        self.known = known
        self.latest = {"time": now.isoformat(), "using": sum(1 for u in reading if not u.ended)}
        if news or baseline:
            for part in parts(list(news.items())):
                self.record({"uses": dict(part)})
        if events:
            self.feed(events)

    def _trusted(self, use: Use) -> bool:
        if not use.desktop or not OPEN_PLACE.match(use.program):
            return True
        return self.signature(use.program) not in _NOBODY

    def _event(self, use: Use, trusted: bool, now: datetime) -> Event:
        process: dict[str, Any] = {}
        if use.desktop:
            process = {"executable": use.program, "name": use.program.rsplit("\\", 1)[-1]}
            same = [
                p
                for p in self.processes()
                if (p.executable or "").casefold() == use.program.casefold()
                and p.ref.started <= now
            ]
            if same:  # of several, the one that has run longest is the program itself
                process["pid"] = min(same, key=lambda p: p.ref.started).pid
        device = use.sense.value
        return Event.model_validate(
            {
                "timestamp": now,
                "log_source": LOG_SOURCE,
                "event": {"action": USED, "category": "process", "outcome": "success"},
                **({"process": process} if process else {}),
                "raw": f"{use.began.isoformat()} {use.program} used the {device}",
                "extra": {
                    "device": device,
                    "program": use.program[:400],
                    "began": use.began.isoformat(),
                    "trusted": "true" if trusted else "false",
                },
            }
        )

    def status(self) -> dict[str, Any]:
        return dict(self.latest or {})
