# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Programs that report to somebody at regular times (step 67, ADR-0128).

Malware that waits for orders asks its controller again and again, and a program is much more
regular than a person. Honest programs do that too (updates, chat, sync), and nearly all of them are
signed. So only programs are looked at that nobody vouches for, in a folder where any program may
put files, and what they connect to is watched for a rhythm.

Pure bookkeeping over ``network.connection`` events: for each program and address the last
:data:`KEPT` times. With :data:`NEEDED` connections whose distances vary little, the event is
followed by one ``prohori.beacon.found``, once for each program and address.
"""

import itertools
import statistics
from collections import OrderedDict, deque
from collections.abc import Callable, Iterable
from datetime import datetime
from typing import Any

from prohori.endpoint.lookback.places import OPEN_PLACE
from prohori.endpoint.os.provenance import Signature, stamp
from prohori.schema import Event

LOG_SOURCE = "prohori-beacons"
FOUND = "prohori.beacon.found"
KEPT = 12
NEEDED = 9
#: Seconds between two connections: shorter is a busy program, longer takes days to tell.
SHORTEST, LONGEST = 5.0, 4 * 3600.0
#: How much the distances may vary: their spread, as a share of the middle one.
MAX_SPREAD = 0.25
#: Connections closer together than this belong to one visit.
SAME_VISIT = 2.0
MAX_PAIRS = 5000
_NOBODY = frozenset({Signature.NONE, Signature.BROKEN, Signature.UNTRUSTED})


def rhythm(times: Iterable[datetime]) -> float | None:
    """The seconds between regular visits, or ``None`` when there is no rhythm."""
    visits: list[datetime] = []
    for time in times:
        if not visits or (time - visits[-1]).total_seconds() >= SAME_VISIT:
            visits.append(time)
    if len(visits) < NEEDED:
        return None
    gaps = [(b - a).total_seconds() for a, b in itertools.pairwise(visits)]
    middle = statistics.median(gaps)
    if not SHORTEST <= middle <= LONGEST:
        return None
    # The median of the distances from the median: one long pause (the PC slept) does not hide it.
    spread = statistics.median(abs(g - middle) for g in gaps)
    outside = sum(1 for g in gaps if abs(g - middle) > middle * 0.5)
    return middle if spread <= middle * MAX_SPREAD and outside <= len(gaps) // 5 else None


class Beacons:
    def __init__(self, signature: Callable[[str], Signature], plain: Callable[[str], bool]) -> None:
        self.signature = signature
        #: Whether a path leads through no link.
        self.plain = plain
        self._times: OrderedDict[tuple[str, str], deque[datetime]] = OrderedDict()
        self._told: OrderedDict[tuple[str, str], None] = OrderedDict()
        self._vouched: OrderedDict[tuple[str, tuple[int, int] | None], bool] = OrderedDict()

    def feed(self, events: Iterable[Event]) -> list[Event]:
        """``events``, with what was found after the connection that completed it."""
        out: list[Event] = []
        for event in events:
            out.append(event)
            found = self._look(event)
            if found is not None:
                out.append(found)
        return out

    def _look(self, event: Event) -> Event | None:
        process, target = event.process, event.destination
        if event.event.action != "network.connection" or process is None or target is None:
            return None
        path, address = process.executable, target.domain or (str(target.ip) if target.ip else "")
        if not path or not address or event.extra.get("initiated") == "false":
            return None
        if target.ip is not None and target.ip.is_loopback:
            return None
        if not OPEN_PLACE.match(path) or self._trusted(path):
            return None
        key = (path.casefold(), address.casefold())
        if key in self._told:
            return None
        times = self._times.pop(key, None) or deque(maxlen=KEPT)
        times.append(event.timestamp)
        self._times[key] = times
        _bound(self._times, MAX_PAIRS)
        every = rhythm(times)
        if every is None:
            return None
        del self._times[key]
        self._told[key] = None
        _bound(self._told, MAX_PAIRS)
        return Event.model_validate(
            {
                "timestamp": event.timestamp,
                "log_source": LOG_SOURCE,
                "event": {"action": FOUND, "category": "network", "outcome": "success"},
                "host": event.host,
                "process": process.model_dump(exclude={"parent"}, exclude_none=True),
                "destination": target.model_dump(mode="json", exclude_none=True),
                "raw": f"{path} -> {address} every {every:.0f} s",
                "extra": {"every_seconds": round(every), "visits": len(times)},
            }
        )

    def _trusted(self, path: str) -> bool:
        """Whether somebody vouches for it; asked again only when the file is another one."""
        key = (path.casefold(), stamp(path))
        if key not in self._vouched:
            try:
                nobody = self.plain(path) and self.signature(path) in _NOBODY
            except Exception:  # a program that cannot be looked at is left alone
                nobody = False
            self._vouched[key] = not nobody
            _bound(self._vouched, MAX_PAIRS)
        return self._vouched[key]


def _bound(kept: OrderedDict[Any, Any], most: int) -> None:
    while len(kept) > most:
        kept.popitem(last=False)
