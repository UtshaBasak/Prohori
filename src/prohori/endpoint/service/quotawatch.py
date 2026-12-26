# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The policy's limits for processor time and memory (step 68, ADR-0129).

Every :data:`EVERY` (sooner for a quota with a short time) the service reads how much each process
used, and only when the policy has
``quotas``. A process that stays over a limit for the quota's whole ``for`` time becomes one
``prohori.quota.exceeded`` event (PRH-LIMIT-001); what follows is the quota's own ``do``, under the
policy's mode (:func:`prohori.endpoint.policy.decide`).

- **Processor time is the share of the whole PC,** as Task Manager shows it, averaged over the time.
- **One event for each time over the limit.** It is told again only after the process was below it.
- **A pause breaks the measurement** (the PC slept, or a whole reading failed): it begins again.
- **A process missing from one reading does not** (Windows refused a look at it): processor time is
  counted since its start, so the next reading still says what it used meanwhile.
- **Programs of the never-touch list and Prohori itself are not measured.** Nothing could be done.
"""

import fnmatch
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, ClassVar

from prohori.endpoint.os import ProcessRef, ResourceUse
from prohori.endpoint.policy import Quota, never_touch_reason
from prohori.endpoint.service.looks import Looks
from prohori.schema import Event

LOG_SOURCE = "prohori-quotas"
EXCEEDED = "prohori.quota.exceeded"
#: One reading can take most of a second of one processor (Windows refuses some direct looks).
EVERY = timedelta(seconds=30)
SOONEST = timedelta(seconds=5)
#: A longer pause between two samples breaks the measurement.
MAX_GAP = timedelta(seconds=90)
_MB = 1024 * 1024


@dataclass
class _Track:
    #: (time, processor seconds of the whole PC) of the samples within the window, and one before.
    samples: deque[tuple[datetime, float]] = field(default_factory=deque)
    memory_since: datetime | None = None
    told: bool = False
    seen: datetime | None = None


@dataclass
class QuotaWatch(Looks[list[ResourceUse]]):
    quotas: Callable[[], tuple[Quota, ...]] = tuple
    own_pids: frozenset[int] = frozenset()
    every: timedelta = EVERY
    first_delay: timedelta = timedelta(minutes=1)

    what: ClassVar[str] = "what the programs use"
    thread_name: ClassVar[str] = "prohori-quotas"

    def __post_init__(self) -> None:
        super().__post_init__()
        self._tracks: dict[tuple[str, ProcessRef], _Track] = {}
        self._sampled: datetime | None = None

    def due(self, now: datetime) -> str | None:
        if not self.quotas():
            self._tracks.clear()
            return None
        shortest = min(quota.window for quota in self.quotas())
        self.every = max(SOONEST, min(EVERY, shortest / 4))
        return super().due(now)

    def _failed(self, error: str) -> list[ResourceUse]:
        self.latest = {"error": error}
        return []

    def _finish(self, _trigger: str, reading: list[ResourceUse]) -> None:
        now = self.clock()
        self.last_look = now
        if not reading or (self._sampled is not None and now - self._sampled > MAX_GAP):
            self._tracks.clear()
        self._sampled = now
        if not reading:
            return
        self.latest = {"time": now.isoformat(), "processes": len(reading)}
        events: list[Event] = []
        for use in reading:
            if use.ref.pid in self.own_pids or _untouchable(use):
                continue
            for quota in self.quotas():
                if not _covers(quota, use):
                    continue
                track = self._tracks.setdefault((quota.id, use.ref), _Track())
                track.seen = now
                over = self._measure(track, quota, use, now)
                if over:
                    events.append(_event(quota, use, over, now))
        for key, track in list(self._tracks.items()):
            if track.seen is None or now - track.seen > MAX_GAP:
                del self._tracks[key]
        if events:
            self.feed(events)

    def _measure(self, track: _Track, quota: Quota, use: ResourceUse, now: datetime) -> str:
        """What the process uses too much of, once; empty when nothing (new)."""
        found = []
        whole = False
        if quota.cpu_percent is not None:
            samples = track.samples
            samples.append((now, use.cpu_seconds))
            while len(samples) > 2 and now - samples[1][0] >= quota.window:
                samples.popleft()
            first, used = samples[0]
            if now - first >= quota.window:
                whole = True
                share = 100 * (use.cpu_seconds - used) / (now - first).total_seconds()
                if share >= quota.cpu_percent:
                    found.append(f"{share:.0f} % of the processor")
        if quota.memory_mb is not None:
            if use.memory_bytes < quota.memory_mb * _MB:
                track.memory_since = None
            elif track.memory_since is None:
                track.memory_since = now
            elif now - track.memory_since >= quota.window:
                found.append(f"{use.memory_bytes // _MB} MB of memory")
        if not found:
            if whole or quota.cpu_percent is None:
                track.told = False
            return ""
        if track.told:
            return ""
        track.told = True
        return " and ".join(found)

    def status(self) -> dict[str, Any]:
        return {"quotas": len(self.quotas()), "measured": len(self._tracks), **(self.latest or {})}


def _covers(quota: Quota, use: ResourceUse) -> bool:
    pattern = quota.process.casefold()
    names = (use.name, use.executable or "")
    return any(fnmatch.fnmatchcase(name.casefold(), pattern) for name in names if name)


def _untouchable(use: ResourceUse) -> bool:
    named = {"process.name": use.name, "process.pid": str(use.ref.pid)}
    if use.executable:
        named["process.executable"] = use.executable
    return never_touch_reason(named) is not None


def _event(quota: Quota, use: ResourceUse, over: str, now: datetime) -> Event:
    return Event.model_validate(
        {
            "timestamp": now,
            "log_source": LOG_SOURCE,
            "event": {"action": EXCEEDED, "category": "process", "outcome": "success"},
            "process": {"pid": use.ref.pid, "name": use.name, "executable": use.executable},
            "raw": f"{now.isoformat()} {use.name} ({use.ref.pid}): {over}, quota {quota.id}",
            "extra": {"quota": quota.id, "uses": over},
        }
    )
