# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Whoever wants to attack this PC quietly begins with Prohori (step 75c, ADR-0144).

Only an administrator can touch the service, so none of this can be prevented for sure. It is told:

- **the service was ended without a stop** while the PC ran on (``prohori.self.killed``,
  PRH-SELF-005). After a power cut the PC itself started later, which tells the two apart;
- **so many events came at once that some were dropped** (``prohori.self.flooded``, PRH-SELF-002);
- **a log the service read fell silent**, such as Sysmon's (``prohori.self.blinded``,
  PRH-SELF-003);
- **the policy lets more through than before** (``prohori.self.policy_weaker``, PRH-SELF-004).
"""

import hashlib
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from prohori.endpoint.policy import Mode, Policy
from prohori.schema import Event

RECORD_KIND = "self"
LOG_SOURCE = "prohori-self"
KILLED = "prohori.self.killed"
FLOODED = "prohori.self.flooded"
BLINDED = "prohori.self.blinded"
POLICY_WEAKER = "prohori.self.policy_weaker"
EVERY = timedelta(seconds=10)
#: Dropped events are told again only after this time.
FLOOD_AGAIN = timedelta(hours=1)
#: How long a log may be silent before it is told: a restart of the event log takes seconds.
PATIENCE = timedelta(seconds=30)
MAX_WORDS = 10
_FINE = frozenset({"reading", "starting", "idle"})


def _short(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()[:8]


def summary(policy: Policy) -> dict[str, Any]:
    """What of a policy decides how much is stopped, small enough for the audit log."""
    return {
        "mode": policy.mode.value,
        "playbooks": {p.id: p.mode.value for p in policy.playbooks},
        "allow": [_short(entry.id) for entry in policy.allow],
        "quotas": [quota.id for quota in policy.quotas],
    }


def weaker(before: dict[str, Any], policy: Policy) -> list[str]:
    """In which ways ``policy`` lets more through than the one summarised in ``before``."""
    now = summary(policy)
    found = []
    if Mode(before["mode"]).rank > policy.mode.rank:
        found.append(f"mode {before['mode']} -> {now['mode']}")
    for name, mode in before["playbooks"].items():
        if name not in now["playbooks"]:
            found.append(f"playbook {name} is gone")
        elif Mode(mode).rank > Mode(now["playbooks"][name]).rank:
            found.append(f"playbook {name}: {mode} -> {now['playbooks'][name]}")
    known = set(before["allow"])
    found += [f"allowed now: {e.id}" for e in policy.allow if _short(e.id) not in known]
    found += [f"limit {name} is gone" for name in before["quotas"] if name not in now["quotas"]]
    return found


@dataclass
class SelfWatch:
    record: Callable[[dict[str, Any]], object]
    clock: Callable[[], datetime]
    #: When this PC was started; ``None`` when that is not known.
    booted: Callable[[], datetime] | None = None
    policy: dict[str, Any] | None = None
    _last: datetime | None = None
    _dropped: dict[str, int] = field(default_factory=dict)
    _flood_told: datetime | None = None
    #: Log -> since when it is silent; ``None`` once that was told.
    _silent: dict[str, datetime | None] = field(default_factory=dict)
    _read: set[str] = field(default_factory=set)

    def load(self, records: Iterable[dict[str, Any]]) -> None:
        for record in records:
            data = record.get("data")
            if record.get("kind") == RECORD_KIND and isinstance(data, dict):
                kept = data.get("policy")
                if isinstance(kept, dict) and {"mode", "playbooks", "allow", "quotas"} <= set(kept):
                    self.policy = kept

    def started(self, last_beat: datetime | None) -> list[Event]:
        """``last_beat``: the last sign of life before this start, if no stop followed it."""
        if last_beat is None or self.booted is None:
            return []
        try:
            booted = self.booted()
        except OSError:
            return []
        if booted >= last_beat:
            return []  # the PC itself went down: a power cut, or Windows crashed
        now = self.clock()
        words = f"the service ended without a stop after {last_beat.isoformat()}"
        return [_event(KILLED, now, words, since=last_beat.isoformat())]

    def policy_read(self, policy: Policy) -> list[Event]:
        """The policy was read at a start or because somebody asked for it."""
        before, now = self.policy, summary(policy)
        if before == now:
            return []
        try:
            changes = weaker(before, policy) if before is not None else []
        except (KeyError, ValueError):
            changes = []  # written by another version
        self.policy = now
        self.record({"policy": now})
        if not changes:
            return []
        shown = "; ".join(changes[:MAX_WORDS])
        if len(changes) > MAX_WORDS:
            shown += f"; and {len(changes) - MAX_WORDS} more"
        return [_event(POLICY_WEAKER, self.clock(), f"the policy: {shown}", changes=shown)]

    def due(self, now: datetime) -> bool:
        return self._last is None or now - self._last >= EVERY

    def look(self, sensors: dict[str, Any]) -> list[Event]:
        """Judge the status of the sensors. Asked when :meth:`due`, about every ten seconds."""
        now = self._last = self.clock()
        channels = sensors.get("channels") or []
        return [*self._flood(channels, now), *self._blind(channels, now)]

    def _flood(self, channels: list[dict[str, Any]], now: datetime) -> list[Event]:
        new = {}
        for channel in channels:
            name, dropped = str(channel["name"]), int(channel["dropped"])
            if dropped > self._dropped.get(name, 0):
                new[name] = dropped - self._dropped.get(name, 0)
        if not new or (self._flood_told is not None and now - self._flood_told < FLOOD_AGAIN):
            return []
        self._dropped = {str(c["name"]): int(c["dropped"]) for c in channels}
        self._flood_told = now
        total = str(sum(new.values()))
        words = f"{total} events dropped: {', '.join(new)}"
        return [_event(FLOODED, now, words, dropped=total, logs=", ".join(new))]

    def _blind(self, channels: list[dict[str, Any]], now: datetime) -> list[Event]:
        found = []
        for channel in channels:
            name, state = str(channel["name"]), str(channel["state"])
            if state in _FINE:
                self._silent.pop(name, None)
                if state == "reading":
                    self._read.add(name)
                continue
            if name not in self._read:
                continue  # never there: `prohori service status` says so
            since = self._silent.setdefault(name, now)
            if since is not None and now - since >= PATIENCE:
                self._silent[name] = None
                words = f"{name} is {state}: {channel.get('note') or ''}"
                found.append(_event(BLINDED, now, words, log=name, state=state))
        return found


def _event(action: str, now: datetime, words: str, **extra: str) -> Event:
    return Event.model_validate(
        {
            "timestamp": now,
            "log_source": LOG_SOURCE,
            "event": {"action": action, "category": "admin", "outcome": "success"},
            "raw": f"{now.isoformat()} {words}"[:4000],
            "extra": {key: value[:1000] for key, value in extra.items()},
        }
    )
