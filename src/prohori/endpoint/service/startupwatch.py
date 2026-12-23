# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The service remembers what starts by itself, and tells what is new and odd (step 65a, ADR-0124).

- **The first look is a baseline** and alerts nothing; ``prohori check-pc`` judges what is there
  already. What is known is kept in the audit log, so a restart changes nothing.
- **Only odd ones are alerted** (PRH-WIN-021): a script or hidden command, a changed sign-in program
  of Windows, a program put in front of another one, or a program nobody vouches for in a folder
  where any program may put files. Updaters add ordinary entries all the time; those are only
  listed (``prohori startup list``).
- **A place that could not be read is not compared,** or everything in it would look new next time.
"""

import json
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, ClassVar

from prohori.endpoint.lookback.places import PLACE_WORDS, Autostart, Oddity, Place, Places, oddity
from prohori.endpoint.os.provenance import Signature
from prohori.endpoint.service.looks import Looks
from prohori.schema import Event

RECORD_KIND = "startup"
LOG_SOURCE = "prohori-startup"
ADDED = "prohori.startup.added"
SETTING = "prohori.browsing.changed"
EVERY = timedelta(minutes=30)
FIRST_DELAY = timedelta(minutes=3)
MAX_ENTRIES = 5000
MAX_COMMAND = 400
RECORD_CHARACTERS = 30_000
#: The names under which :mod:`.places_windows` tells that a place could not be read.
READERS = {
    "Run keys": Place.RUN_KEY,
    "Startup folders": Place.STARTUP,
    "Scheduled tasks": Place.TASK,
    "Services": Place.SERVICE,
    "Sign-in programs": Place.WINLOGON,
    "Programs put in front of others": Place.DEBUGGER,
    "Browsing settings": Place.BROWSING,
}
REASONS = {
    Oddity.HIDDEN: "a script or hidden command",
    Oddity.UNSIGNED: "a program without a trusted signature, in a folder any program may write to",
    Oddity.WAITS: "a task that waits for one date or for nobody to be at the PC, and starts a "
    "program from a folder any program may write to",
    Oddity.REPLACED: "it takes the place of a program of Windows",
}


@dataclass
class Look:
    places: Places = field(default_factory=Places)
    error: str | None = None


def key_of(entry: Autostart) -> str:
    return f"{entry.place.value}|{(entry.item or entry.name)[:300]}".casefold()


def setting_event(entry: Autostart, before: str, at: datetime) -> Event:
    """The event PRH-WIN-022 reads."""
    return Event.model_validate(
        {
            "timestamp": at,
            "log_source": LOG_SOURCE,
            "event": {"action": SETTING, "category": "admin", "outcome": "success"},
            "raw": f"{at.isoformat()} {entry.name[:300]}: {entry.command[:MAX_COMMAND]}",
            "extra": {
                "setting": entry.name[:300],
                "before": before,
                "after": entry.command[:MAX_COMMAND],
            },
        }
    )


def added_event(entry: Autostart, reason: Oddity, changed: bool, at: datetime) -> Event:
    """The event PRH-WIN-021 reads. It names the registry value or file, so that a playbook can
    disable it, with an undo."""
    item = entry.item
    where = (
        {"registry": {"path": item}}
        if entry.place is Place.RUN_KEY
        else {"file": {"path": item}}
        if entry.place is Place.STARTUP
        else {}
    )
    return Event.model_validate(
        {
            "timestamp": at,
            "log_source": LOG_SOURCE,
            "event": {"action": ADDED, "category": "process", "outcome": "success"},
            "raw": f"{at.isoformat()} {key_of(entry)}: {entry.command[:MAX_COMMAND]}",
            **(where if item else {}),
            "extra": {
                "startup_name": entry.name[:200],
                "startup_place": entry.place.value,
                "startup_command": entry.command[:MAX_COMMAND],
                "change": "changed" if changed else "new",
                "why": REASONS[reason],
            },
        }
    )


@dataclass
class StartupWatch(Looks[Look]):
    signature: Callable[[str], Signature] = lambda _path: Signature.UNKNOWN
    every: timedelta = EVERY
    first_delay: timedelta = FIRST_DELAY

    what: ClassVar[str] = "what starts by itself"
    thread_name: ClassVar[str] = "prohori-startup"

    def __post_init__(self) -> None:
        super().__post_init__()
        #: By place and name; ``None`` until a look was ever recorded.
        self.known: dict[str, dict[str, Any]] | None = None
        #: Whether the browsing settings were ever read; a PC may simply have none.
        self.settings_seen = False
        self._settings_recorded = False

    def load(self, records: Iterable[dict[str, Any]]) -> None:
        """Replay the audit log."""
        for record in records:
            data = record.get("data")
            if record.get("kind") != RECORD_KIND or not isinstance(data, dict) or "error" in data:
                continue
            known = {} if data.get("baseline") else (self.known or {})
            for change in data.get("changes") or []:
                if isinstance(change, dict) and isinstance(change.get("now"), dict):
                    known[str(change.get("key"))] = change["now"]
            for key in data.get("gone") or []:
                known.pop(str(key), None)
            self.known = known
            self.settings_seen = self.settings_seen or bool(data.get("settings"))
            self._settings_recorded = self.settings_seen

    def _failed(self, error: str) -> Look:
        return Look(error=error)

    def _finish(self, trigger: str, reading: Look) -> None:
        if reading.error is not None:
            self._record_error(trigger, reading.error)
            return
        at = self.clock()
        baseline = self.known is None
        known = dict(self.known or {})
        unread = {p.value for name, p in READERS.items() if name in reading.places.not_read}
        changes: list[dict[str, Any]] = []
        events: list[Event] = []
        found: set[str] = set()
        # Older records know nothing of the settings: the first look at them is a baseline too.
        first_settings = not any(k.startswith(f"{Place.BROWSING.value}|") for k in known)
        first_settings = first_settings and not self.settings_seen
        entries = [*reading.places.autostarts[:MAX_ENTRIES], *reading.places.settings[:500]]
        for entry in entries:
            key, command = key_of(entry), entry.command[:MAX_COMMAND]
            before = known.get(key)
            found.add(key)
            if entry.place.value in unread or (before and before.get("command") == command):
                continue
            setting = entry.place is Place.BROWSING
            reason = None if setting else oddity(entry, self.signature)
            now = {
                "name": entry.name[:200],
                "place": entry.place.value,
                "command": command,
                "since": "" if baseline else at.isoformat(),
                "odd": REASONS[reason] if reason else "",
            }
            changes.append({"key": key, "now": now})
            known[key] = now
            if setting and not baseline and not first_settings:
                events.append(setting_event(entry, str((before or {}).get("command", "")), at))
            if reason and not baseline:
                events.append(added_event(entry, reason, before is not None, at))
        gone = [k for k in known if k not in found and k.partition("|")[0] not in unread]
        for key in gone:
            del known[key]
        self.known = known
        if Place.BROWSING.value not in unread:
            self.settings_seen = True
        self.last_look = at
        self.latest = {"time": at.isoformat(), "trigger": trigger, "entries": len(known)}
        news = self.settings_seen and not self._settings_recorded
        if baseline or changes or gone or news:
            self._write(trigger, changes, gone, baseline)
        if events:
            self.feed(events)

    def _write(
        self, trigger: str, changes: list[dict[str, Any]], gone: list[str], baseline: bool
    ) -> None:
        """In parts that each fit in one audit record."""
        first: dict[str, Any] = {"baseline": True} if baseline else {}
        part: list[dict[str, Any]] = []
        size = 0
        for change in changes:
            length = len(json.dumps(change))
            if part and size + length > RECORD_CHARACTERS:
                self.record({"trigger": trigger, "changes": part, **first})
                part, size, first = [], 0, {}
            part.append(change)
            size += length
        last = {"trigger": trigger, "changes": part, "gone": gone[:200], **first}
        self.record({**last, "settings": self.settings_seen})
        self._settings_recorded = self.settings_seen

    def status(self) -> dict[str, Any]:
        entries = sorted(
            (self.known or {}).values(), key=lambda e: (e["since"], e["name"]), reverse=True
        )
        return {
            "running": self.running,
            **(self.latest or {}),
            "startup": [
                {**e, "place": PLACE_WORDS[Place(e["place"])]} for e in entries[:MAX_ENTRIES]
            ],
        }
