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

import hashlib
import json
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, ClassVar

from prohori.endpoint.checkup import filtered_dns
from prohori.endpoint.lookback.places import PLACE_WORDS, Autostart, Oddity, Place, Places, oddity
from prohori.endpoint.os.provenance import Signature
from prohori.endpoint.service.looks import Looks
from prohori.schema import Event

RECORD_KIND = "startup"
LOG_SOURCE = "prohori-startup"
ADDED = "prohori.startup.added"
SETTING = "prohori.browsing.changed"
ADMIN = "prohori.administrator.added"
REMOTE_DESKTOP = "prohori.remote_desktop.on"
KEY = "prohori.signin_key.added"
ACCOUNT = "prohori.account.added"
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
    "Libraries in every program": Place.INJECTED,
    "WMI subscriptions": Place.WMI,
    "Administrators": Place.ADMIN,
    "Browsing settings": Place.BROWSING,
}
REASONS = {
    Oddity.HIDDEN: "a script or hidden command",
    Oddity.UNSIGNED: "a program without a trusted signature, in a folder any program may write to",
    Oddity.WAITS: "a task that waits for one date or for nobody to be at the PC, and starts a "
    "program from a folder any program may write to",
    Oddity.REPLACED: "it takes the place of a program of Windows",
    Oddity.INJECTED: "a library that every program with a window loads",
    Oddity.TEMPORARY: "a program in a temporary folder",
    Oddity.CHANGEABLE: "root runs a file that somebody other than root may change",
    Oddity.KEY: "whoever has the other half of this key can sign in without a password",
    Oddity.WMI: "it runs when an event of Windows happens, which few honest programs use",
}


@dataclass
class Look:
    places: Places = field(default_factory=Places)
    error: str | None = None


def key_of(entry: Autostart) -> str:
    item = entry.name if entry.place is Place.ACCOUNT else entry.item or entry.name
    return f"{entry.place.value}|{item[:300]}".casefold()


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
    in_file = entry.place in _IN_FILE
    where = {"file" if in_file else "registry": {"path": item}}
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


def admin_event(entry: Autostart, at: datetime) -> Event:
    """The event PRH-WIN-023 reads."""
    return Event.model_validate(
        {
            "timestamp": at,
            "log_source": LOG_SOURCE,
            "event": {"action": ADMIN, "category": "admin", "outcome": "success"},
            "raw": f"{at.isoformat()} {entry.name[:300]} {entry.command}",
            "user": {"name": entry.name.rsplit("\\", 1)[-1][:200]},
            "extra": {"account": entry.name[:300], "account_sid": entry.command[:200]},
        }
    )


def entities_of(entry: dict[str, Any]) -> dict[str, str] | None:
    """What the response engine needs to switch ``entry`` off; ``None`` when it cannot be."""
    place, item = Place(entry["place"]), str(entry.get("item") or "")
    if not item or place in _NO_ENTRY:
        return None
    field = "file.path" if place in _IN_FILE else "registry.path"
    return {field: item, "extra.startup_command": str(entry["command"])}


def key_event(entry: Autostart, at: datetime) -> Event:
    """The event PRH-LNX-010 reads."""
    who, _, key = entry.name.partition(": ")
    return Event.model_validate(
        {
            "timestamp": at,
            "log_source": LOG_SOURCE,
            "event": {"action": KEY, "category": "admin", "outcome": "success"},
            "raw": f"{at.isoformat()} {entry.name[:300]} in {entry.item}",
            "user": {"name": who[:200]},
            "file": {"path": entry.item},
            "extra": {"key": key[:200]},
        }
    )


def account_event(entry: Autostart, at: datetime) -> Event:
    """The event PRH-LNX-011 reads."""
    return Event.model_validate(
        {
            "timestamp": at,
            "log_source": LOG_SOURCE,
            "event": {"action": ACCOUNT, "category": "admin", "outcome": "success"},
            "raw": f"{at.isoformat()} {entry.name[:200]}: {entry.command[:200]}",
            "user": {"name": entry.name[:200]},
            "extra": {"account": entry.command[:200]},
        }
    )


ON, OFF = "on", "off"
#: Places that name no start-up entry, and are compared for what is new only.
_NO_ENTRY = {Place.WMI, Place.ADMIN, Place.BROWSING, Place.REMOTE_DESKTOP, Place.ACCOUNT}
_IN_FILE = {
    Place.STARTUP, Place.TASK, Place.UNIT, Place.CRON, Place.SHELL, Place.SCRIPT, Place.PRELOAD,
    Place.DESKTOP, Place.KEY,
}  # fmt: skip


def _remote_desktop(places: Places) -> list[Autostart]:
    if places.remote_desktop is None:
        return []
    return [Autostart(Place.REMOTE_DESKTOP, "Remote Desktop", ON if places.remote_desktop else OFF)]


def remote_desktop_event(at: datetime) -> Event:
    """The event PRH-WIN-025 reads."""
    return Event.model_validate(
        {
            "timestamp": at,
            "log_source": LOG_SOURCE,
            "event": {"action": REMOTE_DESKTOP, "category": "admin", "outcome": "success"},
            "raw": f"{at.isoformat()} {REMOTE_DESKTOP}",
        }
    )


def _filtered_names(command: str) -> bool:
    """Whether a changed setting only names the servers of the fix ``encrypted-dns``."""
    named = {part for part in re.split(r"[,\s]+", command) if part}
    return bool(named) and named <= filtered_dns.SERVERS


def _below(item: str, closed: tuple[str, ...]) -> bool:
    return any(item == name or item.startswith((f"{name}/", f"{name}#")) for name in closed)


def id_of(key: str) -> str:
    """A short name for an entry, the same as long as the entry is there."""
    digest = hashlib.sha256(key.encode("utf-8", "surrogatepass")).hexdigest()
    return f"st-{digest[:8]}"


@dataclass
class StartupWatch(Looks[Look]):
    signature: Callable[[str], Signature] = lambda _path: Signature.UNKNOWN
    #: Why an entry is worth a look; Linux has its own (:mod:`.places_linux`).
    judge: Callable[[Autostart], Oddity | None] | None = None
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
        self._put_back: set[str] = set()
        #: What was judged while nobody waited: a signature can take many seconds.
        self._judged: dict[tuple[str, str], Oddity | None] = {}
        read = self.look
        self.look = lambda: self._judge_new(read())

    def _judge_new(self, reading: Look) -> Look:
        """Judge the entries that are new or changed, before the service's lock is taken."""
        known = self.known or {}
        self._judged = {}
        for entry in reading.places.autostarts[:MAX_ENTRIES] if reading.error is None else ():
            key, command = key_of(entry), entry.command[:MAX_COMMAND]
            before = known.get(key)
            if before is None or before.get("command") != command:
                self._judged[key, command] = self._why(entry)
        return reading

    def _why(self, entry: Autostart) -> Oddity | None:
        return self.judge(entry) if self.judge is not None else oddity(entry, self.signature)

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
        if reading.places.remote_desktop is None:
            unread.add(Place.REMOTE_DESKTOP.value)
        changes: list[dict[str, Any]] = []
        events: list[Event] = []
        found: set[str] = set()
        # Older records know nothing of the settings: the first look at them is a baseline too.
        first_settings = not any(k.startswith(f"{Place.BROWSING.value}|") for k in known)
        first_settings = first_settings and not self.settings_seen
        first_accounts = not any(k.startswith(f"{Place.ACCOUNT.value}|") for k in known)
        first_admins = not any(k.startswith(f"{Place.ADMIN.value}|") for k in known)
        entries = [
            *reading.places.autostarts[:MAX_ENTRIES],
            *reading.places.admins[:200],
            *reading.places.accounts[:500],
            *reading.places.settings[:500],
            *_remote_desktop(reading.places),
        ]
        for entry in entries:
            key, command = key_of(entry), entry.command[:MAX_COMMAND]
            before = known.get(key)
            found.add(key)
            if entry.place.value in unread or (before and before.get("command") == command):
                continue
            setting = entry.place is Place.BROWSING
            admin = entry.place is Place.ADMIN
            switch = entry.place is Place.REMOTE_DESKTOP
            account = entry.place is Place.ACCOUNT
            plain = setting or admin or switch or account
            if plain:
                reason = None
            elif (key, command) in self._judged:
                reason = self._judged[key, command]
            else:
                reason = self._why(entry)
            now = {
                "name": entry.name[:200],
                "place": entry.place.value,
                "command": command,
                "since": "" if baseline else at.isoformat(),
                "odd": REASONS[reason] if reason else "",
                "item": entry.item[:400],
            }
            changes.append({"key": key, "now": now})
            known[key] = now
            if setting and not baseline and not first_settings and not _filtered_names(command):
                events.append(setting_event(entry, str((before or {}).get("command", "")), at))
            if switch and before is not None and command == ON:
                events.append(remote_desktop_event(at))
            if admin and not baseline and not first_admins:
                events.append(admin_event(entry, at))
            if account and before is None and not baseline and not first_accounts:
                events.append(account_event(entry, at))
            if entry.item.casefold() in self._put_back:
                self._put_back.discard(entry.item.casefold())
                continue
            if reason is Oddity.KEY and not baseline:
                events.append(key_event(entry, at))
            elif reason and not baseline:
                events.append(added_event(entry, reason, before is not None, at))
        # On Linux single files and home folders are named: what they had is not gone either.
        closed = tuple(name for name in reading.places.not_read if name.startswith("/"))
        gone = [
            k
            for k, entry in known.items()
            if k not in found
            and k.partition("|")[0] not in unread
            and not (closed and _below(str(entry.get("item") or ""), closed))
        ]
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

    def entry(self, wanted: str) -> dict[str, Any] | None:
        """The entry with this short name, as last seen."""
        found = (e for key, e in (self.known or {}).items() if id_of(key) == wanted)
        return next(found, None)

    def expect(self, item: str) -> None:
        """The user put ``item`` back: the next look finds it again and tells nothing."""
        self._put_back.add(item.casefold())

    def status(self) -> dict[str, Any]:
        entries = sorted(
            ({"id": id_of(key), **entry} for key, entry in (self.known or {}).items()),
            key=lambda e: (e["since"], e["name"]),
            reverse=True,
        )
        return {
            "running": self.running,
            **(self.latest or {}),
            "startup": [
                {**e, "place": PLACE_WORDS[Place(e["place"])]} for e in entries[:MAX_ENTRIES]
            ],
        }
