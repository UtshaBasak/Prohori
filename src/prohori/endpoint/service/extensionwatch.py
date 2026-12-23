# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The service's own look at the browser extensions (step 58c, ADR-0107).

``prohori extensions check`` compares only when somebody runs it. A bad update arrives by itself,
so the service looks every :data:`EVERY` and alerts (PRH-WIN-017) when an extension can do clearly
more than before, comes from elsewhere, or is new and could do much harm.

- **Whose.** The installing user's Chrome, Edge, Brave and Firefox profiles.
- **Read-only, and never through a link or out of the profile** (:class:`WithinProfile`). The
  service runs as SYSTEM, and the browser's own files say where an extension is: whoever can write
  them must not be able to point the service at another user's file or another computer.
- **The first look is a baseline** and alerts nothing. What is known is kept in the audit log
  (``extensions`` records: names, versions, abilities), so a restart changes nothing.
- **A half-read profile is left as it was.** When a browser's list cannot be read at that moment,
  its extensions are not compared; else what is missing now would look new at the next look.
- **Each change is alerted once,** also when several profiles of a browser get the same update,
  at once or one after another.
"""

import json
import os
import stat
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, ClassVar

from prohori.endpoint.extensions.history import Change, differences
from prohori.endpoint.extensions.model import ALL_SITES, PERMISSIONS, Extension, Risk
from prohori.endpoint.extensions.read import Files, Inventory, OutsideError, read_all
from prohori.endpoint.service.agentwatch import (
    Profile,
    RefusedError,
    _inside,
    _linked,
    read_within,
)
from prohori.endpoint.service.looks import Looks
from prohori.schema import Event

RECORD_KIND = "extensions"
LOG_SOURCE = "prohori-extensions"
CHANGED = "prohori.extension.changed"
#: How long after a start the first look waits.
FIRST_DELAY = timedelta(minutes=5)
#: How often it looks while the service runs.
EVERY = timedelta(hours=1)
MAX_BYTES = 32 * 1024 * 1024
MAX_EXTENSIONS = 2000
#: Folders looked at in one place.
MAX_FOLDERS = 5000
MAX_KEY = 400
#: Changes in one audit record stay well under the log's limit for a record.
RECORD_CHARACTERS = 30_000
SHOWN = 50


class WithinProfile(Files):
    """Reads plain files inside one user's profile, for the service."""

    max_bytes = MAX_BYTES

    def __init__(self, home: str) -> None:
        self.home = os.path.normpath(home)
        self.root = os.path.realpath(self.home)

    def _there(self, path: Path) -> bool:
        """Whether ``path`` exists, reached through plain folders only. Nothing outside the
        profile is even looked at: a path to another computer would sign in to it."""
        full = os.path.normpath(str(path))
        if not _inside(full, self.home):
            msg = "outside the profile"
            raise OutsideError(msg)
        current = self.home
        for part in Path(os.path.relpath(full, self.home)).parts:
            current = os.path.join(current, part)  # noqa: PTH118 - strings, as in agentwatch
            try:
                info = os.lstat(current)
            except (FileNotFoundError, NotADirectoryError):
                return False
            if _linked(info):
                msg = "a link"
                raise PermissionError(msg)
        return True

    def read(self, file: Path) -> bytes | None:
        if not self._there(file):
            return None
        path = os.path.normpath(str(file))
        if os.lstat(path).st_size > self.max_bytes:
            msg = "too large"
            raise ValueError(msg)
        try:
            content = read_within(path, self.root, self.max_bytes)
        except RefusedError:
            msg = "a link"
            raise PermissionError(msg) from None
        if content is None:  # it is there: the browser holds it, or replaces it right now
            msg = "could not be opened"
            raise OSError(msg)
        return content

    def folders(self, folder: Path) -> list[Path]:
        try:
            if not self._there(folder):
                return []
            with os.scandir(folder) as entries:
                found = [e for _n, e in zip(range(MAX_FOLDERS), entries, strict=False)]
            plain = []
            for entry in found:
                info = entry.stat(follow_symlinks=False)
                if stat.S_ISDIR(info.st_mode) and not _linked(info):
                    plain.append(folder / entry.name)
        except OSError:
            return []
        return sorted(plain)


@dataclass
class Look:
    """One look at a profile's extensions."""

    found: Inventory
    error: str | None = None


def read_profile(profile: Profile) -> Look:
    """Read a user's browser profiles (read-only)."""
    home = Path(profile.home)
    if not home.is_dir():
        return Look(Inventory(), f"no profile folder at {profile.home}")
    environ = {
        "LOCALAPPDATA": str(home / "AppData" / "Local"),
        "APPDATA": str(home / "AppData" / "Roaming"),
    }
    return Look(read_all(environ, WithinProfile(profile.home)))


def seen(extension: Extension) -> dict[str, Any]:
    """What is kept of an extension: enough to tell a change in what it can do."""
    serious = (p for p in extension.permissions if p in PERMISSIONS)
    return {
        "name": extension.name[:80],
        "version": extension.version[:50],
        "source": extension.source.value,
        "permissions": sorted(p for p in serious if PERMISSIONS[p][0] is not Risk.LOW),
        "sites": [ALL_SITES] if extension.all_sites else [],
    }


def changed_event(change: Change, at: datetime) -> Event:
    """The event a change is alerted from (PRH-WIN-017)."""
    extension = change.extension
    where = f"{extension.browser}, {extension.profile}"
    return Event.model_validate(
        {
            "timestamp": at,
            "log_source": LOG_SOURCE,
            "event": {"action": CHANGED, "category": "admin", "outcome": "success"},
            "raw": (
                f"{at.isoformat()} browser extension {extension.name[:80]} ({where}): "
                f"{change.words}"
            )[:4000],
            "extra": {
                "extension": extension.name[:80],
                "extension_id": extension.id[:200],
                "browser": extension.browser,
                "profile": extension.profile[:100],
                "version": extension.version[:50],
                "before": change.before[:50],
                "change": change.kind,
                "why": change.words[:400],
                "risk": extension.risk.value,
            },
        }
    )


@dataclass
class ExtensionWatch(Looks[Look]):
    """The looks of one service run."""

    every: timedelta = EVERY
    first_delay: timedelta = FIRST_DELAY

    what: ClassVar[str] = "the browser extensions"
    thread_name: ClassVar[str] = "prohori-extensions"

    def __post_init__(self) -> None:
        super().__post_init__()
        #: What is known of each extension; ``None`` until a look was ever recorded. Those that
        #: are gone stay, so that one that comes back changed is noticed.
        self.known: dict[str, dict[str, Any]] | None = None

    def load(self, records: Iterable[dict[str, Any]]) -> None:
        """Replay the audit log."""
        for record in records:
            data = record.get("data")
            if record.get("kind") != RECORD_KIND or not isinstance(data, dict):
                continue
            if "error" in data:
                continue
            known = {} if data.get("baseline") else (self.known or {})
            for change in data.get("changes") or []:
                if isinstance(change, dict) and isinstance(change.get("now"), dict):
                    known[str(change.get("key"))] = change["now"]
            self.known = known

    def _failed(self, error: str) -> Look:
        return Look(Inventory(), error)

    def _before(self, found: list[Extension]) -> dict[str, dict[str, Any]]:
        """What was known of each. What any profile of the same browser has of an extension counts
        as known, so an update that reaches the profiles one after another is alerted once."""
        known = self.known or {}
        copies: dict[tuple[str, str], list[dict[str, Any]]] = {}
        for key, entry in known.items():
            browser, _, rest = key.partition("/")
            copies.setdefault((browser, rest.partition("/")[2]), []).append(entry)
        before = {}
        for e in found:
            same = copies.get((e.browser, e.id))
            if not same:
                continue
            own = known.get(e.key, same[0])
            sources = {c.get("source") for c in same}
            before[e.key] = {
                **own,
                "permissions": sorted({p for c in same for p in c.get("permissions") or []}),
                "sites": sorted({p for c in same for p in c.get("sites") or []}),
                "source": e.source.value if e.source.value in sources else own.get("source"),
            }
        return before

    def _finish(self, trigger: str, reading: Look) -> None:
        if reading.error is not None:
            self._record_error(trigger, reading.error)
            return
        at = self.clock()
        baseline = self.known is None
        found = [
            e
            for e in reading.found.extensions
            if (e.browser, e.profile) not in reading.found.unsure and len(e.key) <= MAX_KEY
        ][:MAX_EXTENSIONS]
        alerts: dict[tuple[str, str, str], Change] = {}
        if not baseline:
            for change in differences(found, self._before(found)):
                if change.serious:
                    one = (change.extension.browser, change.extension.id, change.kind)
                    alerts.setdefault(one, change)
        known = dict(self.known or {})
        changes: list[dict[str, Any]] = [
            {"key": e.key, "now": now} for e in found if known.get(e.key) != (now := seen(e))
        ]
        alerted = [{"key": c.extension.key, "why": c.words[:400]} for c in alerts.values()]
        events = [changed_event(change, at) for change in alerts.values()]
        time = at.isoformat()
        if baseline or changes:
            common = {"trigger": trigger, "extensions": len(found)}
            for number, part in enumerate(_parts(changes)):
                more = {"baseline": True} if baseline and number == 0 else {}
                time = self.record({**common, "changes": part, **more})
        known.update({str(c["key"]): c["now"] for c in changes})
        self.known = known
        self.last_look = at
        self.latest = {
            "time": time,
            "trigger": trigger,
            "extensions": len(found),
            "profiles": reading.found.profiles,
            "changed": [c["key"] for c in changes][:SHOWN],
            "alerted": alerted[:SHOWN],
            "not_read": [text[:300] for text in reading.found.not_read[:SHOWN]],
            "outside": [text[:300] for text in reading.found.outside[:SHOWN]],
            "skipped": [f"{b}, {p}"[:300] for b, p in sorted(reading.found.unsure)][:SHOWN],
        }
        if events:
            self.feed(events)

    def status(self) -> dict[str, Any]:
        latest = self.latest or {}
        return {
            "running": self._running,
            "last_look": self.last_look.isoformat() if self.last_look else None,
            "extensions": latest.get("extensions"),
            "not_read": len(latest.get("not_read") or []),
            "outside": len(latest.get("outside") or []),
            "skipped": latest.get("skipped") or [],
            "error": latest.get("error"),
        }


def _parts(changes: list[dict[str, Any]]) -> Iterator[list[dict[str, Any]]]:
    """The changes in parts that each fit in one audit record (at least one part)."""
    part: list[dict[str, Any]] = []
    size = 0
    for change in changes:
        length = len(json.dumps(change))
        if part and size + length > RECORD_CHARACTERS:
            yield part
            part, size = [], 0
        part.append(change)
        size += length
    yield part
