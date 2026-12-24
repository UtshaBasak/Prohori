# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The service notices when something changes below Windows (step 72a, ADR-0135).

It compares :class:`~prohori.endpoint.bootstate.BootState` after each start, after each wake-up and
every :data:`EVERY`:

- **another program started the PC** than Windows' own (``prohori.boot.loader_unknown``,
  PRH-BOOT-001);
- **a program nobody vouches for lies on the EFI partition** (``prohori.boot.file_unknown``,
  PRH-BOOT-002), told before it can start for the first time;
- **the firmware changed though its version did not,** or its master key did
  (``prohori.boot.firmware_changed``, PRH-BOOT-003);
- **the firmware was updated, or a new card brought a program along**
  (``prohori.boot.updated``, PRH-BOOT-004).

What Windows' updates change is recorded only: its boot programs are known from the copies Windows
keeps, and the lists of keys (``db``, ``dbx``, ``KEK``) change with them. That Secure Boot was
switched off is the checkup's to tell (PRH-WIN-008). The first look is a baseline, and what cannot
be read is no change.
"""

from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, ClassVar

from prohori.endpoint.bootlog import BootLog
from prohori.endpoint.bootstate import BootState
from prohori.endpoint.os.provenance import Signature
from prohori.endpoint.service.looks import Looks
from prohori.schema import Event

RECORD_KIND = "boot"
LOG_SOURCE = "prohori-boot"
LOADER = "prohori.boot.loader_unknown"
FILE = "prohori.boot.file_unknown"
FIRMWARE = "prohori.boot.firmware_changed"
UPDATED = "prohori.boot.updated"
EVERY = timedelta(minutes=10)
FIRST_DELAY = timedelta(seconds=40)
MAX_KNOWN = 100
#: More new files than this in one look are told as one number.
MAX_EVENTS = 10
MASTER_KEY = "PK"


@dataclass
class Known:
    """What was seen before, as the audit log keeps it."""

    firmware: str = ""
    version: str = ""
    loaders: list[str] = field(default_factory=list)
    cards: list[str] = field(default_factory=list)
    variables: dict[str, str] = field(default_factory=dict)
    #: ``None`` until the EFI partition was read once.
    files: dict[str, str] | None = None
    measured: bool = False

    def as_dict(self) -> dict[str, Any]:
        return dict(vars(self))

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Known":
        def words(name: str) -> dict[str, str]:
            return {str(k): str(v) for k, v in (data.get(name) or {}).items()}

        return cls(
            firmware=str(data.get("firmware") or ""),
            version=str(data.get("version") or ""),
            loaders=[str(x) for x in data.get("loaders") or []],
            cards=[str(x) for x in data.get("cards") or []],
            variables=words("variables"),
            files=words("files") if data.get("files") is not None else None,
            measured=bool(data.get("measured")),
        )


@dataclass
class BootWatch(Looks[BootState | None]):
    every: timedelta = EVERY
    first_delay: timedelta = FIRST_DELAY
    #: Asks Windows who signed a file on the EFI partition.
    signature: Callable[[str], Signature] = lambda _path: Signature.UNKNOWN

    what: ClassVar[str] = "what the PC starts from"
    thread_name: ClassVar[str] = "prohori-boot"

    def __post_init__(self) -> None:
        super().__post_init__()
        self.known = Known()

    def load(self, records: Iterable[dict[str, Any]]) -> None:
        """Take the last known state from the audit log."""
        for record in records:
            data = record.get("data")
            if record.get("kind") == RECORD_KIND and isinstance(data, dict):
                known = data.get("known")
                if isinstance(known, dict):
                    self.known = Known.from_dict(known)

    def _failed(self, error: str) -> None:
        self.latest = {"error": error}

    def _finish(self, _trigger: str, reading: BootState | None) -> None:
        now = self.clock()
        self.last_look = now
        if reading is None:
            return
        after = Known.from_dict(self.known.as_dict())
        changes: list[str] = []
        events: list[Event] = []
        if reading.log is not None:
            events += self._look_log(reading, reading.log, after, now, changes)
        if reading.files is not None:
            events += self._look_files(reading, reading.files, after, now, changes)
        self.latest = {
            "time": now.isoformat(),
            "measured": reading.log is not None,
            "files": len(reading.files) if reading.files is not None else None,
        }
        if after != self.known:
            self.known = after
            self.record({"changes": changes[:50], "known": after.as_dict()})
        if events:
            self.feed(events)

    def _look_log(
        self, seen: BootState, log: BootLog, after: Known, now: datetime, changes: list[str]
    ) -> Iterable[Event]:
        before = self.known
        after.measured = True
        after.version = seen.firmware_version
        after.firmware = log.firmware or before.firmware
        after.variables = {**before.variables, **log.variables}
        after.loaders = _add(before.loaders, log.loaders)
        after.cards = _add(before.cards, log.cards)
        if not before.measured:
            return
        for name, value in log.variables.items():
            if before.variables.get(name, value) != value:
                changes.append(f"Secure Boot: {name}")
        yield from self._look_firmware(before, after, now, changes)
        for loader in log.loaders:
            if not _is_new(loader, before.loaders):
                continue
            changes.append(f"started by {loader}")
            if loader not in seen.copies:
                where = next((n for n, h in (seen.files or {}).items() if h == loader), "")
                words = f"started by an unknown program {loader[:16]} {where}".strip()
                yield _event(LOADER, now, words, hash=loader, file=where)
        for card in log.cards:
            if _is_new(card, before.cards):
                changes.append(f"card {card}")
                words = f"a new card or device brought a program along: {card[:16]}"
                yield _event(UPDATED, now, words, part="card", hash=card)

    def _look_firmware(
        self, before: Known, after: Known, now: datetime, changes: list[str]
    ) -> Iterable[Event]:
        same_length = len(before.firmware) == len(after.firmware)
        if same_length and before.firmware != after.firmware:
            versions = {"before": before.version, "after": after.version}
            if before.version == after.version:
                changes.append("firmware")
                words = f"the firmware changed, its version did not ({after.version})"
                yield _event(FIRMWARE, now, words, part="firmware", **versions)
            else:
                changes.append("firmware update")
                words = f"firmware {before.version} -> {after.version}"
                yield _event(UPDATED, now, words, part="firmware", **versions)
        key, now_key = before.variables.get(MASTER_KEY), after.variables.get(MASTER_KEY)
        if key and now_key and len(key) == len(now_key) and key != now_key:
            words = "the master key of Secure Boot changed"
            yield _event(FIRMWARE, now, words, part="master key")

    def _look_files(
        self,
        seen: BootState,
        files: dict[str, str],
        after: Known,
        now: datetime,
        changes: list[str],
    ) -> Iterable[Event]:
        before = self.known.files
        after.files = dict(files)
        if before is None:
            return
        changes += [f"gone: {name}" for name in before if name not in files]
        fine = seen.copies | set(before.values())
        unknown = 0
        for name, value in files.items():
            if before.get(name) == value:
                continue
            changes.append(f"{'changed' if name in before else 'new'}: {name}")
            if value in fine:
                continue
            signature = self.signature(f"{seen.folder}\\{name}")
            if signature is Signature.VALID:
                continue  # told when it starts the PC, if it ever does
            unknown += 1
            if unknown <= MAX_EVENTS:
                words = f"on the EFI partition: {name}, signature {signature.value}"
                yield _event(FILE, now, words, file=name, hash=value, signature=signature.value)

    def status(self) -> dict[str, Any]:
        return dict(self.latest or {})


def _add(known: list[str], seen: Iterable[str]) -> list[str]:
    """Those seen last stand last, so the oldest go first when there are too many."""
    now = list(seen)
    return ([x for x in known if x not in now] + now)[-MAX_KNOWN:]


def _is_new(value: str, known: list[str]) -> bool:
    """A hash of another length than all known ones was made another way: that is a new baseline."""
    alike = [x for x in known if len(x) == len(value)]
    return value not in alike and (bool(alike) or not known)


def _event(action: str, now: datetime, words: str, **extra: str) -> Event:
    return Event.model_validate(
        {
            "timestamp": now,
            "log_source": LOG_SOURCE,
            "event": {"action": action, "category": "admin", "outcome": "success"},
            "raw": f"{now.isoformat()} {words}"[:4000],
            "extra": extra,
        }
    )
