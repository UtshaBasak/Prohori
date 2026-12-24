# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The service notices what is plugged in for the first time (step 73a, ADR-0137).

It compares :class:`~prohori.endpoint.devices.DeviceState` about every second:

- **a keyboard never seen before** was plugged into the running PC (``prohori.device.keyboard``,
  PRH-DEV-001). A policy can lock the screen, so that a stick that pretends to be a keyboard types
  into the lock screen;
- **a card was added while the screen was locked** (``prohori.device.card_locked``, PRH-DEV-002);
- **any other new device** that counts (``prohori.device.new``, PRH-DEV-003).

What is there at the first look is known, so the keyboard somebody signs in with is never told. A
device is known by its maker and product from the moment it was told, in every socket. One that was
plugged in while the PC was off belongs to the last kind: whoever signed in with it chose it.
"""

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, ClassVar

from prohori.endpoint.devices import DeviceState, Kind, Plugged
from prohori.endpoint.service.looks import Looks
from prohori.schema import Event

RECORD_KIND = "devices"
LOG_SOURCE = "prohori-devices"
KEYBOARD = "prohori.device.keyboard"
CARD_LOCKED = "prohori.device.card_locked"
NEW = "prohori.device.new"
#: Less than the second between two ticks of the service, so that every tick looks.
EVERY = timedelta(milliseconds=500)
FIRST_DELAY = timedelta(seconds=3)
#: After a start of the PC some devices come late.
SETTLED = timedelta(seconds=60)
IN_ONE_RECORD = 200
MAX_EVENTS = 10


def _key(device: Plugged) -> str:
    return f"{device.kind.value}|{device.model}"


@dataclass
class DeviceWatch(Looks[DeviceState | None]):
    every: timedelta = EVERY
    first_delay: timedelta = FIRST_DELAY

    what: ClassVar[str] = "the devices"
    thread_name: ClassVar[str] = "prohori-devices"

    def __post_init__(self) -> None:
        super().__post_init__()
        #: Kind and model -> name; ``None`` before the first look.
        self.known: dict[str, str] | None = None

    def load(self, records: Iterable[dict[str, Any]]) -> None:
        """Replay the audit log."""
        for record in records:
            data = record.get("data")
            if record.get("kind") != RECORD_KIND or not isinstance(data, dict):
                continue
            if isinstance(data.get("devices"), dict):
                self.known = self.known or {}
                self.known.update({str(k): str(v) for k, v in data["devices"].items()})

    def _failed(self, error: str) -> None:
        self.latest = {"error": error}

    def _finish(self, _trigger: str, reading: DeviceState | None) -> None:
        now = self.clock()
        self.last_look = now
        if reading is None:
            return
        self.latest = {"time": now.isoformat(), "devices": len(reading.devices)}
        first, known = self.known is None, self.known or {}
        new = {_key(d): d for d in reading.devices if _key(d) not in known}
        if not new and not first:
            return
        self.known = {**known, **{key: device.name for key, device in new.items()}}
        keys = list(new)
        for at in range(0, max(len(keys), 1), IN_ONE_RECORD):
            self.record({"devices": {k: new[k].name for k in keys[at : at + IN_ONE_RECORD]}})
        if first:
            return
        running = now - self.started >= SETTLED
        events = [_event(d, now, running=running, locked=reading.locked) for d in new.values()]
        # Those with a rule of their own first, since only so many are told.
        events.sort(key=lambda event: event.event.action == NEW)
        if events:
            self.feed(events[:MAX_EVENTS])

    def status(self) -> dict[str, Any]:
        return dict(self.latest or {})


def _event(device: Plugged, now: datetime, *, running: bool, locked: bool | None) -> Event:
    action = NEW
    if running and device.kind is Kind.KEYBOARD:
        action = KEYBOARD
    elif running and device.kind is Kind.CARD and locked:
        action = CARD_LOCKED
    when = "while the PC was off or starting" if not running else "just now"
    screen = {True: "locked", False: "open", None: "not known"}[locked]
    words = f"new {device.kind.value} {device.model} ({device.name})"
    return Event.model_validate(
        {
            "timestamp": now,
            "log_source": LOG_SOURCE,
            "event": {"action": action, "category": "device", "outcome": "success"},
            "raw": f"{now.isoformat()} {words} {when}, screen {screen}",
            "extra": {
                "kind": device.kind.value,
                "model": device.model,
                "name": device.name,
                "when": when,
                "screen": screen,
            },
        }
    )
