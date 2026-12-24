# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The service notices new drivers and who vouches for them (step 72b, ADR-0136).

It compares the :mod:`~prohori.endpoint.drivers` Windows knows every :data:`EVERY`:

- **a driver nobody vouches for** was added, or took the place of another
  (``prohori.driver.unsigned``, PRH-DRV-002);
- **a known driver is signed by somebody new to this PC** (``prohori.driver.signer_changed``,
  PRH-DRV-003);
- **the first driver of a maker new to this PC** (``prohori.driver.new_maker``, PRH-DRV-004).

A signer that vouches for any driver already here is not new: updates move between the maker's own
signature and Microsoft's. The first look is a baseline.
"""

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, ClassVar

from prohori.endpoint.drivers import Driver
from prohori.endpoint.service.looks import Looks
from prohori.schema import Event

RECORD_KIND = "drivers"
LOG_SOURCE = "prohori-drivers"
UNSIGNED = "prohori.driver.unsigned"
SIGNER = "prohori.driver.signer_changed"
MAKER = "prohori.driver.new_maker"
EVERY = timedelta(minutes=5)
FIRST_DELAY = timedelta(seconds=60)
#: Drivers in one record of the audit log, which is limited in size.
IN_ONE_RECORD = 200
MAX_EVENTS = 10
_NOBODY = "?"


def _voucher(driver: Driver) -> str:
    """What is remembered of a driver: who signed it, or which file it is if nobody did."""
    return driver.signer[:120] or f"{_NOBODY}{driver.digest}"


@dataclass
class DriverWatch(Looks[list[Driver] | None]):
    every: timedelta = EVERY
    first_delay: timedelta = FIRST_DELAY

    what: ClassVar[str] = "the drivers"
    thread_name: ClassVar[str] = "prohori-drivers"

    def __post_init__(self) -> None:
        super().__post_init__()
        #: Name -> who vouches for it; ``None`` before the first look.
        self.known: dict[str, str] | None = None

    def load(self, records: Iterable[dict[str, Any]]) -> None:
        """Replay the audit log."""
        for record in records:
            data = record.get("data")
            if record.get("kind") != RECORD_KIND or not isinstance(data, dict):
                continue
            if isinstance(data.get("drivers"), dict):
                self.known = self.known or {}
                self.known.update({str(k): str(v) for k, v in data["drivers"].items()})

    def _failed(self, error: str) -> None:
        self.latest = {"error": error}

    def _finish(self, _trigger: str, reading: list[Driver] | None) -> None:
        now = self.clock()
        self.last_look = now
        if reading is None:
            return
        before = self.known
        seen = {driver.name.casefold()[:100]: driver for driver in reading}
        news = {
            name: _voucher(driver)
            for name, driver in seen.items()
            if before is None or before.get(name) != _voucher(driver)
        }
        self.latest = {
            "time": now.isoformat(),
            "drivers": len(seen),
            "unsigned": sum(not driver.signer for driver in seen.values()),
        }
        if not news:
            return
        # Kept although it is gone, so that a driver that comes and goes is told once.
        self.known = {**(before or {}), **news}
        names = list(news)
        for at in range(0, len(names), IN_ONE_RECORD):
            self.record({"drivers": {n: news[n] for n in names[at : at + IN_ONE_RECORD]}})
        if before is not None:
            events = list(self._judge(before, {name: seen[name] for name in news}, now))
            if events:
                self.feed(events[:MAX_EVENTS])

    def _judge(
        self, before: dict[str, str], news: dict[str, Driver], now: datetime
    ) -> Iterable[Event]:
        """The worst first, since only so many are told."""
        makers = {who for who in before.values() if not who.startswith(_NOBODY)}
        yield from (
            _event(UNSIGNED, now, driver, before.get(name, ""), "nobody vouches for")
            for name, driver in news.items()
            if not driver.signer
        )
        new_signer = {n: d for n, d in news.items() if d.signer and _voucher(d) not in makers}
        for name, driver in new_signer.items():
            if name in before:
                yield _event(SIGNER, now, driver, before[name], "another signer of")
        for name, driver in new_signer.items():
            if name not in before and _voucher(driver) not in makers:
                makers.add(_voucher(driver))
                yield _event(MAKER, now, driver, "", "a new maker of")

    def status(self) -> dict[str, Any]:
        return dict(self.latest or {})


def _event(action: str, now: datetime, driver: Driver, before: str, words: str) -> Event:
    before = "nobody" if before.startswith(_NOBODY) else before
    was = f", was {before}" if before else ""
    text = f"{words} the driver {driver.name}: {driver.signer or 'no signature'}{was}"
    return Event.model_validate(
        {
            "timestamp": now,
            "log_source": LOG_SOURCE,
            "event": {"action": action, "category": "admin", "outcome": "success"},
            "raw": f"{now.isoformat()} {text} ({driver.path})"[:4000],
            "extra": {
                "driver": driver.name[:200],
                "path": driver.path[:400],
                "signer": driver.signer,
                "before": before,
                "hash": driver.digest,
            },
        }
    )
