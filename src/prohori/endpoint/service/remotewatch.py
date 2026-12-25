# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Tells when a program for remote access runs on this PC for the first time (step 84a, ADR-0162).

Support staff use such programs every day, and scammers talk people into installing the same ones.
Prohori cannot tell who is at the other end. It can say that the program is new here, at the moment
it starts, when the caller may still be on the telephone.

A renamed program is known by the names its maker wrote into it: Sysmon tells them, or they are read
from the file.

What was seen before is kept in the audit log. What runs when Prohori begins to watch is not told.
"""

from collections.abc import Callable, Iterable
from datetime import datetime
from typing import Any

from prohori.endpoint.lookback.remote import MadeAs, remote_tool, renamed
from prohori.endpoint.os import ProcessEntry
from prohori.schema import Event

RECORD_KIND = "remote_access"
ACTION = "prohori.remote_access.first"
_SYSMON_NAMES = ("product", "original_file_name", "description")


class RemoteWatch:
    def __init__(
        self,
        record: Callable[[dict[str, Any]], object],
        clock: Callable[[], datetime],
        made_as: MadeAs = lambda _path: (),
    ) -> None:
        self._record = record
        self._made_as = made_as
        self._clock = clock
        #: Products seen here; ``None`` until what runs was listed once.
        self.known: set[str] | None = None

    def load(self, records: Iterable[dict[str, Any]]) -> None:
        for record in records:
            data = record.get("data")
            if record.get("kind") == RECORD_KIND and isinstance(data, dict):
                self.known = (self.known or set()) | {str(p) for p in data.get("products") or []}

    def seed(self, running: Iterable[ProcessEntry]) -> None:
        """What runs at the first start of Prohori was there before it."""
        if self.known is None:
            programs = {e.executable or e.name for e in running}
            self.known = {p for name in programs if (p := self._product(name))}
            self._record({"products": sorted(self.known), "baseline": True})

    def feed(self, events: list[Event]) -> list[Event]:
        """``events``, and after each first start of such a program one more."""
        out: list[Event] = []
        for event in events:
            out.append(event)
            if event.event.action != "process.created" or event.process is None:
                continue
            program = event.process.executable or event.process.name or ""
            product = self._product(program, event)
            if product is None or self.known is None or product in self.known:
                continue
            self.known.add(product)
            self._record({"products": [product]})
            out.append(_first(event, product, renamed(program)))
        return out

    def _product(self, program: str, event: Event | None = None) -> str | None:
        told = (event.extra.get(key) for key in _SYSMON_NAMES) if event else ()
        names = [str(name) for name in told if name]
        return remote_tool(program, names) or remote_tool(program, self._made_as(program))


def _first(event: Event, product: str, other_name: str) -> Event:
    return Event.model_validate(
        {
            "timestamp": event.timestamp,
            "log_source": "prohori",
            "event": {"action": ACTION, "category": "process", "outcome": "success"},
            "process": event.process.model_dump(mode="json") if event.process else None,
            "user": event.user.model_dump(mode="json") if event.user else {},
            "extra": {"product": product, **({"named": other_name} if other_name else {})},
            "raw": f"{ACTION} {product} {event.id}",
        }
    )
