# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Looks the service takes by itself: a while after each start, then every so often, and on request.

:class:`Looks` holds what they share: when one is due, that only one runs at a time, on a thread
of its own, without the core's lock while it reads. What a look reads, and what it records and
alerts, is the subclass's (:mod:`.agentwatch`, :mod:`.extensionwatch`).
"""

import contextlib
import threading
from collections.abc import Callable
from contextlib import AbstractContextManager
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, ClassVar, Generic, TypeVar

from prohori.schema import Event

R = TypeVar("R")
#: The shortest time between a finished look and one started on request.
REQUEST_GAP = timedelta(seconds=30)


class BusyError(Exception):
    """A look is going on, or one finished a moment ago."""


@dataclass
class Looks(Generic[R]):
    """The looks of one kind in one service run."""

    look: Callable[[], R]
    record: Callable[[dict[str, Any]], str]
    feed: Callable[[list[Event]], None]
    lock: AbstractContextManager[Any]
    clock: Callable[[], datetime]
    every: timedelta
    first_delay: timedelta
    request_gap: timedelta = REQUEST_GAP

    #: What is looked at, in the words of a message.
    what: ClassVar[str] = ""
    thread_name: ClassVar[str] = ""

    def __post_init__(self) -> None:
        self.started = self.clock()
        self.latest: dict[str, Any] | None = None
        self.last_look: datetime | None = None
        self.looked_since_start = False
        self.stopping = False
        self._running: str | None = None
        self._finished: datetime | None = None
        self._thread: threading.Thread | None = None
        self._guard = threading.Lock()

    def _failed(self, error: str) -> R:
        """The reading that stands for a look that raised."""
        raise NotImplementedError

    def _finish(self, trigger: str, reading: R) -> None:
        """Compare, record and alert (called under the core's lock)."""
        raise NotImplementedError

    @property
    def running(self) -> str | None:
        return self._running

    def due(self, now: datetime) -> str | None:
        if self._running is not None or self.stopping:
            return None
        if not self.looked_since_start:
            return "start" if now - self.started >= self.first_delay else None
        if self.last_look is not None and now - self.last_look >= self.every:
            return "every"
        return None

    def tick(self, now: datetime) -> None:
        trigger = self.due(now)
        if trigger is not None:
            self.start(trigger)

    def soon(self) -> None:
        """Look again after the first delay, as after a start: the PC just woke up."""
        self.started = self.clock()
        self.looked_since_start = False

    def request(self) -> dict[str, Any]:
        if self._running is not None:
            msg = f"a look at {self.what} is running; ask again when it has finished"
            raise BusyError(msg)
        if self._finished is not None and self.clock() - self._finished < self.request_gap:
            seconds = int(self.request_gap.total_seconds())
            msg = f"{self.what} were looked at less than {seconds} s ago; that look is shown"
            raise BusyError(msg)
        self.start("request")
        return {"running": "request"}

    def start(self, trigger: str) -> None:
        with self._guard:
            if self._running is not None or self.stopping:
                return
            self._running = trigger
            self.looked_since_start = True
            self._thread = threading.Thread(
                target=self.run, args=(trigger,), name=self.thread_name, daemon=True
            )
            self._thread.start()

    def run(self, trigger: str) -> None:
        """Read (no lock), then compare, record and alert (under the core's lock)."""
        self._running = trigger
        self.looked_since_start = True
        try:
            try:
                reading = self.look()
            except Exception as failure:  # a failed read is recorded, never a failed service
                reading = self._failed(f"{type(failure).__name__}: {str(failure)[:200]}")
            with self.lock:
                if not self.stopping:
                    self._finish_safely(trigger, reading)
        finally:
            self._running = None
            self._finished = self.clock()

    def _finish_safely(self, trigger: str, reading: R) -> None:
        """A look that cannot be finished counts as one that failed: the next comes in its time."""
        try:
            self._finish(trigger, reading)
        except Exception as failure:
            error = f"{type(failure).__name__}: {str(failure)[:200]}"
            with contextlib.suppress(Exception):  # it may be the audit log that fails
                self._record_error(trigger, error)

    def _record_error(self, trigger: str, error: str) -> None:
        self.last_look = self.clock()
        self.latest = {"time": self.last_look.isoformat(), "trigger": trigger, "error": error}
        self.record({"trigger": trigger, "error": error})

    def stop(self) -> None:
        """No look records anything from now on (call under the core's lock)."""
        self.stopping = True

    def wait(self, timeout: float | None = None) -> None:
        thread = self._thread
        if thread is not None:
            thread.join(timeout)
