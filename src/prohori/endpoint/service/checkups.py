# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The daily checkup in the service, and the audit log checking itself (step 47c, ADR-0074).

- **When.** Once a few minutes after each start (a protection switched off while Prohori was
  stopped shows then), and again whenever a day has passed since the last run the audit log
  records; on request too (``checkup_run``), at most once every :data:`REQUEST_GAP`; and right
  after every fix or its undo, so that nobody is shown what was so before it.
- **On a thread of its own.** Reading the facts takes seconds (PowerShell starts once, as
  SYSTEM); the core's lock is taken only to compare, record and feed the result, so events go on
  being evaluated meanwhile.
- **What it records.** A ``checkup`` record with every check's status, the drops it alerted on,
  the ones it left out and why, and how the audit log checked out. The next run, after a
  restart too, compares with these records (:mod:`prohori.endpoint.checkup.watch`).
- **Alerts** are ordinary events fed to the rules: PRH-WIN-008 and PRH-WIN-009 for a protection
  that got weaker, PRH-WIN-010 when the audit log no longer verifies. A break is alerted once
  (the same first broken link is not alerted again the next day).
- **The audit log checks itself** (S2.7) with the key and checkpoint copy it signs with. The
  check runs without the core's lock; if it finds a problem it runs again under the lock before
  alerting, so a record being written at that moment is never taken for tampering.
- **Stopping.** The runner calls :meth:`Checkups.stop` before the last record is written; a run
  still reading then records nothing.
"""

import threading
from collections.abc import Callable, Iterable
from contextlib import AbstractContextManager
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from prohori.endpoint.audit.verify import Report
from prohori.endpoint.checkup import Facts, Result, attention_order, run_checks
from prohori.endpoint.checkup.fixes import FIXES
from prohori.endpoint.checkup.watch import (
    LIVE_EVENTS,
    audit_event,
    carry,
    drop_event,
    drops,
    rated,
)
from prohori.schema import Event

RECORD_KIND = "checkup"
#: Why a protection that got weaker is no alert: Prohori did it, because somebody asked.
OURS = "changed by prohori checkup fix"
#: How long after a start the first run waits (the sensors and the pipe come first).
FIRST_DELAY = timedelta(minutes=2)
#: How often it runs while the service runs.
EVERY = timedelta(days=1)
#: The shortest time between a finished run and one started on request.
REQUEST_GAP = timedelta(seconds=30)


class BusyError(Exception):
    """A run is going on, or one finished a moment ago."""


@dataclass
class Checkups:
    """The checkup runs of one service run."""

    collect: Callable[[], Facts]
    verify_audit: Callable[[], Report] | None
    record: Callable[[dict[str, Any]], str]
    feed: Callable[[list[Event]], None]
    lock: AbstractContextManager[Any]
    clock: Callable[[], datetime]
    every: timedelta = EVERY
    first_delay: timedelta = FIRST_DELAY
    request_gap: timedelta = REQUEST_GAP

    def __post_init__(self) -> None:
        self.started = self.clock()
        #: The last rated status of each check; ``None`` until a run was ever recorded.
        self.known: dict[str, str] | None = None
        self.last_run: datetime | None = None
        self.reported_break: str | None = None
        self.touched: set[str] = set()
        #: Fixes taken back whose effect shows only after a restart of the PC, so perhaps many
        #: runs from now; each excuses one drop.
        self.expected: set[str] = set()
        self.live_seen: set[str] = set()
        self.latest: dict[str, Any] | None = None
        self.ran_since_start = False
        self.stopping = False
        self._running: str | None = None
        self._again = False
        self._finished: datetime | None = None
        self._thread: threading.Thread | None = None
        self._guard = threading.Lock()

    # ------------------------------------------------------------------ what came before

    def load(self, records: Iterable[dict[str, Any]]) -> None:
        """Replay the audit log: earlier runs, and fixes made since the last one."""
        for record in records:
            kind, data = record.get("kind"), record.get("data")
            if not isinstance(data, dict):
                continue
            if kind == RECORD_KIND:
                statuses = data.get("statuses")
                if isinstance(statuses, dict):
                    self.known = carry(self.known or {}, statuses)
                    self.touched.clear()
                skipped = data.get("skipped")
                if isinstance(skipped, dict):
                    self.expected -= {k for k, why in skipped.items() if why == OURS}
                audit = data.get("audit")
                if isinstance(audit, dict) and isinstance(audit.get("reported"), str):
                    self.reported_break = audit["reported"]
                self.last_run = _time(record.get("time")) or self.last_run
            elif kind == "hardening" and isinstance(data.get("fix"), str):
                self.note_fix(data["fix"], undone=data.get("phase") == "undo_intent")

    def note_fix(self, fix_id: str, *, undone: bool = False) -> None:
        """Prohori changed this check's settings (a fix or its undo): its next change is ours."""
        self.touched.add(fix_id)
        self.expected.discard(fix_id)
        fix = FIXES.get(fix_id)
        if undone and fix is not None and fix.restart:
            self.expected.add(fix_id)

    def again(self) -> None:
        """Look again soon, also if a run is going on: it may have read what was so before."""
        self._again = True

    def note_events(self, events: Iterable[Event]) -> None:
        """Live events that already alert on a check (Defender's 5001)."""
        for event in events:
            check = LIVE_EVENTS.get(event.event.action)
            if check is not None:
                self.live_seen.add(check)

    # ------------------------------------------------------------------ running

    @property
    def running(self) -> str | None:
        """What started the run going on (``start``, ``daily``, ``request``), if one is."""
        return self._running

    def due(self, now: datetime) -> str | None:
        if self._running is not None or self.stopping:
            return None
        if self._again:
            return "fix"
        if not self.ran_since_start:
            return "start" if now - self.started >= self.first_delay else None
        if self.last_run is not None and now - self.last_run >= self.every:
            return "daily"
        return None

    def tick(self, now: datetime) -> None:
        """Start a run when one is due (called about once a second)."""
        trigger = self.due(now)
        if trigger is not None:
            self.start(trigger)

    def request(self) -> dict[str, Any]:
        """Start a run now; raises :class:`BusyError` while one runs or just finished."""
        if self._running is not None:
            msg = "a checkup is running; ask again when it has finished"
            raise BusyError(msg)
        if self._finished is not None and self.clock() - self._finished < self.request_gap:
            seconds = int(self.request_gap.total_seconds())
            msg = f"a checkup finished less than {seconds} s ago; its result is shown"
            raise BusyError(msg)
        self.start("request")
        return {"running": "request"}

    def start(self, trigger: str) -> None:
        """Run on a thread of its own."""
        with self._guard:
            if self._running is not None or self.stopping:
                return
            self._running = trigger
            self.ran_since_start = True
            self._thread = threading.Thread(
                target=self.run, args=(trigger,), name="prohori-checkup", daemon=True
            )
            self._thread.start()

    def run(self, trigger: str) -> None:
        """Read, compare, record and alert. The reading holds no lock."""
        self._running = trigger
        self.ran_since_start = True
        self._again = False
        before = set(self.touched)  # what is changed from now on, this run may not have seen
        try:
            facts: Facts | None = None
            results: list[Result] = []
            error: str | None = None
            try:
                facts = self.collect()
                results = run_checks(facts)
            except Exception as failure:  # a failed read is recorded, never a failed service
                error = f"{type(failure).__name__}: {str(failure)[:200]}"
            report = self._verify()
            if report is not None and not report.ok:
                with self.lock:  # no record is half-written while this one runs
                    report = self._verify()
            with self.lock:
                if self.stopping:
                    return
                self._finish(trigger, facts, results, error, report, before)
        finally:
            self._running = None
            self._finished = self.clock()

    def _verify(self) -> Report | None:
        if self.verify_audit is None:
            return None
        try:
            return self.verify_audit()
        except Exception:  # an unreadable folder: recorded as not checked, never a failed run
            return None

    def _finish(
        self,
        trigger: str,
        facts: Facts | None,
        results: list[Result],
        error: str | None,
        report: Report | None,
        before: set[str],
    ) -> None:
        at = self.clock()
        found, skipped = drops(self.known, results) if facts is not None else ([], {})
        alerted = []
        for drop in found:
            if drop.check in self.touched | self.expected:
                skipped[drop.check] = OURS
                self.expected.discard(drop.check)
            elif drop.check in self.live_seen:
                skipped[drop.check] = "already alerted from Defender's own event"
            else:
                alerted.append(drop)
        events = [drop_event(d, at) for d in alerted]
        audit = self._audit_part(report)
        if audit.get("alert"):
            problem = report.problems[0] if report is not None and report.problems else None
            if problem is not None:
                events.append(audit_event(problem.message, problem.seq, problem.last_good, at))
        data: dict[str, Any] = {"trigger": trigger, "audit": audit}
        if facts is not None:
            statuses = rated(results)
            data.update(
                {
                    "elevated": facts.elevated,
                    "statuses": statuses,
                    "alerted": [d.as_dict() for d in alerted],
                    "skipped": skipped,
                }
            )
        if error is not None:
            data["error"] = error
        time = self.record(data)
        if facts is not None:
            self.known = carry(self.known or {}, rated(results))
            self.touched -= before
            self.live_seen.clear()
            self.last_run = _time(time) or at
        self.latest = {
            "time": time,
            "trigger": trigger,
            "error": error,
            "elevated": facts.elevated if facts is not None else None,
            "windows": facts.describe() if facts is not None else None,
            "system": facts.system.value if facts is not None else None,
            "windows_info": facts.windows.as_dict() if facts is not None else None,
            "results": [r.as_dict() for r in results],
            "attention": [r.id for r in attention_order(results)],
            "alerted": [d.as_dict() for d in alerted],
            "skipped": skipped,
            "audit": audit,
        }
        if events:
            self.feed(events)

    def _audit_part(self, report: Report | None) -> dict[str, Any]:
        if report is None:
            return {"ok": None}
        if report.ok:
            return {"ok": True, "records": report.records}
        problem = report.problems[0]
        key = f"{problem.seq}:{problem.last_good}:{problem.message}"
        part: dict[str, Any] = {
            "ok": False,
            "records": report.records,
            "problem": problem.message,
            "seq": problem.seq,
            "last_good": problem.last_good,
            "reported": key,
            "alert": key != self.reported_break,
        }
        self.reported_break = key
        return part

    # ------------------------------------------------------------------ stopping and status

    def stop(self) -> None:
        """No run records anything from now on (call under the core's lock)."""
        self.stopping = True

    def wait(self, timeout: float | None = None) -> None:
        thread = self._thread
        if thread is not None:
            thread.join(timeout)

    def status(self) -> dict[str, Any]:
        latest = self.latest
        soon = "fix" if self._again and not self.stopping else None
        return {
            "running": self._running or soon,
            "last_run": self.last_run.isoformat() if self.last_run else None,
            "attention": len(latest["attention"]) if latest else None,
            "audit_ok": latest["audit"].get("ok") if latest else None,
        }


def _time(text: object) -> datetime | None:
    if not isinstance(text, str):
        return None
    try:
        return datetime.fromisoformat(text)
    except ValueError:
        return None
