# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Security fixes run by the service (step 47b, ADR-0072).

A fix can take a minute (an optional feature, several PowerShell calls, the check run again
afterwards), much longer than one pipe request may take, and the service must keep evaluating
events meanwhile. So ``checkup_fix`` only **starts** a job on a thread of its own and answers at
once with its number; the client then asks ``checkup_fixes`` (read-only) until the job is
finished. One job runs at a time. The job holds no lock while it works: it takes the core's lock
only to write each ``hardening`` record and update the journal, so ``status`` stays consistent.
"""

import itertools
import threading
from collections.abc import Callable
from contextlib import AbstractContextManager
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from prohori.endpoint.checkup.fixes import (
    Fix,
    Fixer,
    Hardener,
    Journal,
    Outcome,
    Record,
    Result,
    Verify,
)
from prohori.endpoint.extensions.block import find_fix

#: How many finished jobs ``checkup_fixes`` shows.
KEEP_JOBS = 20


class BusyError(Exception):
    """A fix is already running."""


def _fix(fix_id: str) -> Fix:
    fix = find_fix(fix_id)
    if fix is None:
        raise KeyError(fix_id)
    return fix


@dataclass
class Job:
    number: int
    fix: str
    undo: bool
    user: str | None
    started: str
    finished: str | None = None
    result: Result | None = None

    @property
    def running(self) -> bool:
        return self.finished is None

    def as_dict(self) -> dict[str, Any]:
        return {
            "job": self.number,
            "fix": self.fix,
            "undo": self.undo,
            "user": self.user,
            "started": self.started,
            "finished": self.finished,
            "running": self.running,
            "result": self.result.as_dict() if self.result is not None else None,
        }


@dataclass
class Hardening:
    """The fix jobs of one service run, and the journal of fixes in effect."""

    hardener: Hardener
    verify: Verify
    record: Record
    journal: Journal
    lock: AbstractContextManager[Any]
    clock: Callable[[], datetime]
    #: Told after every job, however it ended, before the job counts as finished.
    after: Callable[[], None] = lambda: None
    jobs: list[Job] = field(default_factory=list)
    _numbers: "itertools.count[int]" = field(default_factory=lambda: itertools.count(1))
    _guard: threading.Lock = field(default_factory=threading.Lock)
    _thread: threading.Thread | None = None

    def __post_init__(self) -> None:
        self.fixer = Fixer(self.hardener, self.record, self.verify, self.journal, lock=self.lock)

    def running(self) -> Job | None:
        return next((j for j in self.jobs if j.running), None)

    def start(self, fix_id: str, *, undo: bool, user: str | None) -> Job:
        """Start a job; raises ``KeyError`` for an unknown fix and :class:`BusyError`."""
        fix = _fix(fix_id)
        with self._guard:
            if self.running() is not None:
                msg = "another fix is running; wait for it to finish"
                raise BusyError(msg)
            job = Job(next(self._numbers), fix.id, undo, user, self.clock().isoformat())
            self.jobs.append(job)
            del self.jobs[:-KEEP_JOBS]
            self._thread = threading.Thread(
                target=self._run, args=(job,), name=f"prohori-fix-{job.number}", daemon=True
            )
            self._thread.start()
        return job

    def _run(self, job: Job) -> None:
        fix = _fix(job.fix)
        try:
            job.result = self.fixer.undo(fix) if job.undo else self.fixer.apply(fix)
        except Exception as error:
            detail = f"{type(error).__name__}: {str(error)[:200]}"
            job.result = Result(fix.id, Outcome.FAILED, detail)
        finally:
            self.after()
            job.finished = self.clock().isoformat()

    def wait(self, timeout: float | None = None) -> None:
        """Wait for the running job (tests and shutdown)."""
        thread = self._thread
        if thread is not None:
            thread.join(timeout)

    def status(self) -> dict[str, Any]:
        with self.lock:
            return {
                "running": (job.as_dict() if (job := self.running()) is not None else None),
                "jobs": [j.as_dict() for j in self.jobs],
                "in_effect": [a.as_dict() for a in self.journal.in_effect()],
            }
