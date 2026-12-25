# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The action-velocity breaker: how many changing calls each agent session made, and pauses.

A session that makes more changing calls than the limit within the window is paused: every
changing call it makes after that is refused until the user runs ``prohori guard resume``.
A runaway agent (a loop rewriting files, a mistake repeated across a folder) is stopped after a
few seconds instead of after the damage is done (S3.7).

State is a SQLite database in ``~/.prohori/guard`` in the home folder. Claude Code runs the
hooks of parallel tool calls in separate processes, so each check counts and records inside one
``BEGIN IMMEDIATE`` transaction: two calls cannot both see a count just under the limit.

A database that cannot be read is moved aside and a new one started (:class:`BreakerResetError`
says so, and the hook asks about that one call); one that stays locked raises
:class:`BreakerBusyError`, and the hook asks. Neither turns the guard off.
"""

import sqlite3
import time
from collections.abc import Callable
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path

from prohori.endpoint.guard import tokens

#: How long to wait for another hook's transaction before giving up.
BUSY_TIMEOUT_SECONDS = 5.0
#: How the reason of a pause begins that refuses every call: only that ends the spending.
BUDGET = "the limit of tokens"
_SCHEMA = """
CREATE TABLE IF NOT EXISTS actions (session TEXT NOT NULL, at REAL NOT NULL);
CREATE INDEX IF NOT EXISTS actions_session_at ON actions (session, at);
CREATE TABLE IF NOT EXISTS pauses (
    session TEXT PRIMARY KEY, since REAL NOT NULL, reason TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS budgets (
    session TEXT PRIMARY KEY, changes INTEGER NOT NULL, tokens INTEGER NOT NULL,
    offset INTEGER NOT NULL, last TEXT NOT NULL, since REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS folders (
    session TEXT PRIMARY KEY, folder TEXT NOT NULL, since REAL NOT NULL
);
"""
#: A session's first folder is kept this long (step 53b).
FOLDER_DAYS = 30


class BreakerBusyError(Exception):
    """The breaker's database stayed locked; this call could not be counted."""


class BreakerResetError(Exception):
    """The breaker's database could not be read; it was moved aside and a new one started."""


@dataclass(frozen=True)
class Pause:
    session: str
    since: float
    reason: str

    @property
    def everything(self) -> bool:
        """Whether calls that change nothing are refused as well."""
        return self.reason.startswith(BUDGET)


@dataclass(frozen=True)
class Budget:
    """What one session may use before the user is asked; ``None``: no limit."""

    changes: int | None = None
    tokens: int | None = None

    @property
    def any(self) -> bool:
        return self.changes is not None or self.tokens is not None


@dataclass(frozen=True)
class SessionCount:
    session: str
    recent: int
    paused: Pause | None


class Breaker:
    def __init__(
        self, file: Path, limit: int, window_seconds: float, limits: Budget | None = None
    ) -> None:
        self.file = file
        self.limit = limit
        self.window = window_seconds
        self.limits = limits or Budget()

    def _connect(self) -> sqlite3.Connection:
        self.file.parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(self.file, timeout=BUSY_TIMEOUT_SECONDS, isolation_level=None)
        try:
            connection.executescript(_SCHEMA)
        except BaseException:
            connection.close()  # Windows cannot move a file that is still open
            raise
        return connection

    def _run(self, work: Callable[[sqlite3.Connection], object]) -> object:
        try:
            with closing(self._connect()) as db:
                return work(db)
        except sqlite3.OperationalError as exc:
            if "locked" in str(exc) or "busy" in str(exc):
                raise BreakerBusyError(str(exc)) from None
            self._set_aside()
            raise BreakerResetError(str(exc)) from None
        except sqlite3.DatabaseError as exc:
            self._set_aside()
            raise BreakerResetError(str(exc)) from None

    def _set_aside(self) -> None:
        if self.file.exists():
            self.file.replace(self.file.with_name(f"{self.file.name}.broken-{int(time.time())}"))

    def check(
        self,
        session: str,
        changes: bool,
        now: float | None = None,
        transcript: Path | None = None,
    ) -> Pause | None:
        """Record a changing call and return the session's pause, if it is (or now becomes) paused.

        A call that changes nothing is not counted, but a paused session's pause is still
        returned so the caller can say so.
        """
        moment = time.time() if now is None else now

        def work(db: sqlite3.Connection) -> Pause | None:
            db.execute("BEGIN IMMEDIATE")
            try:
                row = db.execute(
                    "SELECT since, reason FROM pauses WHERE session = ?", (session,)
                ).fetchone()
                if row is not None:
                    db.execute("COMMIT")
                    return Pause(session, row[0], row[1])
                spent = self._spend(db, session, changes, transcript, moment)
                if spent is not None:
                    db.execute(
                        "INSERT INTO pauses VALUES (?, ?, ?)", (session, moment, spent.reason)
                    )
                if not changes or spent is not None:
                    db.execute("COMMIT")
                    return spent
                db.execute("INSERT INTO actions VALUES (?, ?)", (session, moment))
                db.execute("DELETE FROM actions WHERE at < ?", (moment - 2 * self.window,))
                (count,) = db.execute(
                    "SELECT COUNT(*) FROM actions WHERE session = ? AND at > ?",
                    (session, moment - self.window),
                ).fetchone()
                pause = None
                if count > self.limit:
                    reason = (
                        f"{count} changing calls in {self.window:g} s, more than the limit of "
                        f"{self.limit}"
                    )
                    db.execute("INSERT INTO pauses VALUES (?, ?, ?)", (session, moment, reason))
                    pause = Pause(session, moment, reason)
                db.execute("COMMIT")
                return pause
            except BaseException:
                db.execute("ROLLBACK")
                raise

        result = self._run(work)
        return result if isinstance(result, Pause) else None

    def _spend(
        self,
        db: sqlite3.Connection,
        session: str,
        changes: bool,
        transcript: Path | None,
        moment: float,
    ) -> Pause | None:
        """Count what the session uses, and say so when it is over a limit."""
        if not self.limits.any:
            return None
        db.execute("DELETE FROM budgets WHERE since < ?", (moment - FOLDER_DAYS * 86400,))
        row = db.execute(
            "SELECT changes, tokens, offset, last FROM budgets WHERE session = ?", (session,)
        ).fetchone()
        changed, used, offset, last = row or (0, 0, 0, "")
        changed += changes
        if self.limits.tokens is not None and transcript is not None:
            found = tokens.read(transcript, offset, last)
            used, offset, last = used + found.tokens, found.offset, found.last
        db.execute(
            "INSERT OR REPLACE INTO budgets VALUES (?, ?, ?, ?, ?, ?)",
            (session, changed, used, offset, last, moment),
        )
        if self.limits.tokens is not None and used > self.limits.tokens:
            reason = f"{BUDGET}: {used:,} used, {self.limits.tokens:,} allowed for a session"
            return Pause(session, moment, reason)
        if self.limits.changes is not None and changed > self.limits.changes:
            reason = f"more than the {self.limits.changes} changing calls a session may make"
            return Pause(session, moment, reason)
        return None

    def first_folder(self, session: str, folder: str, now: float | None = None) -> str:
        """The folder ``session`` started in: ``folder`` when it is new, else the one recorded
        (the project folder of step 53b)."""
        moment = time.time() if now is None else now

        def work(db: sqlite3.Connection) -> str:
            db.execute("BEGIN IMMEDIATE")
            try:
                db.execute("DELETE FROM folders WHERE since < ?", (moment - FOLDER_DAYS * 86400,))
                db.execute(
                    "INSERT OR IGNORE INTO folders VALUES (?, ?, ?)", (session, folder, moment)
                )
                (found,) = db.execute(
                    "SELECT folder FROM folders WHERE session = ?", (session,)
                ).fetchone()
                db.execute("COMMIT")
                return str(found)
            except BaseException:
                db.execute("ROLLBACK")
                raise

        result = self._run(work)
        return result if isinstance(result, str) else folder

    def resume(self, session: str | None = None) -> int:
        """End one session's pause, or every pause; how many ended."""

        def work(db: sqlite3.Connection) -> int:
            if session is None:
                cursor = db.execute("DELETE FROM pauses")
                db.execute("DELETE FROM actions")
                db.execute("UPDATE budgets SET changes = 0, tokens = 0")
            else:
                cursor = db.execute("DELETE FROM pauses WHERE session = ?", (session,))
                db.execute("DELETE FROM actions WHERE session = ?", (session,))
                # As much again: what was used is not forgotten twice, so the offset stays.
                db.execute(
                    "UPDATE budgets SET changes = 0, tokens = 0 WHERE session = ?", (session,)
                )
            return cursor.rowcount

        result = self._run(work)
        return result if isinstance(result, int) else 0

    def reset(self) -> None:
        """Start again with an empty database (works when it cannot be read at all)."""
        self._set_aside()

    def sessions(self, now: float | None = None) -> list[SessionCount]:
        """Each session seen in the last two windows or paused, with its recent count."""
        moment = time.time() if now is None else now

        def work(db: sqlite3.Connection) -> list[SessionCount]:
            pauses = {
                row[0]: Pause(row[0], row[1], row[2])
                for row in db.execute("SELECT session, since, reason FROM pauses")
            }
            counts = dict(
                db.execute(
                    "SELECT session, COUNT(*) FROM actions WHERE at > ? GROUP BY session",
                    (moment - self.window,),
                ).fetchall()
            )
            names = sorted(set(pauses) | set(counts))
            return [SessionCount(n, int(counts.get(n, 0)), pauses.get(n)) for n in names]

        result = self._run(work)
        return result if isinstance(result, list) else []
