# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The session log: every command and change an agent asked for, kept on this PC (step 54a).

The audit log needs the Prohori service and holds only calls that change something, connect
somewhere or are refused. The guard's hook also writes this log, with or without a service, so
``prohori agents session ID`` can tell what a session did:

- before the call, what was asked for and the guard's answer (:meth:`SessionLog.record`), with
  every secret the scanner finds replaced, as in the audit record;
- after the call, whether it ran or failed and what it left (:meth:`SessionLog.finish`), where
  the agent has a hook that runs afterwards (Claude Code).

It is a SQLite database in ``~/.prohori/guard``, a folder the guard keeps agents out of. Unlike
the audit log it is not signed: a program running as the user could change it. Rows are removed
after the days snapshots are kept, and above :data:`MAX_ROWS`, the oldest first.

Writing never holds up or stops a call: a database that is locked loses the row, and one that
cannot be read is moved aside and started again.
"""

import json
import sqlite3
import time
from collections.abc import Callable, Mapping
from contextlib import closing
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, TypeVar

from prohori.endpoint.guard import staging

FILE_NAME = "sessions.db"
#: A hook waits this long for other hooks' writes, then goes on without the row. Agents allow a
#: hook 30 seconds or more; with one second, one of nine at once lost its row on a slow disk.
BUSY_TIMEOUT_SECONDS = 5.0
MAX_ROWS = 50_000
#: Old rows are looked for once per this many rows written.
PRUNE_EVERY = 200
_SCHEMA = """
CREATE TABLE IF NOT EXISTS calls (
    id INTEGER PRIMARY KEY,
    session TEXT NOT NULL,
    call TEXT NOT NULL,
    at REAL NOT NULL,
    data TEXT NOT NULL,
    ended REAL,
    result TEXT NOT NULL DEFAULT '',
    left TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS calls_session ON calls (session, call);
CREATE INDEX IF NOT EXISTS calls_at ON calls (at);
"""
T = TypeVar("T")


@dataclass(frozen=True)
class Row:
    """One tool call. ``result`` is ``ran``, ``failed``, ``started`` (in the background) or
    empty: no hook ran after it. ``left`` says, per target, how the call left it (``unchanged``,
    ``missing`` or ``changed``)."""

    session: str
    at: float
    data: dict[str, Any]
    call: str = ""
    ended: float | None = None
    result: str = ""
    left: dict[str, str] = field(default_factory=dict)


class SessionLog:
    def __init__(self, root: Path | None = None) -> None:
        self.file = (root or staging.default_root()) / FILE_NAME

    def _connect(self) -> sqlite3.Connection:
        self.file.parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(self.file, timeout=BUSY_TIMEOUT_SECONDS, isolation_level=None)
        try:
            connection.execute("PRAGMA synchronous = NORMAL")
            connection.executescript(_SCHEMA)
        except BaseException:
            connection.close()  # Windows cannot move a file that is still open
            raise
        return connection

    def _write(self, work: Callable[[sqlite3.Connection], T]) -> T | None:
        """Run ``work``; ``None`` when the database is locked, unreadable or cannot be made."""
        try:
            with closing(self._connect()) as db:
                return work(db)
        except sqlite3.OperationalError:  # locked, or the disk is full: this row is lost
            return None
        except sqlite3.DatabaseError:
            self._set_aside()
            return None
        except OSError:
            return None

    def _set_aside(self) -> None:
        broken = self.file.with_name(f"{self.file.name}.broken-{int(time.time())}")
        try:
            self.file.replace(broken)
        except OSError:
            return  # another hook has it open; the next one moves it

    def record(
        self,
        session: str,
        call: str,
        data: Mapping[str, Any],
        *,
        keep_days: int,
        now: float | None = None,
    ) -> None:
        """Add a call; ``call`` is the agent's id for it (empty: it cannot be finished)."""
        moment = time.time() if now is None else now
        text = json.dumps(data)

        def work(db: sqlite3.Connection) -> int:
            cursor = db.execute(
                "INSERT INTO calls (session, call, at, data) VALUES (?, ?, ?, ?)",
                (session, call, moment, text),
            )
            number = cursor.lastrowid or 0
            if number % PRUNE_EVERY == 0:
                db.execute("DELETE FROM calls WHERE at < ?", (moment - keep_days * 86400,))
                db.execute("DELETE FROM calls WHERE id <= ?", (number - MAX_ROWS,))
            return number

        self._write(work)

    def snapshot_of(self, session: str, call: str) -> str | None:
        """The snapshot taken before a call, if any."""
        if not self.file.exists():
            return None

        def work(db: sqlite3.Connection) -> str | None:
            found = db.execute(
                "SELECT data FROM calls WHERE session = ? AND call = ? ORDER BY id DESC LIMIT 1",
                (session, call),
            ).fetchone()
            snapshot = json.loads(found[0]).get("snapshot") if found else None
            return snapshot if isinstance(snapshot, str) else None

        return self._write(work)

    def finish(
        self,
        session: str,
        call: str,
        result: str,
        left: Mapping[str, str],
        now: float | None = None,
    ) -> None:
        """Say how a recorded call ended."""
        moment = time.time() if now is None else now

        def work(db: sqlite3.Connection) -> int:
            return db.execute(
                "UPDATE calls SET ended = ?, result = ?, left = ? WHERE session = ? AND call = ?",
                (moment, result, json.dumps(left), session, call),
            ).rowcount

        if self.file.exists():
            self._write(work)

    def rows(self) -> list[Row]:
        """Every call, oldest first. Raises ``sqlite3.Error`` when the log cannot be read."""
        if not self.file.exists():
            return []
        with closing(self._connect()) as db:
            found = db.execute(
                "SELECT session, call, at, data, ended, result, left FROM calls ORDER BY at, id"
            ).fetchall()
        rows = []
        for session, call, at, data, ended, result, left in found:
            try:
                rows.append(
                    Row(session, at, dict(json.loads(data)), call, ended, result, json.loads(left))
                )
            except (ValueError, TypeError):
                continue  # not a row this program wrote
        return rows
