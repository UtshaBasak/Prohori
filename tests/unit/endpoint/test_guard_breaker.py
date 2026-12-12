# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The action-velocity breaker: counting, pausing, parallel calls, a broken record."""

import json
import sqlite3
import threading
from contextlib import closing
from pathlib import Path
from typing import Any

import pytest

from prohori.endpoint.guard import state as state_module
from prohori.endpoint.guard.hook import Context, answer
from prohori.endpoint.guard.paths import Environment
from prohori.endpoint.guard.state import Breaker, BreakerBusyError, BreakerResetError

ENV = Environment(cwd="C:\\Users\\me\\proj", home="C:\\Users\\me")
T0 = 1_800_000_000.0


def _breaker(tmp_path: Path, limit: int = 5, window: float = 60.0) -> Breaker:
    return Breaker(tmp_path / "breaker.db", limit, window)


def test_trips_above_the_limit_and_stays_paused(tmp_path: Path) -> None:
    breaker = _breaker(tmp_path)
    for second in range(5):
        assert breaker.check("s1", changes=True, now=T0 + second) is None
    pause = breaker.check("s1", changes=True, now=T0 + 5)
    assert pause is not None
    assert pause.reason == "6 changing calls in 60 s, more than the limit of 5"
    # Still paused later, for changing and other calls alike; other sessions are not.
    assert breaker.check("s1", changes=False, now=T0 + 3600) == pause
    assert breaker.check("s2", changes=True, now=T0 + 6) is None


def test_calls_that_change_nothing_and_old_calls_do_not_count(tmp_path: Path) -> None:
    breaker = _breaker(tmp_path)
    for second in range(50):
        assert breaker.check("s", changes=False, now=T0 + second) is None
    for minute in range(10):
        assert breaker.check("s", changes=True, now=T0 + 61 * minute) is None


def test_resume_and_sessions(tmp_path: Path) -> None:
    breaker = _breaker(tmp_path, limit=1)
    breaker.check("a", changes=True, now=T0)
    breaker.check("a", changes=True, now=T0 + 1)
    breaker.check("b", changes=True, now=T0 + 1)
    listed = {s.session: s for s in breaker.sessions(now=T0 + 2)}
    assert listed["a"].paused is not None
    assert (listed["b"].recent, listed["b"].paused) == (1, None)
    assert breaker.resume("a") == 1
    assert breaker.check("a", changes=True, now=T0 + 3) is None
    breaker.check("b", changes=True, now=T0 + 3)
    assert breaker.resume() == 1
    assert breaker.sessions(now=T0 + 4) == []


def test_parallel_calls_are_counted_exactly(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Hooks of parallel tool calls run at once: no call is lost and the pause is set once.
    Eight threads hammering one file can wait longer than a real burst of hooks on a slow CI
    machine, so the wait for the lock is raised here (one that runs out is tested below)."""
    monkeypatch.setattr(state_module, "BUSY_TIMEOUT_SECONDS", 120.0)
    breaker = _breaker(tmp_path, limit=50)
    breaker.check("warm", changes=False)
    pauses: list[object] = []

    def burst() -> None:
        for _ in range(10):
            pause = breaker.check("s", changes=True, now=T0)
            if pause is not None:
                pauses.append(pause)

    threads = [threading.Thread(target=burst) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    with closing(sqlite3.connect(tmp_path / "breaker.db")) as db:
        (count,) = db.execute("SELECT COUNT(*) FROM actions WHERE session = 's'").fetchone()
        (paused,) = db.execute("SELECT COUNT(*) FROM pauses").fetchone()
    assert paused == 1
    # Calls after the pause are not recorded: exactly 51 counted, the 51st set the pause.
    assert count == 51
    assert len(pauses) == 80 - 50


def test_a_broken_record_is_set_aside(tmp_path: Path) -> None:
    file = tmp_path / "breaker.db"
    file.write_bytes(b"this is not a database" * 100)
    breaker = _breaker(tmp_path)
    with pytest.raises(BreakerResetError):
        breaker.check("s", changes=True, now=T0)
    assert not file.exists()
    assert len(list(tmp_path.glob("breaker.db.broken-*"))) == 1
    assert breaker.check("s", changes=True, now=T0) is None


def test_a_locked_record_is_busy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(state_module, "BUSY_TIMEOUT_SECONDS", 0.05)
    breaker = _breaker(tmp_path)
    breaker.check("s", changes=False)
    holder = sqlite3.connect(tmp_path / "breaker.db", isolation_level=None)
    holder.execute("BEGIN EXCLUSIVE")
    try:
        with pytest.raises(BreakerBusyError):
            breaker.check("s", changes=True, now=T0)
    finally:
        holder.execute("ROLLBACK")
        holder.close()


def test_reset_works_on_a_broken_record(tmp_path: Path) -> None:
    (tmp_path / "breaker.db").write_bytes(b"garbage" * 1000)
    breaker = _breaker(tmp_path)
    breaker.reset()
    assert breaker.check("s", changes=True, now=T0) is None
    breaker.reset()  # nothing to set aside the second time
    assert breaker.sessions() == []


# ---------------------------------------------------------------- through the hook


def _write(session: str, index: int) -> dict[str, Any]:
    return {
        "session_id": session,
        "cwd": "C:\\Users\\me\\proj",
        "hook_event_name": "PreToolUse",
        "tool_name": "Write",
        "tool_input": {"file_path": f"C:\\Users\\me\\proj\\out\\{index}.txt", "content": "x"},
    }


def test_a_burst_of_writes_trips_the_breaker(tmp_path: Path) -> None:
    """DoD scenario: a burst of writes pauses the session; reads still pass; resume ends it."""
    breaker = _breaker(tmp_path, limit=40)
    ctx = Context(ENV, breaker=breaker)
    for index in range(40):
        assert answer(_write("burst", index), ctx) is None
    tripped = answer(_write("burst", 40), ctx)
    assert tripped is not None
    specific = tripped["hookSpecificOutput"]
    assert specific["permissionDecision"] == "deny"
    assert "prohori guard resume burst" in specific["permissionDecisionReason"]
    assert specific["permissionDecisionReason"].endswith("[paused]")
    # Later changes are refused too; a read is not a change and passes; other sessions go on.
    assert answer(_write("burst", 41), ctx)["hookSpecificOutput"]["permissionDecision"] == "deny"  # type: ignore[index]
    read = {**_write("burst", 0), "tool_name": "Read", "tool_input": {"file_path": "a.txt"}}
    assert answer(read, ctx) is None
    assert answer(_write("other", 0), ctx) is None
    assert breaker.resume("burst") == 1
    assert answer(_write("burst", 42), ctx) is None


def test_refused_calls_are_not_counted(tmp_path: Path) -> None:
    breaker = _breaker(tmp_path, limit=5)
    ctx = Context(ENV, breaker=breaker)
    push = {**_write("s", 0), "tool_name": "Bash", "tool_input": {"command": "git push -f"}}
    for _ in range(20):
        result = answer(push, ctx)
        assert result is not None
        assert "[history-rewrite]" in result["hookSpecificOutput"]["permissionDecisionReason"]
    assert breaker.sessions() == []


def test_a_busy_or_broken_breaker_asks_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    breaker = _breaker(tmp_path)

    def busy(*_args: object, **_kwargs: object) -> None:
        raise BreakerBusyError("database is locked")

    monkeypatch.setattr(breaker, "check", busy)
    result = answer(_write("s", 0), Context(ENV, breaker=breaker))
    assert result is not None
    reason = result["hookSpecificOutput"]["permissionDecisionReason"]
    assert result["hookSpecificOutput"]["permissionDecision"] == "ask"
    assert "could not be counted" in reason

    def broken(*_args: object, **_kwargs: object) -> None:
        raise BreakerResetError("file is not a database")

    monkeypatch.setattr(breaker, "check", broken)
    result = answer(_write("s", 0), Context(ENV, breaker=breaker))
    assert result is not None
    assert "started again" in json.dumps(result)
