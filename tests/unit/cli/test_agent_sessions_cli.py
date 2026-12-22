# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori agents sessions`` and ``prohori agents session ID`` (step 54a), and
``prohori agents rollback ID`` (step 54b)."""

import json
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from prohori.cli import agents
from prohori.cli import guard as guard_cli
from prohori.cli.app import app
from prohori.cli.exit_codes import ExitCode
from prohori.endpoint.guard import record
from prohori.endpoint.guard.sessionlog import SessionLog
from prohori.endpoint.guard.snapshot import SnapshotStore
from prohori.endpoint.guard.touches import Touch, TouchKind

runner = CliRunner()


def _log(session: str, command: str, at: float) -> None:
    data = {
        "tool": "Bash",
        "verdict": "allow",
        "command": command,
        "agent": "claude-code",
        "project": "/w/shop",
    }
    SessionLog().record(session, "toolu_1", data, keep_days=14, now=at)
    SessionLog().finish(session, "toolu_1", "ran", {}, now=at + 1)


@pytest.fixture(autouse=True)
def _no_audit_folder(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("PROHORI_AUDIT_DIR", raising=False)


def test_the_list_and_one_session() -> None:
    result = runner.invoke(app, ["agents", "sessions"])
    assert result.exit_code == 0
    assert "No agent sessions recorded" in result.output
    _log("aaa-1", "ls", 1_798_106_520)
    _log("bbb-2", "echo \x1b[31mred", 1_798_106_580)
    result = runner.invoke(app, ["agents", "sessions", "-n", "1"])
    assert "project shop: changed 0 files, ran 1 command" in result.output
    assert "prohori agents session bbb-2" in result.output
    assert "1 older session(s) not shown" in result.output
    result = runner.invoke(app, ["agents", "session", "bbb"])
    assert result.exit_code == 0
    assert "Session bbb-2" in result.output
    assert "\x1b" not in result.output  # control characters never reach the terminal


def test_json() -> None:
    _log("aaa-1", "ls", 1_798_106_520)
    (row,) = json.loads(runner.invoke(app, ["agents", "sessions", "-f", "json"]).output)
    assert (row["id"], row["commands"], row["start"][:10]) == ("aaa-1", 1, "2026-12-24")
    assert "steps" not in row
    one = json.loads(runner.invoke(app, ["agents", "session", "aaa-1", "-f", "json"]).output)
    assert one["steps"][0]["what"] == "ls"


def test_usage_errors(tmp_path: Path) -> None:
    _log("aaa-1", "ls", 1_798_106_520)
    for args in (
        ["session", "zzz"],
        ["session", "aaa", "--page", "2"],
        ["sessions", "--dir", str(tmp_path / "none")],
    ):
        assert runner.invoke(app, ["agents", *args]).exit_code == ExitCode.USAGE


def test_the_audit_folder_and_a_broken_log(tmp_path: Path) -> None:
    _log("aaa-1", "ls", 1_798_106_520)
    result = runner.invoke(app, ["agents", "session", "aaa", "--dir", str(tmp_path)])
    assert "0 of 1 steps have a record in the audit log" in result.output
    SessionLog().file.write_bytes(b"not a database, and long enough to be read as one" * 40)
    result = runner.invoke(app, ["agents", "sessions"])
    assert result.exit_code == 0
    assert "the session log cannot be read" in result.output


# ---------------------------------------------------------------- rollback (step 54b)


@pytest.fixture
def edited(tmp_path: Path) -> Path:
    """A file an agent's session changed, as both hooks recorded it."""
    target = tmp_path / "app.py"
    target.write_bytes(b"one\n")
    store = SnapshotStore()
    taken = store.take([Touch(TouchKind.FILE, str(target))], session="aaa-1", tool="Write")
    target.write_bytes(b"two\n")
    left = store.seal(taken.id)
    item = {"kind": "file", "target": taken.items[0].target, "type": "file"}
    data = {
        "tool": "Write",
        "verdict": "allow",
        "agent": "claude-code",
        "project": str(tmp_path),
        "snapshot": taken.id,
        "items": [item],
    }
    SessionLog().record("aaa-1", "toolu_1", data, keep_days=14)
    SessionLog().finish("aaa-1", "toolu_1", "ran", left)
    return target


def _answer(monkeypatch: pytest.MonkeyPatch, yes: bool) -> None:
    monkeypatch.setattr(guard_cli, "_confirm", lambda _question: yes)


def test_rollback_shows_asks_and_puts_back(edited: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    sent: list[dict[str, Any]] = []
    monkeypatch.setattr(record, "send", sent.append)
    result = runner.invoke(app, ["agents", "rollback", "aaa", "--dry-run"])
    assert result.exit_code == 0
    assert "app.py: put back" in result.output
    # An answer piped in is not a person at a terminal.
    result = runner.invoke(app, ["agents", "rollback", "aaa"], input="y\n")
    assert result.exit_code == ExitCode.GUARD_REFUSED
    _answer(monkeypatch, False)
    assert runner.invoke(app, ["agents", "rollback", "aaa"]).exit_code == ExitCode.GUARD_REFUSED
    assert edited.read_bytes() == b"two\n"
    assert sent == []

    _answer(monkeypatch, True)
    result = runner.invoke(app, ["agents", "rollback", "aaa"])
    assert result.exit_code == 0, result.output
    assert edited.read_bytes() == b"one\n"
    assert "active a moment ago" in result.output
    assert "To undo this rollback: prohori guard rollback " in result.output
    assert [s["tool"] for s in sent] == ["prohori agents rollback"]
    assert record.problem(sent[0]) is None
    result = runner.invoke(app, ["agents", "rollback", "aaa"])
    assert (result.exit_code, "Nothing to put back" in result.output) == (0, True)
    assert "the session was rolled back" in runner.invoke(app, ["agents", "session", "aaa"]).output


def test_rollback_leaves_your_edit_and_says_so(edited: Path) -> None:
    edited.write_bytes(b"mine\n")
    result = runner.invoke(app, ["agents", "rollback", "aaa"])
    assert result.exit_code == ExitCode.UNDO_FAILED
    assert "changed by something other than the session's recorded actions" in result.output
    assert edited.read_bytes() == b"mine\n"


def test_rollback_usage_errors() -> None:
    _log("cursor:unknown", "ls", 1_798_106_520)
    for wanted, words in (("zzz", "no session"), ("cursor:unknown", "gave no session id")):
        result = runner.invoke(app, ["agents", "rollback", wanted])
        assert result.exit_code == ExitCode.USAGE
        assert words in result.output


def test_a_long_plan_is_cut(capsys: pytest.CaptureFixture[str]) -> None:
    agents._listed("Left", [str(n) for n in range(agents.MAX_LISTED + 3)])
    assert "and 3 more" in capsys.readouterr().out
