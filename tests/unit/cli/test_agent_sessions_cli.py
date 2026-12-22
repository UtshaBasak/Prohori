# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori agents sessions`` and ``prohori agents session ID`` (step 54a)."""

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from prohori.cli.app import app
from prohori.cli.exit_codes import ExitCode
from prohori.endpoint.guard.sessionlog import SessionLog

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
