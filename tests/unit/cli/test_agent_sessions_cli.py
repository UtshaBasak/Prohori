# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori agents sessions`` and ``prohori agents session ID`` (step 54a), and
``prohori agents rollback ID`` (step 54b)."""

import json
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from prohori.cli import agents, report
from prohori.cli import guard as guard_cli
from prohori.cli.app import app
from prohori.cli.exit_codes import ExitCode
from prohori.endpoint.guard import record
from prohori.endpoint.guard.sessionlog import SessionLog
from prohori.endpoint.guard.snapshot import SnapshotStore
from prohori.endpoint.guard.touches import Touch, TouchKind
from prohori.llm.provider import OllamaProvider, Request, Response
from prohori.llm.settings import ENV_VARS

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


# ---------------------------------------------------------------- exports (step 54c)


def test_a_session_is_exported_to_a_new_file(tmp_path: Path) -> None:
    _log("aaa-1", "echo <b>", 1_798_106_520)
    for fmt, start in (("html", b"<!DOCTYPE html>"), ("pdf", b"%PDF-")):
        target = tmp_path / f"session.{fmt}"
        args = ["agents", "session", "aaa", "-f", fmt, "-o", str(target)]
        result = runner.invoke(app, args)
        assert result.exit_code == 0, result.output
        assert "read it before you share it" in result.output
        assert target.read_bytes().startswith(start)
        # An export never replaces a file that is there.
        target.write_bytes(b"mine")
        assert runner.invoke(app, args).exit_code == ExitCode.USAGE
        assert target.read_bytes() == b"mine"
    result = runner.invoke(app, ["agents", "session", "aaa", "-f", "html"])
    assert "echo &lt;b&gt;" in result.stdout


def test_export_usage_errors(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _log("aaa-1", "ls", 1_798_106_520)
    monkeypatch.setattr(report, "_stdout_is_terminal", lambda: True)
    for args in (
        ["-o", str(tmp_path / "x.txt")],
        ["-f", "html", "--page", "2"],
        ["-f", "html", "-o", str(tmp_path)],
        ["-f", "html", "-o", str(tmp_path / "none" / "x.html")],
        ["-f", "pdf"],
    ):
        assert runner.invoke(app, ["agents", "session", "aaa", *args]).exit_code == ExitCode.USAGE
    assert list(tmp_path.iterdir()) == []


@pytest.fixture
def settings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> pytest.MonkeyPatch:
    """No settings from the machine the tests run on, and none of its services."""
    monkeypatch.chdir(tmp_path)
    for name in ENV_VARS:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("PROHORI_CACHE_PATH", str(tmp_path / "cache.sqlite"))
    return monkeypatch


def test_without_a_model_here_there_is_no_summary(settings: pytest.MonkeyPatch) -> None:
    _log("aaa-1", "ls", 1_798_106_520)
    for provider in ("none", "gemini"):
        settings.setenv("PROHORI_LLM_PROVIDER", provider)
        result = runner.invoke(app, ["agents", "session", "aaa", "--summary"])
        assert result.exit_code == 0
        assert "it needs a model on this PC" in result.stderr
        assert "ran 1 command" in result.stdout
    result = runner.invoke(app, ["agents", "session", "aaa", "--summary", "-f", "json"])
    assert json.loads(result.stdout)["model_summary"] is None
    settings.setenv("PROHORI_LLM_PROVIDER", "nonsense")
    result = runner.invoke(app, ["agents", "session", "aaa", "--summary"])
    assert result.exit_code == ExitCode.USAGE


def test_the_summary_is_added_to_every_format(settings: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _log("aaa-1", "ls", 1_798_106_520)
    settings.setenv("PROHORI_LLM_PROVIDER", "ollama")
    settings.setenv("PROHORI_LLM_MODEL", "llama3.2")
    answers = ["It listed a folder."]

    def answer(self: OllamaProvider, _request: Request) -> Response:
        return Response(answers[-1], self.model)

    settings.setattr(OllamaProvider, "generate", answer)
    args = ["agents", "session", "aaa", "--summary"]
    result = runner.invoke(app, args)
    assert "Summary by llama3.2, on this PC (it can be wrong)" in result.stdout
    assert "It listed a folder." in result.stdout
    data = json.loads(runner.invoke(app, [*args, "-f", "json"]).stdout)
    assert data["model_summary"] == {"text": "It listed a folder.", "model": "llama3.2"}
    target = tmp_path / "s.html"
    assert runner.invoke(app, [*args, "-f", "html", "-o", str(target)]).exit_code == 0
    assert "It listed a folder." in target.read_text(encoding="utf-8")
    answers.append("See https://evil.example")
    result = runner.invoke(app, args)
    assert result.exit_code == 0
    assert "did not pass the checks" in result.stderr
    assert "evil.example" not in result.stdout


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
