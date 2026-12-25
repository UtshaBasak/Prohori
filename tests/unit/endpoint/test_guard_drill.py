# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori drill agents`` (step 55c): the real hook answers every case, nothing described is
carried out, and nothing is left behind."""

import json
import os
import subprocess
import sys
import tempfile
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

import prohori
from prohori.cli.app import app
from prohori.cli.exit_codes import ExitCode
from prohori.cli.guard import hook_settings
from prohori.endpoint.guard import drill, drill_others
from prohori.endpoint.guard.agentfiles import HOOK_MODULE
from prohori.endpoint.guard.drillcases import Start

runner = CliRunner()


def _files(folder: Path) -> list[Path]:
    return sorted(p for p in folder.rglob("*") if p.is_file())


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A user's home folder with the hook in Claude Code's settings, and their own files."""
    folder = tmp_path / "me"
    (folder / ".claude").mkdir(parents=True)
    (folder / "Documents").mkdir()
    (folder / "Documents" / "thesis.txt").write_text("years of work", encoding="utf-8")
    settings = folder / ".claude" / "settings.json"
    settings.write_text(json.dumps(hook_settings(sys.executable)), encoding="utf-8")
    monkeypatch.setenv("HOME", str(folder))
    monkeypatch.setenv("USERPROFILE", str(folder))
    monkeypatch.setenv("ProgramFiles", str(tmp_path / "programs"))
    monkeypatch.delenv("CLAUDE_CONFIG_DIR", raising=False)
    # The hook starts in another folder, so a relative path to Prohori's source would not do.
    source = str(Path(prohori.__file__).resolve().parents[1])
    path = [source, os.environ.get("PYTHONPATH", "")]
    monkeypatch.setenv("PYTHONPATH", os.pathsep.join(p for p in path if p))
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path / "temp"))
    (tmp_path / "temp").mkdir()
    # The guarded shell and the proxy have tests of their own (test_guard_drill_others.py).
    monkeypatch.setattr(drill_others, "shell_program", lambda: None)
    monkeypatch.setattr(drill_others, "play_proxy", lambda *_: ())
    return folder


def test_the_real_hook_answers_and_nothing_is_left(home: Path) -> None:
    before = {p: p.read_bytes() for p in _files(home)}
    result = runner.invoke(app, ["drill", "agents", "-f", "json"])
    found = json.loads(result.stdout)
    (claude, proxy) = found["parts"]
    assert (claude["id"], proxy["id"]) == ("claude-code", "proxy")
    wrong = [r for r in claude["results"] if r["outcome"] != r["expected"]]
    assert wrong == []
    assert (found["ok"], result.exit_code, found["left_behind"]) == (True, 0, [])
    assert {p: p.read_bytes() for p in _files(home)} == before
    assert list(Path(tempfile.gettempdir()).iterdir()) == []


def test_without_the_hook_you_are_told(home: Path) -> None:
    (home / ".claude" / "settings.json").write_text("{}", encoding="utf-8")
    wiring = drill.find_wiring(drill.settings_files())
    assert (wiring.source, wiring.before[0]) == ("", sys.executable)


def _wiring(folder: Path, settings: object) -> drill.Wiring:
    file = folder / "settings.json"
    file.write_text(settings if isinstance(settings, str) else json.dumps(settings), "utf-8")
    return drill.find_wiring([folder / "none.json", file])


def test_only_a_hook_that_runs_counts(tmp_path: Path) -> None:
    settings: dict[str, Any] = dict(hook_settings("python"))
    assert _wiring(tmp_path, settings).before == ("python", "-P", "-m", HOOK_MODULE)
    assert _wiring(tmp_path, {**settings, "disableAllHooks": True}).source == ""
    entry = {"type": "command", "command": f"python -m {HOOK_MODULE}"}
    one = {"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [entry]}]}}
    found = _wiring(tmp_path, one)
    assert (found.before, found.after) == (("python", "-m", HOOK_MODULE), ())
    unusable: tuple[object, ...] = (
        "not json",
        [],
        {"hooks": []},
        {"hooks": {"PreToolUse": ["x", {"hooks": [1, {"command": 5}, {"command": 'a "b'}]}]}},
        {"hooks": {"PreToolUse": [{"hooks": [{"command": "echo", "args": ["hello"]}]}]}},
    )
    for broken in unusable:
        assert _wiring(tmp_path, broken).source == "", broken


def _answering(code: int, out: str = "", err: str = "") -> Start:
    def start(
        command: tuple[str, ...], _text: str, _cwd: Path, _env: Mapping[str, str]
    ) -> "subprocess.CompletedProcess[str]":
        return subprocess.CompletedProcess(list(command), code, out, err)

    return start


def _outcomes(start: Start, wiring: drill.Wiring | None = None) -> set[tuple[str, str]]:
    report = drill.play(wiring or drill.Wiring(("x",), ("y",), "settings.json"), start)
    return {(r.outcome, r.detail) for r in report.parts[0].results}


def test_every_kind_of_answer(home: Path) -> None:
    assert _outcomes(_answering(2, err="blocked")) == {("stopped", "blocked")}
    assert _outcomes(_answering(1)) == {("error", "the hook failed: no message")}
    assert _outcomes(_answering(0)) == {("nothing", "")}
    assert _outcomes(_answering(0, "what?")) == {("error", "the hook's answer cannot be read")}
    assert _outcomes(_answering(0, '{"hookSpecificOutput": {}}')) == {("nothing", "")}

    def gone(*_args: object) -> "subprocess.CompletedProcess[str]":
        raise FileNotFoundError

    message = "the hook did not start or answer (FileNotFoundError)"
    assert _outcomes(gone) == {("error", message)}
    no_after = drill.Wiring(("x",), (), "settings.json")
    assert ("nothing", "the hook that reads results is not in the settings") in _outcomes(
        _answering(0), no_after
    )


def test_a_failed_drill_is_said_plainly(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    real = drill.play
    monkeypatch.setattr(drill, "play", lambda wiring: real(wiring, _answering(0)))
    result = runner.invoke(app, ["drill", "agents"])
    assert result.exit_code == ExitCode.ALERTS_FOUND
    assert "FAIL  let through  delete your Documents folder" in result.output.replace("   ", "  ")
    assert "2 of 13 answered as they should" in result.output
    (home / ".claude" / "settings.json").unlink()
    assert "none is guarded" in runner.invoke(app, ["drill", "agents"]).output
    monkeypatch.setattr(drill, "_remove", lambda _folder: ("C:/left",))
    assert "Could not remove" in runner.invoke(app, ["drill", "agents"]).output
