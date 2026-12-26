# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The GitHub Action: what it finds, when it fails, and that a log cannot give GitHub orders."""

import re
import shutil
from collections.abc import Callable
from pathlib import Path

import pytest
import yaml

from scripts import github_action

ROOT = Path(__file__).resolve().parents[2]
SAMPLES = ROOT / "samples" / "logs"
Run = Callable[..., int]


@pytest.fixture
def run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Run:
    for name in ("LOCALAPPDATA", "XDG_CACHE_HOME", "XDG_CONFIG_HOME"):
        monkeypatch.setenv(name, str(tmp_path / "own"))
    work = tmp_path / "work"
    work.mkdir()
    for name in ("account-takeover.jsonl", "auth.log"):
        shutil.copy(SAMPLES / name, work / name)
    monkeypatch.setenv("GITHUB_WORKSPACE", str(work))
    monkeypatch.setenv("GITHUB_OUTPUT", str(tmp_path / "output"))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(tmp_path / "summary"))
    monkeypatch.setenv("PROHORI_REPORTS", str(tmp_path / "reports"))

    def go(**inputs: str) -> int:
        for name, value in inputs.items():
            monkeypatch.setenv(f"PROHORI_{name.upper()}", value)
        return github_action.main()

    return go


def test_a_serious_incident_fails_the_job(
    run: Run, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run(logs="*.jsonl\nauth.log") == 1
    output = (tmp_path / "output").read_text(encoding="utf-8")
    assert "highest=critical\n" in output
    assert int(re.findall(r"incidents=(\d+)", output)[0]) == 2
    text = (tmp_path / "summary").read_text(encoding="utf-8")
    assert "2 log file(s), 2 incident(s)." in text
    assert text.index("critical") < text.index("high ")
    reports = sorted((tmp_path / "reports").iterdir())
    assert len(reports) == 2
    assert all(b"u-2001" not in p.read_bytes() for p in reports)
    assert "::error::Prohori found an incident of the level critical" in capsys.readouterr().out


@pytest.mark.parametrize(
    ("logs", "limit", "code"),
    [("account-takeover.jsonl", "never", 0), ("auth.log", "critical", 0), ("auth.log", "high", 1)],
)
def test_the_limit_decides(run: Run, logs: str, limit: str, code: int) -> None:
    assert run(logs=logs, fail_on=limit) == code


def test_names_stay_if_wanted(run: Run, tmp_path: Path) -> None:
    run(logs="account-takeover.jsonl", redact="false")
    (report,) = (tmp_path / "reports").iterdir()
    assert b"u-2001" in report.read_bytes()


@pytest.mark.parametrize(
    ("inputs", "said"),
    [
        ({"logs": ""}, "at least one log"),
        ({"logs": "none/*.log"}, "no file fits"),
        ({"logs": "auth.log", "fail_on": "odd"}, "fail-on is one of"),
        ({"logs": "auth.log", "redact": "yes"}, "redact is true or false"),
        ({"logs": "auth.log", "rules": "none"}, "not found"),
        ({"logs": "text.txt"}, "log format"),
    ],
)
def test_a_wrong_input_is_told(
    run: Run,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    inputs: dict[str, str],
    said: str,
) -> None:
    (tmp_path / "work" / "text.txt").write_text("hello\n", encoding="utf-8")
    assert run(**inputs) == 2
    assert said in capsys.readouterr().out
    assert not (tmp_path / "output").exists()


def test_a_log_gives_github_no_orders(
    run: Run, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    line = (SAMPLES / "account-takeover.jsonl").read_text(encoding="utf-8")
    evil = line.replace("u-2001", "x\\n::set-output name=a::b\\n::error::c | <b>")
    (tmp_path / "work" / "evil.jsonl").write_text(evil, encoding="utf-8")
    run(logs="evil.jsonl", redact="false")
    said = capsys.readouterr().out.splitlines()
    assert [s for s in said if s.startswith("::")] == [
        "::error::Prohori found an incident of the level critical; see the summary."
    ]
    assert "<b>" not in (tmp_path / "summary").read_text(encoding="utf-8")
    github_action.say("error", "a\n::error::b%")
    assert capsys.readouterr().out == "::error::a%0A::error::b%25\n"


def test_the_action_takes_no_input_into_a_command() -> None:
    action = yaml.safe_load((ROOT / "action.yml").read_text(encoding="utf-8"))
    for step in action["runs"]["steps"]:
        assert "${{" not in step.get("run", "")
        if "uses" in step:
            assert re.search(r"@[0-9a-f]{40}$", step["uses"])
    guide = (ROOT / "docs" / "GITHUB_ACTION.md").read_text(encoding="utf-8")
    for name in (*action["inputs"], *action["outputs"]):
        assert f"`{name}`" in guide, name
