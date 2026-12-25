# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""What a command is about to change (the targets of a snapshot), and the ``agent`` record."""

import queue
import sys
from pathlib import Path
from typing import Any

import pytest

from prohori.endpoint.guard import Environment, Shell, Verdict, check_command
from prohori.endpoint.guard.model import Check, Decision, Finding
from prohori.endpoint.guard.record import build, problem, send, service_listening
from prohori.endpoint.guard.snapshot import Item, Snapshot
from prohori.endpoint.guard.touches import Touch, TouchKind, program_names, shell_touches

ENV = Environment(cwd="C:\\Users\\me\\proj", home="C:\\Users\\me")
HKCU = "HKEY_CURRENT_USER"
#: A fake token, built here so that secret scanners do not flag this file.
TOKEN = "tok" + "en-" + "7f3a9c2e1b8d4f6a0c5e"


def _found(text: str, shell: Shell = Shell.POWERSHELL, env: Environment = ENV) -> list[Touch]:
    return list(shell_touches(text, shell, env).found)


@pytest.mark.parametrize(
    ("text", "shell", "expected"),
    [
        ("reg add HKCU\\Software\\App /v a /d 1 /f", Shell.CMD, [f"{HKCU}\\Software\\App"]),
        ("reg delete HKLM\\SOFTWARE\\App /f", Shell.CMD, ["HKEY_LOCAL_MACHINE\\SOFTWARE\\App"]),
        (
            "reg copy HKCU\\Software\\A HKCU\\Software\\B /s",
            Shell.CMD,
            [f"{HKCU}\\Software\\A", f"{HKCU}\\Software\\B"],
        ),
        ("reg import settings.reg", Shell.CMD, []),
        ("reg query HKCU\\Software\\App", Shell.CMD, []),
        (
            "Set-ItemProperty -Path HKCU:\\Software\\App -Name a -Value 1",
            Shell.POWERSHELL,
            [f"{HKCU}\\Software\\App"],
        ),
        ("sp HKCU:\\Software\\App a 1", Shell.POWERSHELL, [f"{HKCU}\\Software\\App"]),
        (
            "Remove-Item -Recurse Registry::HKEY_CURRENT_USER\\Software\\Old",
            Shell.POWERSHELL,
            [f"{HKCU}\\Software\\Old"],
        ),
        ("Remove-Item HKCU:\\Software\\*", Shell.POWERSHELL, []),
        ("Get-ItemProperty HKCU:\\Software\\App", Shell.POWERSHELL, []),
    ],
)
def test_registry_keys(text: str, shell: Shell, expected: list[str]) -> None:
    found = _found(text, shell)
    assert [t.target for t in found if t.kind is TouchKind.REGISTRY] == expected
    assert not [t for t in found if t.kind is TouchKind.FILE]  # a key is not a file


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("setx PATH C:\\tools", ["user:PATH"]),
        ("setx JAVA_HOME C:\\jdk /M", ["machine:JAVA_HOME"]),
        ("setx /s other PATH x", []),
        ("setx", []),
        ("[Environment]::SetEnvironmentVariable('A', 'x', 'User')", ["user:A"]),
        (
            '[System.Environment]::SetEnvironmentVariable("B", "x", '
            "[EnvironmentVariableTarget]::Machine)",
            ["machine:B"],
        ),
        ("[Environment]::SetEnvironmentVariable('C', 'x')", []),  # this process only
        ("$env:D = 'x'", []),
    ],
)
def test_environment_variables(text: str, expected: list[str]) -> None:
    found = _found(text)
    assert [t.target for t in found if t.kind is TouchKind.ENVIRONMENT] == expected


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("git commit -m x", ["c:\\users\\me\\proj"]),
        ("git -C sub reset --hard", ["c:\\users\\me\\proj\\sub"]),
        ("cd .. && git checkout main", ["c:\\users\\me"]),
        ("git -c core.x=1 stash", ["c:\\users\\me\\proj"]),
        ("git status", []),
        ("git log --oneline", []),
        ("git --no-pager", []),
    ],
)
def test_git(text: str, expected: list[str]) -> None:
    found = _found(text, Shell.BASH)
    assert [t.target for t in found if t.kind is TouchKind.GIT] == expected


def test_files_and_what_is_not_known(tmp_path: Path) -> None:
    for name in ("a.log", "b.log", "keep.txt"):
        (tmp_path / name).write_bytes(b"x")
    env = Environment.from_os(cwd=str(tmp_path))
    found = shell_touches(
        'rm *.log; echo x > out.txt; cp keep.txt "$DEST"; cat keep.txt', Shell.BASH, env
    )
    names = sorted(Path(t.target).name.lower() for t in found.found)
    assert names == ["a.log", "b.log", "out.txt"]
    assert any("$DEST" in text for text in found.unknown)


def test_a_file_prohori_writes_for_an_agent_is_kept_first(tmp_path: Path) -> None:
    env = Environment.from_os(cwd=str(tmp_path))
    found = shell_touches("prohori agents session a -f html -o app.py", Shell.BASH, env)
    assert [Path(t.target).name for t in found.found] == ["app.py"]


def test_files_a_folder_command_would_replace_are_kept_first(tmp_path: Path) -> None:
    env = Environment.from_os(cwd=str(tmp_path))
    for name in (
        "out/summary.md",
        "out/INC-1.html",
        "out/notes.txt",
        "triage/incidents.jsonl",
        "out/manifest.json",
        "out/logs/a/a.log",
        "out/a/summary.md",
        "out/rule.yml",
    ):
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_bytes(b"mine")

    def kept(command: str) -> list[str]:
        found = shell_touches(command, Shell.BASH, env).found
        there = [Path(t.target) for t in found if Path(t.target).exists()]
        return sorted(path.relative_to(tmp_path).as_posix() for path in there)

    assert kept("prohori triage a.log --out out") == ["out/INC-1.html", "out/summary.md"]
    assert kept("prohori triage a.log") == ["triage/incidents.jsonl"]  # where it writes unasked
    assert kept("prohori simulate ssh-bruteforce -o out/") == ["out/manifest.json"]
    assert kept("prohori demo --out=out") == ["out/a/summary.md", "out/logs/a/a.log"]
    assert kept("prohori team report a b -o out") == ["out/INC-1.html", "out/summary.md"]
    assert kept("prohori rules import-sigma x --force -o out") == ["out/rule.yml"]
    assert kept("prohori rules list") == []
    refused = check_command("prohori triage a.log -o /c/Windows/x", Shell.BASH, env)
    assert refused.verdict is Verdict.DENY


def test_too_many_matches_and_hidden_commands(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from prohori.endpoint.guard import touches

    monkeypatch.setattr(touches, "MAX_MATCHES", 1)
    for name in ("a.log", "b.log"):
        (tmp_path / name).write_bytes(b"x")
    env = Environment.from_os(cwd=str(tmp_path))
    found = shell_touches("rm *.log", Shell.BASH, env)
    assert found.found == ()
    assert "more than 1 matches" in found.unknown[0]
    hidden = shell_touches("echo 'unclosed", Shell.BASH, env)
    assert hidden.unknown


def test_a_target_named_twice_is_kept_once() -> None:
    text = "reg add HKCU\\Software\\App /v a /d 1 /f & reg add HKCU\\Software\\App /v b /d 2 /f"
    assert len(_found(text, Shell.CMD)) == 1


def test_program_names() -> None:
    assert program_names("git add . && C:/tools/gh.exe pr create", Shell.BASH) == ["git", "gh"]


def test_an_agent_rolling_back_is_asked_about() -> None:
    decision = check_command("prohori guard rollback 20261212T090000Z-abcdef", Shell.BASH, ENV)
    assert decision.verdict is Verdict.ASK
    assert decision.findings[0].check is Check.HISTORY
    for read_only in ("prohori guard snapshots", "prohori guard show 20261212T090000Z-abcdef"):
        assert check_command(read_only, Shell.BASH, ENV).verdict is Verdict.ALLOW


# ---------------------------------------------------------------- the agent record


def _record(**changes: Any) -> dict[str, Any]:
    snapshot = Snapshot(
        "20261212T090000Z-abcdef",
        "2026-12-12T09:00:00+00:00",
        items=[
            Item(
                "file",
                "C:\\p\\a.py",
                data={
                    "type": "file",
                    "sha256": "a" * 64,
                    "after_sha256": "b" * 64,
                    "diff_sha256": "c" * 64,
                    "added": 2,
                    "removed": 1,
                },
            ),
            Item("file", "C:\\p\\big.bin", kept=False, reason="too large", asks=True),
        ],
        unknown=["rm $X"],
    )
    decision = Decision(
        Verdict.ASK, (Finding(Check.NO_SNAPSHOT, Verdict.ASK, "too large"),), changes=True
    )
    record = build(
        session="s1",
        tool="Write",
        decision=decision,
        cwd="C:\\p",
        command=f"curl -H 'Authorization: Bearer {TOKEN}' https://api.example.com > a.py",
        programs=["echo"],
        snapshot=snapshot,
    )
    record.update(changes)
    return record


def test_a_record_carries_hashes_not_content() -> None:
    record = _record()
    assert problem(record) is None
    assert TOKEN not in str(record)
    assert record["command"] == (
        "curl -H 'Authorization: Bearer [REDACTED:auth-header]' https://api.example.com > a.py"
    )
    assert record["items"][0] == {
        "kind": "file",
        "target": "C:\\p\\a.py",
        "kept": True,
        "before": "a" * 64,
        "after": "b" * 64,
        "diff_sha256": "c" * 64,
        "added": 2,
        "removed": 1,
    }
    assert (record["not_kept"], record["unknown"], record["checks"]) == (1, 1, ["no-snapshot"])
    bare = build(
        session="s",
        tool="Read",
        decision=Decision(Verdict.DENY),
        cwd="C:\\p",
        command=None,
        programs=[],
        snapshot=None,
    )
    assert problem(bare) is None
    assert bare["command_sha256"] is None


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"extra": 1}, "fields"),
        ({"verdict": "maybe"}, "verdict"),
        ({"session": 5}, "session has the wrong type"),
        ({"not_kept": True}, "not_kept has the wrong type"),
        ({"session": "x" * 2000}, "too long"),
        ({"checks": ["x" * 100]}, "short list"),
        ({"command_sha256": "nope"}, "SHA-256"),
        ({"items": [{}] * 51}, "too many items"),
        ({"items": ["x"]}, "item's fields"),
        ({"items": [{**_record()["items"][0], "added": "2"}]}, "item added"),
        ({"items": [{**_record()["items"][0], "kept": 1}]}, "item kept"),
        ({"items": [{**_record()["items"][0], "kind": "k" * 20}]}, "too long"),
        ({"items": [{**_record()["items"][0], "after": "zz"}]}, "item after"),
        ({"snapshot": "../x"}, "snapshot id"),
    ],
)
def test_bad_records_are_refused(changes: dict[str, Any], message: str) -> None:
    found = problem(_record(**changes))
    assert found is not None
    assert message in found


def test_without_a_service_nothing_is_sent(monkeypatch: pytest.MonkeyPatch) -> None:
    from prohori.endpoint.guard import record

    monkeypatch.setattr(record, "service_listening", lambda: False)
    assert send(_record()) is False
    # A pipe that is there but cannot be used (here: tests may not use the real one) is no
    # reason to block the agent either.
    monkeypatch.setattr(record, "service_listening", lambda: True)
    assert send(_record()) is False


@pytest.mark.skipif(sys.platform != "win32", reason="the pipe exists on Windows only")
def test_listening_looks_at_the_pipe_names(monkeypatch: pytest.MonkeyPatch) -> None:
    import os

    from prohori.endpoint.guard import record

    monkeypatch.setattr(os, "listdir", lambda _folder: ["other", record.PIPE_BASENAME])
    assert service_listening() is True

    def broken(_folder: str) -> list[str]:
        raise OSError

    monkeypatch.setattr(os, "listdir", broken)
    assert service_listening() is False


def test_a_service_that_does_not_answer_in_time_is_left_behind(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import threading
    import time

    from prohori.endpoint.guard import record

    release = threading.Event()

    def stuck(_record: object, result: "queue.Queue[bool]", _command: str = "") -> None:
        release.wait(5)
        result.put(True)

    monkeypatch.setattr(record, "service_listening", lambda: True)
    monkeypatch.setattr(record, "_exchange", stuck)
    start = time.monotonic()
    assert send(_record(), deadline=0.05) is False
    assert time.monotonic() - start < 2
    release.set()


@pytest.mark.skipif(sys.platform != "win32", reason="the pipe exists on Windows only")
def test_the_pipe_name_matches_the_service() -> None:
    from prohori.endpoint.guard import record
    from prohori.endpoint.service import pipe

    assert getattr(pipe, "PIPE_NAME") == record.PIPE_FOLDER + record.PIPE_BASENAME  # noqa: B009
