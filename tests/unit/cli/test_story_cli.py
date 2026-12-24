# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori story`` with the core of a service on ``FakeOS``."""

import json
from collections.abc import Iterator
from pathlib import Path

import pytest
from typer.testing import CliRunner

from prohori.cli import app
from prohori.cli import service as service_cli
from prohori.cli.exit_codes import ExitCode
from prohori.endpoint.audit import AuditLog, MemoryKeyStore
from prohori.endpoint.os import FakeOS
from prohori.endpoint.scenario import builtin
from prohori.endpoint.service import Caller, LoopbackClient, ServiceCore

runner = CliRunner(env={"COLUMNS": "200", "NO_COLOR": "1"})
WORD = r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE"
SHELL = r"C:\Windows\System32\cmd.exe"
ASK = """\
version: 1
mode: ask
playbooks:
  - id: office
    when: {rule: PRH-PROC-002}
    do: [isolate_host]
    mode: ask
"""


@pytest.fixture
def machine(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[FakeOS]:
    made = FakeOS()
    (tmp_path / "policy.yml").write_text(ASK, encoding="utf-8")
    keys = MemoryKeyStore(b"c" * 32)
    with AuditLog(tmp_path / "audit", clock=made.now, keys=keys, fsync=False) as log:
        core = ServiceCore(made, log, builtin(), policy_file=tmp_path / "policy.yml")
        client = LoopbackClient(core.handle, Caller(user="me", elevated=False))
        monkeypatch.setattr(service_cli, "connect_service", lambda: client)
        word = made.start_process(WORD)
        shell = made.start_process(SHELL, parent=word.pid)
        for number in range(12):
            made.write_file(f"C:\\Users\\me\\note-{number:02}\x1b.txt", by=shell.pid)
        core.feed(made.take_events())
        yield made


def test_the_story_is_told(machine: FakeOS) -> None:
    listed = runner.invoke(app, ["story", "list"])
    assert listed.exit_code == 0
    assert "story-1" in listed.output
    assert WORD in listed.output
    shown = runner.invoke(app, ["story", "show", "story-1"])
    assert shown.exit_code == 0
    assert "PRH-PROC-002" in shown.output
    assert "Files written or deleted (12)" in shown.output
    assert "and 2 more" in shown.output
    assert "\x1b" not in shown.output
    assert "isolate_host: waits for your answer" in shown.output


def test_the_story_as_json(machine: FakeOS) -> None:
    listed = json.loads(runner.invoke(app, ["story", "list", "--output", "json"]).output)
    assert listed["stories"][0]["families"] == ["PROC"]
    shown = json.loads(runner.invoke(app, ["story", "show", "story-1", "-f", "json"]).output)
    assert shown["touched"]["files"]["count"] == 12
    assert shown["proposals"][0]["action"] == "isolate_host"


def test_the_story_as_a_page_in_a_new_file(machine: FakeOS, tmp_path: Path) -> None:
    file = tmp_path / "story.html"
    show = ["story", "show", "story-1", "-f", "html", "-o", str(file)]
    assert runner.invoke(app, show).exit_code == 0
    page = file.read_text(encoding="utf-8")
    assert "PRH-PROC-002" in page
    assert "<script" not in page
    again = runner.invoke(app, show)
    assert again.exit_code != 0
    assert "exists" in again.output
    assert runner.invoke(app, ["story", "show", "story-1", "-o", str(file)]).exit_code != 0


def test_a_summary_comes_only_from_a_model_on_this_pc(
    machine: FakeOS, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from prohori.llm import session as local
    from prohori.llm.provider import MockProvider

    monkeypatch.setenv("PROHORI_CACHE_PATH", str(tmp_path / "cache.sqlite"))
    answer = "An Office program started a command window, which wrote 12 files."
    monkeypatch.setattr(local, "local_provider", lambda _s: MockProvider(script=[answer] * 2))
    shown = runner.invoke(app, ["story", "show", "story-1", "--summary"])
    assert answer in shown.output
    assert "it can be wrong" in shown.output
    data = runner.invoke(app, ["story", "show", "story-1", "--summary", "-f", "json"])
    assert answer in data.output
    monkeypatch.undo()


def test_a_story_that_is_not_there(machine: FakeOS) -> None:
    result = runner.invoke(app, ["story", "show", "story-9"])
    assert result.exit_code == ExitCode.SERVICE_DOWN
    assert "no story" in result.output


def test_without_the_service(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(service_cli, "connect_service", lambda: None)
    assert runner.invoke(app, ["story", "list"]).exit_code == ExitCode.SERVICE_DOWN
