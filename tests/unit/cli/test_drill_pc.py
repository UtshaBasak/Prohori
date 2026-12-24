# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori drill pc`` against the core of a service on ``FakeOS``; nothing is really started."""

import contextlib
import json
import re
from collections.abc import Iterator
from pathlib import Path

import pytest
from typer.testing import CliRunner

from prohori.cli import app
from prohori.cli import service as service_cli
from prohori.cli.exit_codes import ExitCode
from prohori.endpoint import pcdrill
from prohori.endpoint.audit import AuditLog, MemoryKeyStore
from prohori.endpoint.os import FakeOS
from prohori.endpoint.pcdrill import Drill, Trace
from prohori.endpoint.scenario import builtin
from prohori.endpoint.service import Caller, LoopbackClient, ServiceCore

runner = CliRunner(env={"COLUMNS": "200", "NO_COLOR": "1"})
WORD = r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE"
SHELL = r"C:\Windows\System32\cmd.exe"
ASK = """\
version: 1
mode: enforce
playbooks:
  - id: office
    when: {rule: PRH-PROC-002}
    do: [isolate_host]
    mode: enforce
"""


class Rig:
    def __init__(self, core: ServiceCore, machine: FakeOS) -> None:
        self.core, self.machine = core, machine
        self.cleaned = 0

    @contextlib.contextmanager
    def shell(self) -> Iterator[Trace]:
        word = self.machine.start_process(WORD)
        shell = self.machine.start_process(SHELL, parent=word.pid)
        self.core.feed(self.machine.take_events())
        try:
            yield Trace("process.executable", SHELL.upper())
        finally:
            self.cleaned += 1
        assert shell

    @contextlib.contextmanager
    def nothing(self) -> Iterator[Trace]:
        try:
            yield Trace("process.pid", "1")
        finally:
            self.cleaned += 1

    @contextlib.contextmanager
    def same_number(self) -> Iterator[Trace]:
        """Windows gave the number of an earlier program to this one."""
        yield Trace("process.executable", SHELL)

    def broken(self) -> contextlib.AbstractContextManager[Trace]:
        msg = "no such program"
        raise OSError(msg)


@pytest.fixture
def rig(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Rig]:
    machine = FakeOS()
    (tmp_path / "policy.yml").write_text(ASK, encoding="utf-8")
    keys = MemoryKeyStore(b"d" * 32)
    with AuditLog(tmp_path / "audit", clock=machine.now, keys=keys, fsync=False) as log:
        core = ServiceCore(machine, log, builtin(), policy_file=tmp_path / "policy.yml")
        client = LoopbackClient(core.handle, Caller(user="me", elevated=False))
        monkeypatch.setattr(service_cli, "connect_service", lambda: client)
        yield Rig(core, machine)


def drills(rig: Rig, *names: str) -> tuple[Drill, ...]:
    # The one that alerts gets a long limit: it returns at once, however slow the machine is.
    limits = {"shell": 30.0}
    return tuple(
        Drill(n, f"play {n}", "PRH-PROC-002", limits.get(n, 0.3), getattr(rig, n)) for n in names
    )


def test_an_alert_in_time_is_told_with_what_was_done(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(pcdrill, "DRILLS", drills(rig, "shell"))
    shown = runner.invoke(app, ["drill", "pc"])
    assert shown.exit_code == 0, shown.output
    assert re.search(
        r"ok    PRH-PROC-002 after \d+\.\d s; Prohori: isolate_host \(active\)", shown.output
    )
    assert "1 of 1 were alerted in time" in shown.output
    assert rig.cleaned == 1


def test_a_missing_alert_and_a_drill_that_fails(rig: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pcdrill, "DRILLS", drills(rig, "nothing", "broken"))
    shown = runner.invoke(app, ["drill", "pc"])
    assert shown.exit_code == ExitCode.ALERTS_FOUND
    assert "FAIL  no alert of PRH-PROC-002" in shown.output
    assert "could not be played: OSError: no such program" in shown.output
    assert rig.cleaned == 1
    data = json.loads(runner.invoke(app, ["drill", "pc", "-f", "json"]).output)
    assert not data["ok"]
    assert [row["seconds"] for row in data["results"]] == [None, None]


def test_an_alert_about_another_program_does_not_count(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    with rig.shell():
        pass
    monkeypatch.setattr(pcdrill, "DRILLS", drills(rig, "nothing", "same_number"))
    shown = runner.invoke(app, ["drill", "pc"])
    assert shown.exit_code == ExitCode.ALERTS_FOUND
    assert "0 of 2 were alerted" in shown.output


def test_without_the_service_nothing_is_played(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(service_cli, "connect_service", lambda: None)
    monkeypatch.setattr(pcdrill, "run", lambda *_a, **_k: pytest.fail("played"))
    assert runner.invoke(app, ["drill", "pc"]).exit_code == ExitCode.SERVICE_DOWN


def test_the_real_drills_are_harmless_and_have_rules() -> None:
    known = {rule.id for rule in builtin()}
    assert {drill.rule for drill in pcdrill.DRILLS} <= known
    assert pcdrill.LINE.startswith("Write-Output 'Prohori drill: harmless'")
