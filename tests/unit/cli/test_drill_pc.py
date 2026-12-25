# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori drill pc`` against the core of a service on ``FakeOS``; nothing is really started."""

import contextlib
import json
import re
import sys
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path

import pytest
from typer.testing import CliRunner

from prohori.cli import app
from prohori.cli import drill as drill_cli
from prohori.cli import service as service_cli
from prohori.cli.exit_codes import ExitCode
from prohori.endpoint import pcdrill
from prohori.endpoint.audit import AuditLog, MemoryKeyStore
from prohori.endpoint.os import FakeOS
from prohori.endpoint.pcdrill_linux import LINUX_DRILLS
from prohori.endpoint.pcdrill_model import Drill, Trace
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
    monkeypatch.setattr(pcdrill, "drills", lambda: drills(rig, "shell"))
    shown = runner.invoke(app, ["drill", "pc"])
    assert shown.exit_code == 0, shown.output
    assert re.search(
        r"ok    PRH-PROC-002 after \d+\.\d s; Prohori: isolate_host \(active\)", shown.output
    )
    assert "1 of 1 were alerted in time" in shown.output
    assert rig.cleaned == 1


def test_a_missing_alert_and_a_drill_that_fails(rig: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pcdrill, "drills", lambda: drills(rig, "nothing", "broken"))
    shown = runner.invoke(app, ["drill", "pc"])
    assert shown.exit_code == ExitCode.ALERTS_FOUND
    assert "FAIL  no alert of PRH-PROC-002" in shown.output
    assert "could not be played: OSError: no such program" in shown.output
    assert rig.cleaned == 1
    data = json.loads(runner.invoke(app, ["drill", "pc", "-f", "json"]).output)
    assert not data["ok"]
    assert [row["seconds"] for row in data["results"]] == [None, None]


def test_a_new_windows_is_told_what_to_switch_on(rig: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    missed = tuple(replace(one, rule="PRH-EXEC-006") for one in drills(rig, "nothing"))
    monkeypatch.setattr(pcdrill, "drills", lambda: missed)
    for windows in (True, False):
        monkeypatch.setattr(drill_cli, "on_windows", lambda windows=windows: windows)
        shown = runner.invoke(app, ["drill", "pc"]).output
        assert ("prohori checkup fix command-line-auditing" in shown) == windows


def test_an_alert_about_another_program_does_not_count(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    with rig.shell():
        pass
    monkeypatch.setattr(pcdrill, "drills", lambda: drills(rig, "nothing", "same_number"))
    shown = runner.invoke(app, ["drill", "pc"])
    assert shown.exit_code == ExitCode.ALERTS_FOUND
    assert "0 of 2 were alerted" in shown.output


def test_without_the_service_nothing_is_played(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(service_cli, "connect_service", lambda: None)
    monkeypatch.setattr(pcdrill, "run", lambda *_a, **_k: pytest.fail("played"))
    assert runner.invoke(app, ["drill", "pc"]).exit_code == ExitCode.SERVICE_DOWN


def test_the_real_drills_are_harmless_and_have_rules() -> None:
    known = {rule.id for rule in builtin()}
    assert {drill.rule for drill in (*pcdrill.DRILLS, *LINUX_DRILLS)} <= known
    assert pcdrill.LINE.startswith("Write-Output 'Prohori drill: harmless'")


def test_linux_drills_raise_their_own_rule_only() -> None:
    """The command lines are judged by the real rules, without starting anything."""
    from datetime import UTC, datetime

    from prohori.endpoint import pcdrill_linux as x
    from prohori.endpoint.sensors.poller import ProcessInfo, created_event
    from prohori.endpoint.service.runner import builtin_rules
    from prohori.rules import RuleEngine

    now = datetime(2026, 12, 24, tzinfo=UTC)
    seen = {
        "PRH-LNX-002": ("sh", "/usr/bin/dash", f"{x.SHELL} -c {x.FETCHED}"),
        "PRH-LNX-003": ("sh", "/usr/bin/dash", f"{x.SHELL} -c {x.CONNECTED}"),
        "PRH-LNX-004": ("waiting", "/dev/shm/prohori-drill-x/waiting", "waiting 5"),  # noqa: S108
    }
    assert set(seen) == {drill.rule for drill in LINUX_DRILLS}
    for rule, (name, executable, command) in seen.items():
        info = ProcessInfo(7, now.timestamp(), name, executable, command, 1)
        event = created_event(info, now, "pc01", "linux-proc")
        alerts = list(RuleEngine(builtin_rules()).run([event]))
        assert [a.detector_id for a in alerts] == [rule]


@pytest.mark.skipif(sys.platform == "win32", reason="needs a Linux or macOS shell")
def test_a_linux_drill_leaves_nothing_behind(tmp_path: Path) -> None:
    from prohori.endpoint import pcdrill_linux as x

    program = Path("/bin/sleep")
    with x._from_memory(tmp_path, program) as trace:
        assert trace.field == "process.pid"
        assert len(list(tmp_path.iterdir())) == 1
    assert list(tmp_path.iterdir()) == []
