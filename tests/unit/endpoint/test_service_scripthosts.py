# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""An alert about a PowerShell script names the process that ran it (step 62b)."""

import base64
from collections.abc import Iterator
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from prohori.endpoint.audit import AuditLog, MemoryKeyStore, read_records
from prohori.endpoint.os import FakeOS, ProcessEntry
from prohori.endpoint.scenario import builtin
from prohori.endpoint.service import Caller, LoopbackClient, ServiceCore
from prohori.endpoint.service.scripthosts import name_script_hosts
from prohori.schema import Event

SHELL = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
EXCLUSION = "Add-MpPreference -ExclusionPath C:\\src\\build"
HOLD = """version: 1
mode: enforce
playbooks:
  - id: scripts
    when: {rule: 'PRH-EXEC-*'}
    do: [suspend_process]
    mode: enforce
"""


def script(when: datetime, pid: int | None, text: str = EXCLUSION, **process: Any) -> Event:
    return Event.model_validate(
        {
            "timestamp": when,
            "log_source": "windows-powershell",
            "event": {"action": "powershell.script_block", "category": "process"},
            "process": None if pid is None else {"pid": pid, **process},
            "script": {"text": text},
            "raw": f"{when} {pid}",
        }
    )


def test_the_program_is_looked_up_by_its_id() -> None:
    machine = FakeOS()
    shell = machine.start_process(SHELL)
    machine.advance(5)
    (event,) = name_script_hosts(machine, [script(machine.now(), shell.pid)])
    assert event.process is not None
    assert (event.process.pid, event.process.name) == (shell.pid, "powershell.exe")
    assert event.process.executable == SHELL


def test_a_process_that_took_the_id_later_is_not_named() -> None:
    machine = FakeOS()
    before = machine.now()
    machine.advance(5)
    later = machine.start_process(SHELL)
    event = script(before, later.pid)
    assert name_script_hosts(machine, [event]) == [event]


def test_events_that_cannot_or_need_not_be_named_stay_as_they_are() -> None:
    machine = FakeOS()
    now = machine.now()
    events = [
        script(now, None),
        script(now, 999_999),
        script(now, 5, name="pwsh.exe"),
        script(now, 5).model_copy(update={"event": machine_event(machine)}),
    ]
    assert name_script_hosts(machine, events) == events


def machine_event(machine: FakeOS) -> Any:
    machine.start_process(SHELL)
    (event,) = machine.take_events()
    return event.event


def test_a_failed_lookup_never_stops_the_events(monkeypatch: pytest.MonkeyPatch) -> None:
    machine = FakeOS()
    asked: list[int] = []

    def broken(pid: int) -> ProcessEntry | None:
        asked.append(pid)
        raise OSError("no")

    monkeypatch.setattr(machine, "process", broken)
    events = [script(machine.now(), 77), script(machine.now() + timedelta(seconds=1), 77)]
    assert name_script_hosts(machine, events) == events
    assert asked == [77]  # once for each batch


@pytest.fixture
def service(tmp_path: Path) -> Iterator[tuple[FakeOS, ServiceCore, Path]]:
    machine = FakeOS()
    policy = tmp_path / "policy.yml"
    policy.write_text(HOLD, encoding="utf-8")
    keys = MemoryKeyStore(b"k" * 32)
    log = AuditLog(tmp_path / "audit", clock=machine.now, keys=keys, fsync=False)
    core = ServiceCore(machine, log, builtin(), policy_file=policy)
    core.start()
    yield machine, core, tmp_path / "audit"
    log.close()


def test_a_hidden_command_is_frozen_until_the_user_undoes_it(
    service: tuple[FakeOS, ServiceCore, Path],
) -> None:
    machine, core, audit = service
    text = base64.b64encode("Write-Output prohori".encode("utf-16-le")).decode()
    hidden = machine.start_process(SHELL, command_line=f"powershell -w hidden -enc {text}")
    core.feed(machine.take_events())
    now = machine.process(hidden.pid)
    assert now is not None
    assert now.suspended
    machine.advance(24 * 3600)
    core.tick()
    now = machine.process(hidden.pid)
    assert now is not None
    assert now.suspended  # no time limit: it waits for the user
    actions = [r["data"] for r in read_records(audit) if r["kind"] == "action"]
    (action,) = [a for a in actions if a.get("action") == "suspend_process"]
    caller = Caller(user="S-1-5-21-1-1001", elevated=True, pid=4401)
    assert LoopbackClient(core.handle, caller).send("undo", id=action["id"]).ok
    now = machine.process(hidden.pid)
    assert now is not None
    assert not now.suspended


def test_a_playbook_suspends_the_shell_that_ran_the_script(
    service: tuple[FakeOS, ServiceCore, Path],
) -> None:
    machine, core, audit = service
    shell = machine.start_process(SHELL)
    other = machine.start_process(SHELL)
    machine.advance(5)
    machine.take_events()
    core.feed([script(machine.now(), shell.pid)])
    held, free = machine.process(shell.pid), machine.process(other.pid)
    assert held is not None
    assert held.suspended
    assert free is not None
    assert not free.suspended
    (alert,) = [r["data"] for r in read_records(audit) if r["kind"] == "alert"]
    assert alert["rule"] == "PRH-EXEC-011"
    assert alert["entities"]["process.executable"] == SHELL


def test_two_alerts_about_one_program_hold_it_once(
    service: tuple[FakeOS, ServiceCore, Path],
) -> None:
    """Windows counts suspensions: held twice, a program would stay frozen after one undo."""
    machine, core, audit = service
    shell = machine.start_process(SHELL)
    machine.advance(5)
    machine.take_events()
    core.feed([script(machine.now(), shell.pid)])
    machine.advance(1)
    core.feed([script(machine.now(), shell.pid, "[Reflection.Assembly]::Load([byte[]](1, 2))")])
    assert len([c for c in machine.actions() if c.name == "suspend_process"]) == 1
    alerts = [r["data"]["rule"] for r in read_records(audit) if r["kind"] == "alert"]
    assert set(alerts) == {"PRH-EXEC-010", "PRH-EXEC-011"}
    records = [r["data"] for r in read_records(audit)]
    (held,) = [r["id"] for r in records if r.get("action") == "suspend_process"]
    caller = Caller(user="S-1-5-21-1-1001", elevated=True, pid=4401)
    assert LoopbackClient(core.handle, caller).send("undo", id=held).ok
    now = machine.process(shell.pid)
    assert now is not None
    assert not now.suspended
    # Once the user let it go, the same rule only asks; another start is judged anew.
    machine.advance(60)
    core.feed([script(machine.now(), shell.pid)])
    now = machine.process(shell.pid)
    assert now is not None
    assert not now.suspended
    assert len(core.engine.proposals) == 1
    other = machine.start_process(SHELL)
    machine.advance(5)
    machine.take_events()
    core.feed([script(machine.now(), other.pid)])
    again = machine.process(other.pid)
    assert again is not None
    assert again.suspended
