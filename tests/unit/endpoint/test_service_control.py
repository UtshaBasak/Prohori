# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The administrator's steps that Windows and Linux share, on FakeOS: undoing containment with and
without the service, what is still recorded, and what is passed on to the service."""

import time
from pathlib import Path
from typing import Any

import pytest

from prohori.endpoint.audit import AuditLog, FileKeyStore
from prohori.endpoint.os import Direction, FakeOS, FirewallRule, OperatingSystem, OSActionError
from prohori.endpoint.pipeline import Response as Judged
from prohori.endpoint.policy import decide, parse_policy
from prohori.endpoint.response import ResponseEngine
from prohori.endpoint.service import control as c
from prohori.endpoint.service.layout import Layout
from prohori.endpoint.service.protocol import ErrorCode, Response
from prohori.schema import Alert, Severity
from prohori.version import __version__

FILE = "C:\\Users\\me\\Downloads\\tool.exe"


class Service:
    """Answers each command with what a test put there, one after the other."""

    def __init__(self) -> None:
        self.answers: dict[str, list[Any]] = {}
        self.asked: list[tuple[str, dict[str, object]]] = []

    def send(self, cmd: str, **args: object) -> Response:
        self.asked.append((cmd, args))
        answers = self.answers.get(cmd, [])
        answer = answers.pop(0) if len(answers) > 1 else (answers or [None])[0]
        if isinstance(answer, str):
            return Response.failure("r", ErrorCode.FAILED, answer)
        return Response("r", ok=True, result=answer)


class Control(c.CommonControl):
    def __init__(self, top: Path) -> None:
        self.layout = Layout(top / "install", top / "data")
        self.service = Service()
        self.pc = FakeOS()

    def client(self) -> c.Sender:
        return self.service

    def machine(self) -> OperatingSystem:
        return self.pc


@pytest.fixture
def control(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Control:
    monkeypatch.setattr(time, "sleep", lambda _: None)
    return Control(tmp_path)


def test_an_updated_service_has_to_answer_with_its_version(
    control: Control, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(c, "ANSWER_SECONDS", 0.2)
    control.service.answers["ping"] = ["not ready", {"version": __version__}]
    assert control.answers()
    control.service.answers["ping"] = [{"version": "0.0.1"}]
    assert not control.answers()
    assert control.answers(any_version=True)
    control.service.answers["ping"] = ["not ready"]
    assert not control.answers()


def act(control: Control) -> int:
    """A frozen program and a quarantined file in the journal, as a service left them."""
    pc, layout = control.pc, control.layout
    program = pc.start_process(FILE)
    pc.write_file(FILE, by=program.pid, data=b"x")
    policy, errors = parse_policy(
        {
            "version": 1,
            "mode": "enforce",
            "playbooks": [
                {
                    "id": "p",
                    "when": {"rule": "*"},
                    "do": ["suspend_process", "quarantine_file"],
                    "mode": "enforce",
                }
            ],
        }
    )
    assert policy is not None, errors
    alert = Alert(
        detector_id="PRH-T-001",
        title="t",
        severity=Severity.HIGH,
        event_ids=("e",),
        entities={
            "process.pid": str(program.pid),
            "process.executable": FILE,
            "file.path": FILE,
        },
        first_seen=pc.now(),
        last_seen=pc.now(),
    )
    layout.keys_dir.mkdir(parents=True)
    with AuditLog(
        layout.audit_dir,
        clock=pc.now,
        keys=FileKeyStore(layout.key_file),
        copy_dir=layout.checkpoint_dir,
        fsync=False,
    ) as log:
        engine = ResponseEngine(pc, log, policy, quarantine_dir=str(layout.quarantine_dir))
        results = engine.handle(Judged(alert, decide(alert, policy))).results
    assert [r.status.value for r in results] == ["done", "done"]
    return program.pid


def test_without_the_service_the_journal_is_undone(control: Control) -> None:
    pid = act(control)
    (left,) = control.remediation_in_effect()
    assert left["action"] == "quarantine_file"
    (result,) = control.release_containment(running=False)
    assert (result["action"], result["ok"]) == ("suspend_process", True)
    entry = control.pc.process(pid)
    assert entry is not None
    assert not entry.suspended
    assert len(control.remediation_in_effect()) == 1  # the file stays where it is
    assert control.release_containment(running=False) == []


def test_a_journal_somebody_changed_is_not_followed(control: Control) -> None:
    act(control)
    log = control.layout.audit_dir / "audit.jsonl"
    log.write_text(
        log.read_text(encoding="utf-8").replace("tool.exe", "best.exe"), encoding="utf-8"
    )
    (result,) = control.release_containment(running=False)
    assert (result["id"], result["ok"]) == ("journal", False)


def test_nothing_was_ever_recorded(control: Control) -> None:
    assert control.release_containment(running=False) == []
    assert control.remediation_in_effect() == []


def test_the_running_service_undoes_it(control: Control) -> None:
    control.service.answers["release_all"] = [[{"id": "act-1", "ok": True}]]
    assert control.release_containment(running=True) == [{"id": "act-1", "ok": True}]
    assert control.service.asked == [("release_all", {"only": "containment"})]
    control.service.answers["release_all"] = ["busy"]
    (failed,) = control.release_containment(running=True)
    assert (failed["ok"], failed["detail"]) == (False, "busy")


def test_actions_are_passed_on(control: Control) -> None:
    program = control.pc.start_process(FILE)
    control.service.answers = {"contain": [[{"ok": True}]], "undo": ["no such action"]}
    assert control.contain("freeze", [program.ref]) == [{"ok": True}]
    named = {"pid": program.pid, "started": program.ref.started.isoformat()}
    assert control.service.asked == [("contain", {"what": "freeze", "processes": [named]})]
    assert control.undo("act-9") == [{"ok": False, "detail": "no such action"}]


@pytest.mark.parametrize(
    ("asked", "status", "ok", "detail"),
    [
        ({"job": 4}, [{"job": 4, "running": False, "result": {"ok": True}}], True, None),
        ({"job": 4}, [{"job": 4, "running": False, "result": None}], False, "no result"),
        ({"job": 4}, [], False, "no longer knows"),
        ({"job": 4}, "gone", False, "gone"),
        ("refused", [], False, "refused"),
    ],
)
def test_a_fix_is_waited_for(
    control: Control, asked: object, status: Any, ok: bool, detail: str | None
) -> None:
    running = {"jobs": [{"job": 4, "running": True}]}
    last = status if isinstance(status, str) else {"jobs": status}
    control.service.answers = {"checkup_fix": [asked], "checkup_fixes": [running, last]}
    result = control.checkup_fix("smb1", undo=False)
    assert result["ok"] is ok
    assert detail is None or detail in result["detail"]


def test_an_answer_about_the_service_itself(control: Control) -> None:
    control.service.answers["reload_policy"] = [{"reloaded": False, "problems": ["line 3: x"]}]
    assert control.request("reload_policy") == [{"ok": False, "detail": "line 3: x"}]
    control.service.answers["reload_policy"] = [{"reloaded": True, "problems": []}]
    assert control.request("reload_policy") == [{"ok": True, "detail": ""}]


def test_a_fix_that_never_ends(control: Control, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(c, "FIX_TIMEOUT", 0)
    control.service.answers["checkup_fix"] = [{"job": 1}]
    assert "in time" in control.checkup_fix("smb1", undo=True)["detail"]


def test_an_agents_rule_that_cannot_be_removed_is_told() -> None:
    from prohori.endpoint.attribution.firewall import RULE_PREFIX

    pc = FakeOS()
    expires = pc.advance(0).replace(year=2099)
    pc.add_firewall_rule(
        FirewallRule(f"{RULE_PREFIX}x", Direction.OUTBOUND, expires, remote_address="198.51.100.1")
    )

    def refuse(name: str) -> None:
        msg = "the firewall is not running"
        raise OSActionError(msg)

    pc.remove_firewall_rule = refuse  # type: ignore[method-assign]
    (result,) = c._agent_rules_removed(pc)
    assert not result["ok"]
