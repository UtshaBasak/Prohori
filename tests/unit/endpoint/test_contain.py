# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""What ``prohori help-me`` does on the PC after a yes (step 61b): the service's command, the
administrator step, and the questions. On ``FakeOS``; no test raises a real prompt."""

from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from prohori.cli import app, check_pc, checkup, help_me
from prohori.cli import contain as offers
from prohori.cli import service as service_cli
from prohori.cli.exit_codes import ExitCode
from prohori.endpoint.helpme.words import UI
from prohori.endpoint.lookback.places import Places
from prohori.endpoint.lookback.remote import (
    remote_programs,
    unsigned_programs,
    unsigned_running,
)
from prohori.endpoint.lookback.words import Language
from prohori.endpoint.os import FakeOS, ProcessEntry, ProcessRef
from prohori.endpoint.os.provenance import Signature
from prohori.endpoint.response.journal import State
from prohori.endpoint.service import Caller, ErrorCode, LoopbackClient, admin
from prohori.endpoint.service.admin import AdminExit, admin_arguments
from prohori.endpoint.service.contain import MAX_PROCESSES
from prohori.endpoint.service.layout import ServiceState
from tests.unit.endpoint.test_lookback_logs import FakeHistory
from tests.unit.endpoint.test_service import ADMIN, USER, Rig

runner = CliRunner(env={"COLUMNS": "200", "NO_COLOR": "1"})
ANYDESK = "C:\\Program Files (x86)\\AnyDesk\\AnyDesk.exe"
UNKNOWN = "C:\\Users\\me\\AppData\\Local\\odd\\odd.exe"


@pytest.fixture
def rig(tmp_path: Path) -> Iterator[Rig]:
    made = Rig(tmp_path)
    made.machine.advance(5)
    yield made
    if made.log is not None:
        made.log.close()


def _named(*entries: ProcessEntry) -> list[dict[str, Any]]:
    return [{"pid": e.pid, "started": e.ref.started.isoformat()} for e in entries]


def _start(machine: FakeOS, path: str) -> ProcessEntry:
    return machine.start_process(path)


def _suspended(machine: FakeOS, entry: ProcessEntry) -> bool:
    now = machine.process(entry.pid)
    return now is not None and now.suspended


# ---------------------------------------------------------------------- the service's command


def test_cut_off_ends_by_itself(rig: Rig) -> None:
    client = rig.client(ADMIN)
    (done,) = client.send("contain", what="cut-off").result
    assert done["ok"], done
    assert len(rig.machine.firewall_rules()) == 2
    again = client.send("contain", what="cut-off").result
    assert (again[0]["ok"], again[0]["id"]) == (True, done["id"])
    assert len(rig.machine.firewall_rules()) == 2
    rig.machine.advance(59 * 60)
    rig.core.tick()
    assert rig.machine.firewall_rules()
    rig.machine.advance(2 * 60)
    rig.core.tick()
    assert rig.machine.firewall_rules() == []


def test_cut_off_ends_also_when_the_service_was_restarted(rig: Rig) -> None:
    assert rig.client(ADMIN).send("contain", what="cut-off").ok
    rig.kill()
    rig.machine.advance(2 * 3600)
    rig.start()
    assert rig.machine.firewall_rules() == []


def test_freeze_and_take_it_back(rig: Rig) -> None:
    first, second = _start(rig.machine, ANYDESK), _start(rig.machine, ANYDESK)
    client = rig.client(ADMIN)
    results = client.send("contain", what="freeze", processes=_named(first, second)).result
    assert [r["ok"] for r in results] == [True, True]
    assert _suspended(rig.machine, first)
    assert _suspended(rig.machine, second)
    record = rig.core.engine.actions[results[0]["id"]]
    assert (record.approved, record.rule) == (True, "PRH-USER-001")
    assert record.expires is None
    # Asking again changes nothing and is no failure.
    (again,) = client.send("contain", what="freeze", processes=_named(first)).result
    assert (again["ok"], again["id"]) == (True, "")
    assert client.send("undo", id=results[0]["id"]).ok
    assert not _suspended(rig.machine, first)
    assert _suspended(rig.machine, second)


def test_set_aside_freezes_and_moves_the_file(rig: Rig) -> None:
    rig.machine.write_file(UNKNOWN, by=4312)
    one, two = _start(rig.machine, UNKNOWN), _start(rig.machine, UNKNOWN)
    client = rig.client(ADMIN)
    results = client.send("contain", what="set-aside", processes=_named(one, two)).result
    actions = [r["action"] for r in results]
    assert actions == ["suspend_process", "suspend_process", "quarantine_file"]
    assert all(r["ok"] for r in results), results
    assert not rig.machine.file_exists(UNKNOWN)
    assert client.send("undo", id=results[-1]["id"]).result[0]["ok"]
    assert rig.machine.file_exists(UNKNOWN)


def test_a_reused_id_is_never_touched(rig: Rig) -> None:
    entry = _start(rig.machine, ANYDESK)
    old = {"pid": entry.pid, "started": (entry.ref.started - timedelta(seconds=9)).isoformat()}
    gone = {"pid": 99_996, "started": entry.ref.started.isoformat()}
    results = rig.client(ADMIN).send("contain", what="set-aside", processes=[old, gone]).result
    assert [r["ok"] for r in results] == [False, False]
    assert not _suspended(rig.machine, entry)


def test_windows_own_programs_are_never_touched(rig: Rig) -> None:
    lsass = next(e for e in rig.machine.processes() if e.name == "lsass.exe")
    results = rig.client(ADMIN).send("contain", what="set-aside", processes=_named(lsass)).result
    assert [r["ok"] for r in results] == [False]
    assert "never" in results[0]["detail"]


def test_a_file_on_another_drive_is_only_frozen(rig: Rig) -> None:
    path = "D:\\tools\\odd.exe"
    rig.machine.write_file(path, by=4312)
    entry = _start(rig.machine, path)
    results = rig.client(ADMIN).send("contain", what="set-aside", processes=_named(entry)).result
    assert [r["ok"] for r in results] == [True, False]
    assert rig.machine.file_exists(path)
    assert _suspended(rig.machine, entry)


def test_who_may_ask_and_how(rig: Rig) -> None:
    entry = _start(rig.machine, ANYDESK)
    refused = rig.client(USER).send("contain", what="cut-off")
    assert refused.error is ErrorCode.NOT_PERMITTED
    client = rig.client(ADMIN)
    good = _named(entry)
    bad: list[dict[str, Any]] = [
        {"what": "explode"},
        {},
        {"what": "freeze"},
        {"what": "cut-off", "processes": good},
        {"what": "freeze", "processes": "all"},
        {"what": "freeze", "processes": good * (MAX_PROCESSES + 1)},
        {"what": "freeze", "processes": [{"pid": True, "started": good[0]["started"]}]},
        {"what": "freeze", "processes": [{"pid": entry.pid}]},
        {"what": "freeze", "processes": [{"pid": entry.pid, "started": "yesterday"}]},
        {"what": "freeze", "processes": [{"pid": entry.pid, "started": "2026-10-24T08:00:00"}]},
        {"what": "set-aside", "processes": [{"path": UNKNOWN}]},
    ]
    for args in bad:
        assert client.send("contain", **args).error is ErrorCode.BAD_REQUEST, args
    assert not _suspended(rig.machine, entry)
    assert rig.machine.firewall_rules() == []


# ---------------------------------------------------------------------- the administrator step


@dataclass
class StepControl:
    """The parts of :class:`admin.Control` these two actions use, through a real service core."""

    client: LoopbackClient
    state: ServiceState = field(
        default_factory=lambda: ServiceState(installed=True, state="running", pid=1)
    )

    def query(self) -> ServiceState:
        return self.state

    def _send(self, cmd: str, **args: object) -> list[dict[str, Any]]:
        answer = self.client.send(cmd, **args)
        return list(answer.result) if answer.ok else [{"ok": False, "detail": answer.message}]

    def contain(self, what: str, processes: list[ProcessRef]) -> list[dict[str, Any]]:
        named = [{"pid": p.pid, "started": p.started.isoformat()} for p in processes]
        return self._send("contain", what=what, processes=named)

    def undo(self, action_id: str) -> list[dict[str, Any]]:
        return self._send("undo", id=action_id)


def _step(control: StepControl, args: list[str]) -> int:
    assert args[0] == "--admin"
    return admin.run(args[1:], control)  # type: ignore[arg-type]


def test_the_administrator_step(rig: Rig) -> None:
    entry = _start(rig.machine, ANYDESK)
    control = StepControl(rig.client(ADMIN))
    freeze = admin_arguments("contain", what="freeze", processes=[entry.ref])
    assert _step(control, freeze) == AdminExit.OK
    assert _suspended(rig.machine, entry)
    (action,) = rig.core.engine.in_effect()
    assert _step(control, admin_arguments("undo", action_id=action.id)) == AdminExit.OK
    assert not _suspended(rig.machine, entry)
    assert _step(control, admin_arguments("undo", action_id="act-999")) == AdminExit.NOT_CONTAINED
    gone = ProcessRef(99_996, entry.ref.started)
    args = admin_arguments("contain", what="freeze", processes=[gone])
    assert _step(control, args) == AdminExit.NOT_CONTAINED
    assert "could not" in admin.message(AdminExit.NOT_CONTAINED)


@pytest.mark.parametrize(
    "args",
    [
        ["contain"],
        ["contain", "--what", "explode"],
        ["contain", "--what", "freeze"],
        ["contain", "--what", "cut-off", "--process", "8@2026-10-24T08:00:00+00:00"],
        ["contain", "--what", "freeze", "--process", "8"],
        ["contain", "--what", "freeze", "--process", "8@2026-10-24T08:00:00"],
        ["undo"],
        ["undo", "--id", "act-1; x"],
    ],
)
def test_the_step_refuses_what_it_does_not_know(rig: Rig, args: list[str]) -> None:
    assert _step(StepControl(rig.client(ADMIN)), ["--admin", *args]) == AdminExit.USAGE


def test_the_step_needs_the_running_service(rig: Rig) -> None:
    cut = admin_arguments("contain", what="cut-off")
    stopped = StepControl(rig.client(ADMIN), ServiceState(installed=True, state="stopped"))
    assert _step(stopped, cut) == AdminExit.SERVICE_STOPPED
    missing = StepControl(rig.client(ADMIN), ServiceState(installed=False))
    assert _step(missing, cut) == AdminExit.NOT_INSTALLED


# ---------------------------------------------------------------------- unknown programs


def test_programs_nobody_vouches_for() -> None:
    machine = FakeOS()
    signatures = {UNKNOWN: Signature.NONE, "C:\\Users\\me\\ok.exe": Signature.VALID}
    shell = _start(machine, "C:\\Users\\me\\shell.exe")
    own = machine.start_process("C:\\Users\\me\\prohori.exe", parent=shell.pid)
    for path in (UNKNOWN, UNKNOWN, "C:\\Users\\me\\ok.exe", "C:\\Program Files\\x\\x.exe"):
        machine.start_process(path)
    found = unsigned_programs(
        machine.processes(), lambda p: signatures.get(p, Signature.NONE), own.pid
    )
    assert [(path, len(entries)) for path, entries in found] == [(UNKNOWN, 2)]
    (told,) = unsigned_running(found)
    assert (told.kind, told.examples) == ("unsigned-running", (UNKNOWN,))
    assert unsigned_running([]) == []
    # A signature that could not be checked is no reason to ask.
    for unclear in (Signature.UNKNOWN, Signature.UNTRUSTED):
        answers = dict.fromkeys(signatures, unclear)
        assert unsigned_programs(machine.processes(), answers.__getitem__, own.pid) == []
    machine.start_process(ANYDESK)
    assert [name for name, _e in remote_programs(machine.processes())] == ["AnyDesk"]


# ---------------------------------------------------------------------- the questions


@pytest.fixture
def pc(rig: Rig, monkeypatch: pytest.MonkeyPatch) -> Rig:
    """A PC with the service running, on which every prompt is approved."""
    monkeypatch.setattr(check_pc, "open_history", FakeHistory)
    monkeypatch.setattr(check_pc, "read_places", Places)
    monkeypatch.setattr(help_me, "make_machine", lambda: rig.machine)
    monkeypatch.setattr(help_me, "check_signature", lambda _p: Signature.NONE)
    monkeypatch.setattr(checkup, "collect_facts", lambda: None)
    monkeypatch.setattr(help_me, "run_checks", lambda _f: [])
    monkeypatch.setattr(help_me, "at_terminal", lambda: True)
    _connect(monkeypatch, rig, USER)
    monkeypatch.setattr(service_cli, "installed_executable", lambda: Path("prohori-service.exe"))
    monkeypatch.setattr(
        service_cli, "run_admin", lambda _exe, args: _step(StepControl(rig.client(ADMIN)), args)
    )
    return rig


def _connect(monkeypatch: pytest.MonkeyPatch, rig: Rig, caller: Caller) -> None:
    monkeypatch.setattr(
        service_cli, "connect_service", lambda: LoopbackClient(rig.core.handle, caller)
    )


def _help(answers: list[str], *args: str) -> str:
    done = runner.invoke(app, ["help-me", *args], input="\n".join(answers) + "\n")
    assert done.exit_code == 0, done.output
    return done.output


def test_a_scam_call_from_question_to_undo(pc: Rig) -> None:
    entry = _start(pc.machine, ANYDESK)
    # Four questions of the plan; this PC; cut off; freeze AnyDesk.
    shown = _help(["y", "n", "n", "n", "y", "y", "y"], "scam")
    assert "cut off for one hour" in shown
    assert "AnyDesk is running" in shown
    assert _suspended(pc.machine, entry)
    made = {r.action: r for r in pc.core.engine.in_effect()}
    assert set(made) == {"isolate_host", "suspend_process"}
    for record in made.values():
        assert f"prohori respond undo {record.id}" in shown
        undone = runner.invoke(app, ["respond", "undo", record.id])
        assert undone.exit_code == 0, undone.output
    assert pc.core.engine.in_effect() == []
    assert not _suspended(pc.machine, entry)


@pytest.mark.parametrize("answer", ["n", ""])
def test_nothing_is_done_without_a_yes(pc: Rig, answer: str) -> None:
    pc.machine.write_file(UNKNOWN, by=4312)
    entry = _start(pc.machine, ANYDESK)
    _start(pc.machine, UNKNOWN)
    shown = _help(["y", "n", "y", answer, answer, answer], "program")
    for question in ("offer-freeze", "offer-aside"):
        assert UI[Language.EN][question].split("{name}")[1].strip(" :") in shown
    assert pc.core.engine.actions == {}
    assert not _suspended(pc.machine, entry)


def test_an_unknown_program_is_set_aside(pc: Rig) -> None:
    pc.machine.write_file(UNKNOWN, by=4312)
    entry = _start(pc.machine, UNKNOWN)
    shown = _help(["y", "n", "y", "n", "y"], "program")
    assert UNKNOWN in shown
    assert _suspended(pc.machine, entry)
    assert not pc.machine.file_exists(UNKNOWN)
    assert shown.count("prohori respond undo act-") == 2


def test_no_offer_where_it_does_not_help(pc: Rig) -> None:
    _start(pc.machine, ANYDESK)
    # Nobody got into the PC: cutting it off is not offered.
    shown = _help(["n", "n", "n", "n", "y", "n"], "scam")
    assert "cut this PC off" not in shown
    # A stolen account: this PC is looked at, and nothing is offered.
    shown = _help(["n", "n", "y"], "account")
    assert "Shall Prohori" not in shown.replace("may Prohori", "")
    # Not this PC.
    shown = _help(["y", "n", "n", "n", "n"], "scam")
    assert "Shall Prohori" not in shown
    assert pc.core.engine.actions == {}


def test_without_the_service_the_reader_is_told_how(
    pc: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    _start(pc.machine, ANYDESK)
    by_hand = UI[Language.EN]["by-hand"]
    monkeypatch.setattr(service_cli, "connect_service", lambda: None)
    shown = _help(["y", "n", "n", "n", "y"], "scam")
    assert by_hand in shown
    assert "shall Prohori" not in shown

    class Older:
        """A service from before this step."""

        def send(self, cmd: str, **_args: object) -> Any:
            answer = LoopbackClient(pc.core.handle, USER).send(cmd)
            answer.result.pop("commands")
            return answer

    monkeypatch.setattr(service_cli, "connect_service", Older)
    assert offers.ready() is None


def test_a_declined_prompt_changes_nothing(pc: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(service_cli, "run_admin", lambda _e, _a: int(AdminExit.DECLINED))
    shown = _help(["n", "y", "y"], "ransomware")
    assert "declined; nothing changed" in shown
    assert UI[Language.EN]["by-hand"] in shown
    assert UI[Language.EN]["cut"] not in shown
    assert pc.core.engine.actions == {}
    monkeypatch.setattr(service_cli, "run_admin", lambda _e, _a: int(AdminExit.DECLINED))
    undone = runner.invoke(app, ["respond", "undo", "act-1"])
    assert undone.exit_code == ExitCode.UNDO_FAILED


def test_what_could_not_be_done_is_said(pc: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    entry = _start(pc.machine, ANYDESK)

    def fail(_ref: ProcessRef) -> None:
        from prohori.endpoint.os import NotPermittedError

        msg = "access is denied"
        raise NotPermittedError(msg)

    monkeypatch.setattr(pc.machine, "suspend_process", fail)
    shown = _help(["y", "n", "n", "n", "y", "n", "y"], "scam")
    assert "Not done: access is denied" in shown
    assert not _suspended(pc.machine, entry)
    assert {r.state for r in pc.core.engine.actions.values()} == {State.FAILED}


def test_no_option_can_answer_the_questions(pc: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(help_me, "at_terminal", lambda: False)
    _start(pc.machine, ANYDESK)
    done = runner.invoke(app, ["help-me", "scam", "--look"], input="y\n" * 9)
    assert done.exit_code == 0, done.output
    assert "AnyDesk: running now" in done.output
    assert pc.core.engine.actions == {}
    refused = runner.invoke(app, ["help-me", "scam", "--yes"])
    assert refused.exit_code == ExitCode.USAGE


@pytest.fixture(autouse=True)
def _on_windows(monkeypatch: pytest.MonkeyPatch) -> None:
    """These are about Windows, wherever the tests run; Linux has its own."""
    monkeypatch.setattr("prohori.cli.check_pc.on_linux", lambda: False)
