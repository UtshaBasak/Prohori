# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The administrator step behind ``prohori service install|start|stop|uninstall``, on a fake
machine: what each action does, the uninstall order and its refusals, exit codes, arguments."""

import contextlib
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

from prohori.endpoint.os import ProcessRef
from prohori.endpoint.sensors.sysmon import Feature, SysmonState
from prohori.endpoint.service import admin
from prohori.endpoint.service.admin import (
    ACTIONS,
    AdminExit,
    BusyError,
    admin_arguments,
    checkup_fix,
    command_line,
    install,
    message,
    run,
    start,
    stop,
    uninstall,
    update,
)
from prohori.endpoint.service.layout import ServiceState

SID = "S-1-5-21-1-2-3-1001"


@dataclass
class FakeControl:
    state: ServiceState = field(default_factory=lambda: ServiceState(installed=False))
    release: list[dict[str, Any]] = field(default_factory=list)
    remediation: list[dict[str, Any]] = field(default_factory=list)
    calls: list[str] = field(default_factory=list)
    fail_on: str | None = None

    def _call(self, name: str) -> None:
        self.calls.append(name)
        if name == self.fail_once:
            self.fail_once = None
            raise RuntimeError(name)
        if name == self.fail_on:
            msg = f"{name} failed"
            raise RuntimeError(msg)

    def query(self) -> ServiceState:
        return self.state

    def install(self, source: Path, user_sid: str | None) -> None:
        self._call(f"install {source.name} {user_sid}")
        self.state = ServiceState(installed=True, state="stopped")

    answering: bool = True
    asked: int = 0
    fail_once: str | None = None

    def halt(self) -> None:
        self._call("halt")
        self.state = ServiceState(installed=True, state="stopped")

    def place(self, source: Path) -> str:
        self._call(f"place {source.name}")
        return "new"

    def point(self, command_line: str) -> None:
        self._call(f"point {command_line}")

    #: Whether the build before answers once it is back.
    old_answers: bool = True
    busy: bool = False
    held: bool = False

    @contextlib.contextmanager
    def alone(self) -> Iterator[None]:
        if self.busy:
            raise BusyError
        self.held = True
        yield
        self.held = False

    def answers(self, *, any_version: bool = False) -> bool:
        self.asked += 1
        return self.old_answers if any_version else self.answering

    def clear(self, keep: str) -> None:
        self._call(f"clear {keep}")

    def start(self) -> None:
        self._call("start")
        self.state = ServiceState(installed=True, state="running", pid=10)

    def stop(self) -> None:
        self._call("stop")
        self.state = ServiceState(installed=True, state="stopped")

    def release_containment(self, *, running: bool) -> list[dict[str, Any]]:
        self._call(f"release running={running}")
        return self.release

    def hand_out(self, run_id: str, user_sid: str) -> int:
        self._call(f"hand out {run_id} {user_sid}")
        return 3

    def remediation_in_effect(self) -> list[dict[str, Any]]:
        return self.remediation

    def remove(self, *, keep_data: bool) -> None:
        self._call(f"remove keep_data={keep_data}")
        self.state = ServiceState(installed=False)

    sysmon: SysmonState = field(default_factory=lambda: SysmonState(Feature.DISABLED))
    config: Path | None = field(default_factory=lambda: Path("C:/Program Files/Prohori/x/c.xml"))
    restart: bool = False
    builtin: Path | None = field(default_factory=lambda: Path("C:/Windows/System32/Sysmon.exe"))
    saved: Path | None = field(default_factory=lambda: Path("C:/ProgramData/Prohori/state/b.reg"))

    def sysmon_state(self) -> SysmonState:
        return self.sysmon

    def sysmon_config(self) -> Path | None:
        return self.config

    def backup_sysmon(self, state: SysmonState) -> Path | None:
        self._call(f"backup {state.driver}")
        return self.saved

    def enable_sysmon(self) -> bool:
        self._call("enable")
        return self.restart

    def builtin_sysmon(self) -> Path | None:
        return self.builtin

    def apply_sysmon(self, binary: Path, config: Path, *, install: bool, accept_eula: bool) -> None:
        self._call(f"apply {binary.name} {'-i' if install else '-c'} eula={accept_eula}")

    fix_result: dict[str, Any] = field(default_factory=lambda: {"ok": True, "detail": "done"})

    def checkup_fix(self, fix_id: str, *, undo: bool) -> dict[str, Any]:
        self._call(f"fix {fix_id} undo={undo}")
        return self.fix_result

    def contain(self, what: str, processes: Sequence[ProcessRef]) -> list[dict[str, Any]]:
        self._call(f"contain {what} {len(processes)}")
        return self.release

    def undo(self, action_id: str) -> list[dict[str, Any]]:
        self._call(f"undo {action_id}")
        return self.release

    def request(self, cmd: str, **args: object) -> list[dict[str, Any]]:
        self._call(f"{cmd} {args}")
        return self.release


def _running() -> FakeControl:
    return FakeControl(state=ServiceState(installed=True, state="running", pid=10))


def test_install_copies_creates_and_starts(tmp_path: Path) -> None:
    control = FakeControl()
    assert install(control, tmp_path / "build", SID, start=True).code is AdminExit.OK
    assert control.calls == [f"install build {SID}", "start"]


def _old(state: str) -> FakeControl:
    return FakeControl(state=ServiceState(installed=True, state=state, command_line="old"))


def test_an_update_keeps_the_old_one_until_the_new_one_answers(tmp_path: Path) -> None:
    control = _old("running")
    assert update(control, tmp_path / "build").code is AdminExit.OK
    assert control.calls == ["place build", "stop", "point new", "start", "clear new"]


def test_a_paused_service_is_updated_and_stays_paused(tmp_path: Path) -> None:
    control = _old("stopped")
    assert update(control, tmp_path / "build").code is AdminExit.OK
    assert control.calls == ["place build", "point new"]  # the one before is kept


def test_a_new_one_that_does_not_answer_is_taken_back(tmp_path: Path) -> None:
    control = _old("running")
    control.answering = False
    done = update(control, tmp_path / "build")
    assert done.code is AdminExit.NOT_UPDATED
    assert "does not answer" in done.notes[0]
    assert control.calls[-4:] == ["point old", "halt", "start", "clear old"]
    assert control.state.state == "running"


def test_a_new_one_that_cannot_be_put_in_place_is_taken_back(tmp_path: Path) -> None:
    control = _old("running")
    control.fail_on = "point new"
    assert update(control, tmp_path / "build").code is AdminExit.NOT_UPDATED
    assert control.calls[-4:] == ["point old", "halt", "start", "clear old"]


def test_a_new_one_that_does_not_start_is_taken_back(tmp_path: Path) -> None:
    control = _old("running")
    control.fail_once = "start"
    assert update(control, tmp_path / "build").code is AdminExit.NOT_UPDATED
    # Windows starts a crashed service again by itself: it has to find the old build by then
    assert control.calls[2:] == ["point new", "start", "point old", "halt", "start", "clear old"]
    assert control.state.state == "running"
    assert control.asked == 1  # the old one was waited for


def test_one_that_is_just_starting_counts_as_running(tmp_path: Path) -> None:
    control = _old("starting")
    update(control, tmp_path / "build")
    assert "start" in control.calls


def test_if_even_the_old_one_does_not_start_it_is_a_failure(tmp_path: Path) -> None:
    control = _old("running")
    control.fail_on = "start"
    assert run(["update", "--source", str(tmp_path / "build")], control) == AdminExit.FAILED
    assert "clear old" not in control.calls


def test_an_old_one_that_stays_silent_is_not_called_back(tmp_path: Path) -> None:
    control = _old("running")
    control.answering = control.old_answers = False
    done = update(control, tmp_path / "build")
    assert done.code is AdminExit.FAILED
    assert "clear old" not in control.calls


@pytest.mark.parametrize("action", ["install", "update", "uninstall"])
def test_never_two_of_these_at_once(tmp_path: Path, action: str) -> None:
    source = [] if action == "uninstall" else ["--source", str(tmp_path / "build")]
    control = FakeControl(busy=True) if action == "install" else _old("running")
    control.busy = True
    assert run([action, *source], control) == AdminExit.BUSY
    assert control.calls == []
    control.busy = False
    assert run([action, *source], control) == AdminExit.OK
    assert not control.held


def test_leftovers_do_not_spoil_an_update(tmp_path: Path) -> None:
    control = _old("running")
    control.fail_on = "clear new"
    assert update(control, tmp_path / "build").code is AdminExit.OK


def test_a_copy_that_fails_touches_nothing(tmp_path: Path) -> None:
    control = _old("running")
    control.fail_on = "place build"
    words = ["update", "--source", str(tmp_path / "build")]
    assert run(words, control) == AdminExit.FAILED
    assert control.calls == ["place build"]
    assert run(["update"], control) == AdminExit.USAGE
    assert run(words, FakeControl()) == AdminExit.NOT_INSTALLED


def test_install_can_leave_it_stopped(tmp_path: Path) -> None:
    control = FakeControl()
    install(control, tmp_path / "build", None, start=False)
    assert control.calls == ["install build None"]


def test_install_refuses_twice_and_a_bad_sid(tmp_path: Path) -> None:
    assert install(_running(), tmp_path, SID, start=True).code is AdminExit.ALREADY_INSTALLED
    bad = install(FakeControl(), tmp_path, "S-1-1-0", start=True)
    assert bad.code is AdminExit.USAGE


def test_start_and_stop_only_act_when_needed() -> None:
    control = _running()
    assert start(control).code is AdminExit.OK
    assert stop(control).code is AdminExit.OK
    assert stop(control).code is AdminExit.OK
    assert start(control).code is AdminExit.OK
    assert control.calls == ["stop", "start"]
    assert start(FakeControl()).code is AdminExit.NOT_INSTALLED
    assert stop(FakeControl()).code is AdminExit.NOT_INSTALLED


def test_uninstall_undoes_containment_first_then_removes_and_keeps_data() -> None:
    control = _running()
    control.release = [{"id": "act-1", "ok": True}, {"id": "act-2", "ok": True}]
    outcome = uninstall(control, remove_data=False)
    assert outcome.code is AdminExit.OK
    assert control.calls == ["release running=True", "remove keep_data=True"]


def test_a_stopped_service_is_released_on_its_journal() -> None:
    control = FakeControl(state=ServiceState(installed=True, state="stopped"))
    uninstall(control, remove_data=False)
    assert control.calls[0] == "release running=False"


def test_a_failed_release_removes_nothing() -> None:
    control = _running()
    control.release = [{"id": "act-1", "ok": True}, {"id": "act-2", "ok": False}]
    outcome = uninstall(control, remove_data=False)
    assert outcome.code is AdminExit.RELEASE_FAILED
    assert outcome.notes == ["act-2"]
    assert not any(c.startswith("remove") for c in control.calls)
    assert control.state.installed


def test_removing_data_is_refused_while_files_are_quarantined() -> None:
    control = _running()
    control.remediation = [{"id": "act-3", "action": "quarantine_file"}]
    assert uninstall(control, remove_data=True).code is AdminExit.DATA_IN_USE
    assert control.calls == []  # nothing undone either
    control.remediation = []
    assert uninstall(control, remove_data=True).code is AdminExit.OK
    assert control.calls[-1] == "remove keep_data=False"


def test_uninstall_without_a_service_clears_leftovers() -> None:
    control = FakeControl()
    assert uninstall(control, remove_data=False).code is AdminExit.NOT_INSTALLED
    assert control.calls == ["remove keep_data=True"]


@pytest.mark.parametrize(
    ("argv", "code"),
    [
        (["install", "--source", "C:\\b", "--user-sid", SID], AdminExit.OK),
        (["start"], AdminExit.NOT_INSTALLED),
        (["stop"], AdminExit.NOT_INSTALLED),
        (["uninstall"], AdminExit.NOT_INSTALLED),
        (["install"], AdminExit.USAGE),  # install needs --source
        (["start", "--source", "C:\\b"], AdminExit.USAGE),
        (["format-the-disk"], AdminExit.USAGE),
        ([], AdminExit.USAGE),
    ],
)
def test_run(argv: list[str], code: AdminExit) -> None:
    assert run(argv, FakeControl()) == code


def test_run_reports_a_failure_as_a_code() -> None:
    control = FakeControl(fail_on="start")
    assert run(["install", "--source", "C:\\b"], control) == AdminExit.FAILED


def test_the_arguments_round_trip() -> None:
    source = Path("My Builds") / "svc"
    args = admin_arguments("install", source=source, user_sid=SID, start=False)
    assert args[:2] == ["--admin", "install"]
    control = FakeControl()
    assert run(args[1:], control) == AdminExit.OK
    assert control.calls == [f"install svc {SID}"]
    assert admin_arguments("uninstall", remove_data=True) == [
        "--admin",
        "uninstall",
        "--remove-data",
    ]
    assert f'"{source}"' in command_line(args)  # quoted: it has spaces


def test_every_code_has_a_message() -> None:
    for code in AdminExit:
        assert message(code)
    assert "declined" in message(1223)
    assert "code 77" in message(77)
    changing = {"install", "update", "start", "stop", "uninstall", "sysmon", "checkup-fix"}
    answers = {
        "undo",
        "approve",
        "decline",
        "mcp-approve",
        "reset-limit",
        "reload-policy",
        "test-message",
        "release-all",
        "policy-level",
        "startup-disable",
    }
    assert set(ACTIONS) == changing | answers | {"contain", "hand-out"}


@pytest.mark.parametrize(
    ("argv", "asked"),
    [
        (["approve", "--id", "prop-12"], "approve {'id': 'prop-12'}"),
        (["decline", "--id", "prop-12"], "decline {'id': 'prop-12'}"),
        (["reset-limit"], "reset_breaker {}"),
        (["startup-disable", "--id", "st-0a1b2c3d"], "startup_disable {'id': 'st-0a1b2c3d'}"),
        (["reload-policy"], "reload_policy {}"),
        (["test-message"], "test_message {}"),
        (
            ["policy-level", "--level", "ask"],
            "policy_level {'level': 'ask', 'replace': False}",
        ),
    ],
)
def test_answers_go_through_the_running_service(argv: list[str], asked: str) -> None:
    control = _installed()
    control.release = [{"ok": True}]
    assert run(argv, control) == AdminExit.OK
    assert control.calls[-1] == asked
    control.release = [{"ok": False, "detail": "no"}]
    assert run(argv, control) == AdminExit.NOT_CONTAINED
    assert run(["approve", "--id", "act-1"], control) == AdminExit.USAGE
    assert run(["decline"], control) == AdminExit.USAGE
    assert run(["startup-disable", "--id", "act-1"], control) == AdminExit.USAGE


# ---------------------------------------------------------------------- Sysmon (step 46b)


def _installed(**sysmon: object) -> FakeControl:
    control = FakeControl(state=ServiceState(installed=True, state="running", pid=10))
    for name, value in sysmon.items():
        setattr(control, name, value)
    return control


def test_sysmon_turns_the_feature_on_and_installs_with_the_eula_accepted() -> None:
    control = _installed()
    assert run(["sysmon", "--accept-eula"], control) == AdminExit.OK
    assert control.calls == ["enable", "apply Sysmon.exe -i eula=True"]


def test_sysmon_installs_when_the_feature_is_already_on() -> None:
    control = _installed(sysmon=SysmonState(Feature.ENABLED))
    assert run(["sysmon", "--accept-eula"], control) == AdminExit.OK
    assert control.calls == ["apply Sysmon.exe -i eula=True"]


def test_installing_sysmon_needs_the_eula() -> None:
    control = _installed()
    assert run(["sysmon"], control) == AdminExit.USAGE
    assert control.calls == []


def test_a_needed_restart_stops_before_installing() -> None:
    control = _installed(restart=True)
    assert run(["sysmon", "--accept-eula"], control) == AdminExit.RESTART_NEEDED
    assert control.calls == ["enable"]


def test_an_installed_sysmon_is_reconfigured_after_saving_its_settings() -> None:
    state = SysmonState(Feature.ABSENT, "Sysmon64", r"C:\Windows\Sysmon64.exe", True, "SysmonDrv")
    control = _installed(sysmon=state)
    assert run(["sysmon"], control) == AdminExit.OK  # no new licence to accept
    assert control.calls == ["backup SysmonDrv", "apply Sysmon64.exe -c eula=False"]


def test_nothing_is_reconfigured_if_the_settings_were_not_saved() -> None:
    state = SysmonState(Feature.ABSENT, "Sysmon64", r"C:\Windows\Sysmon64.exe", True, None)
    control = _installed(sysmon=state, saved=None)
    assert run(["sysmon"], control) == AdminExit.FAILED
    assert not any(c.startswith("apply") for c in control.calls)


def test_a_sysmon_outside_the_windows_folder_is_not_run() -> None:
    state = SysmonState(Feature.ABSENT, "Sysmon64", r"C:\Users\me\Sysmon64.exe", True, "Drv")
    control = _installed(sysmon=state)
    assert run(["sysmon"], control) == AdminExit.FAILED
    assert control.calls == []


def test_without_built_in_or_installed_sysmon_nothing_is_done() -> None:
    control = _installed(sysmon=SysmonState(Feature.ABSENT))
    assert run(["sysmon", "--accept-eula"], control) == AdminExit.SYSMON_UNAVAILABLE
    assert control.calls == []


def test_sysmon_needs_the_service_and_its_configuration() -> None:
    assert run(["sysmon", "--accept-eula"], FakeControl()) == AdminExit.NOT_INSTALLED
    assert run(["sysmon", "--accept-eula"], _installed(config=None)) == AdminExit.FAILED
    assert run(["sysmon", "--accept-eula"], _installed(builtin=None)) == AdminExit.FAILED


def test_checkup_fix_goes_through_the_running_service() -> None:
    control = _running()
    assert checkup_fix(control, "autorun", undo=False).code is AdminExit.OK
    assert checkup_fix(control, "autorun", undo=True).code is AdminExit.OK
    assert control.calls == ["fix autorun undo=False", "fix autorun undo=True"]


def test_checkup_fix_refusals() -> None:
    assert checkup_fix(_running(), "defender-tamper", undo=False).code is AdminExit.USAGE
    assert checkup_fix(_running(), None, undo=False).code is AdminExit.USAGE
    assert checkup_fix(FakeControl(), "autorun", undo=False).code is AdminExit.NOT_INSTALLED
    stopped = FakeControl(state=ServiceState(installed=True, state="stopped"))
    assert checkup_fix(stopped, "autorun", undo=False).code is AdminExit.SERVICE_STOPPED
    refused = _running()
    refused.fix_result = {"ok": False, "detail": "Windows did not take the change"}
    outcome = checkup_fix(refused, "autorun", undo=False)
    assert outcome.code is AdminExit.FIX_NOT_MADE
    assert outcome.notes == ["Windows did not take the change"]


def test_checkup_fix_arguments_and_run() -> None:
    args = admin_arguments("checkup-fix", fix="firewall-logging", undo=True)
    assert args == ["--admin", "checkup-fix", "--fix", "firewall-logging", "--undo"]
    control = _running()
    assert run(args[1:], control) == AdminExit.OK
    assert control.calls == ["fix firewall-logging undo=True"]
    assert "not running" in message(AdminExit.SERVICE_STOPPED)
    assert "checkup fix --list" in message(AdminExit.FIX_NOT_MADE)


def test_copies_are_handed_to_one_user_only() -> None:
    sid = "S-1-5-21-1-2-3-1001"
    words = admin.admin_arguments("hand-out", action_id="20261229T165200Z-0a1b2c", user_sid=sid)
    control = FakeControl()
    assert admin.run(words[1:], control) == admin.AdminExit.NOT_INSTALLED
    control.state = ServiceState(installed=True, state="running")
    assert admin.run(words[1:], control) == admin.AdminExit.OK
    assert control.calls == [f"hand out 20261229T165200Z-0a1b2c {sid}"]
    for wrong in (["hand-out", "--id", "x"], ["hand-out", "--id", "x", "--user-sid", "S-1-1-0"]):
        assert admin.run(wrong, control) == admin.AdminExit.USAGE
    assert len(control.calls) == 1
