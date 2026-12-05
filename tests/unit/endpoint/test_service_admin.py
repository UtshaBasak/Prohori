# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The administrator step behind ``prohori service install|start|stop|uninstall``, on a fake
machine: what each action does, the uninstall order and its refusals, exit codes, arguments."""

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

from prohori.endpoint.service.admin import (
    ACTIONS,
    AdminExit,
    admin_arguments,
    command_line,
    install,
    message,
    run,
    start,
    stop,
    uninstall,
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
        if name == self.fail_on:
            msg = f"{name} failed"
            raise RuntimeError(msg)

    def query(self) -> ServiceState:
        return self.state

    def install(self, source: Path, user_sid: str | None) -> None:
        self._call(f"install {source.name} {user_sid}")
        self.state = ServiceState(installed=True, state="stopped")

    def start(self) -> None:
        self._call("start")
        self.state = ServiceState(installed=True, state="running", pid=10)

    def stop(self) -> None:
        self._call("stop")
        self.state = ServiceState(installed=True, state="stopped")

    def release_containment(self, *, running: bool) -> list[dict[str, Any]]:
        self._call(f"release running={running}")
        return self.release

    def remediation_in_effect(self) -> list[dict[str, Any]]:
        return self.remediation

    def remove(self, *, keep_data: bool) -> None:
        self._call(f"remove keep_data={keep_data}")
        self.state = ServiceState(installed=False)


def _running() -> FakeControl:
    return FakeControl(state=ServiceState(installed=True, state="running", pid=10))


def test_install_copies_creates_and_starts(tmp_path: Path) -> None:
    control = FakeControl()
    assert install(control, tmp_path / "build", SID, start=True).code is AdminExit.OK
    assert control.calls == [f"install build {SID}", "start"]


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
    args = admin_arguments(
        "install", source=Path("C:\\Users\\me\\My Builds\\svc"), user_sid=SID, start=False
    )
    assert args[:2] == ["--admin", "install"]
    control = FakeControl()
    assert run(args[1:], control) == AdminExit.OK
    assert control.calls == [f"install svc {SID}"]
    assert admin_arguments("uninstall", remove_data=True) == [
        "--admin",
        "uninstall",
        "--remove-data",
    ]
    assert '"C:\\Users\\me\\My Builds\\svc"' in command_line(args)  # quoted: it has spaces


def test_every_code_has_a_message() -> None:
    for code in AdminExit:
        assert message(code)
    assert "declined" in message(1223)
    assert "code 77" in message(77)
    assert set(ACTIONS) == {"install", "start", "stop", "uninstall"}
