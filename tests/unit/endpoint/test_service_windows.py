# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The pywin32 service shell and the installer, without Windows' service control manager.

Windows only. Nothing here creates, starts or stops a service (R8, R12): the installer is
blocked by an autouse fixture, and the service class is built without registering with the
service control manager. The live test on a GitHub runner installs the real build."""

import sys
from pathlib import Path
from typing import Any

import pytest

assert sys.platform == "win32"  # collected on Windows only (tests/conftest.py)

import winreg

import win32service

from prohori.endpoint.service import elevate, installer, winservice
from prohori.endpoint.service.admin import AdminExit
from prohori.endpoint.service.layout import ServiceState
from prohori.endpoint.service.runner import (
    PBT_APMSUSPEND,
    SERVICE_CONTROL_POWEREVENT,
    SERVICE_CONTROL_PRESHUTDOWN,
    SERVICE_CONTROL_SHUTDOWN,
    SERVICE_CONTROL_STOP,
)


class FakeRunner:
    def __init__(self) -> None:
        self.controls: list[tuple[int, int]] = []
        self.ran = False

    def control(self, control: int, event_type: int = 0) -> None:
        self.controls.append((control, event_type))

    def run(self) -> None:
        self.ran = True


def _service() -> tuple[Any, FakeRunner, list[int]]:
    """A ProhoriService that never registers with the service control manager."""
    service: Any = object.__new__(winservice.ProhoriService)
    runner = FakeRunner()
    reported: list[int] = []
    service.runner = runner
    service.ReportServiceStatus = lambda state, *a, **k: reported.append(state)
    return service, runner, reported


def test_the_constants_match_pywin32() -> None:
    assert win32service.SERVICE_CONTROL_STOP == SERVICE_CONTROL_STOP
    assert win32service.SERVICE_CONTROL_SHUTDOWN == SERVICE_CONTROL_SHUTDOWN
    assert win32service.SERVICE_CONTROL_PRESHUTDOWN == SERVICE_CONTROL_PRESHUTDOWN
    assert win32service.SERVICE_CONTROL_POWEREVENT == SERVICE_CONTROL_POWEREVENT


def test_the_service_accepts_stop_shutdown_preshutdown_and_power() -> None:
    service, _runner, _reported = _service()
    accepted = service.GetAcceptedControls()
    for flag in (
        win32service.SERVICE_ACCEPT_STOP,
        win32service.SERVICE_ACCEPT_SHUTDOWN,
        win32service.SERVICE_ACCEPT_PRESHUTDOWN,
        win32service.SERVICE_ACCEPT_POWEREVENT,
    ):
        assert accepted & flag


def test_every_control_reaches_the_runner() -> None:
    service, runner, reported = _service()
    service.SvcStop()
    service.SvcShutdown()
    service.SvcOtherEx(SERVICE_CONTROL_PRESHUTDOWN, 0, None)
    service.SvcOtherEx(SERVICE_CONTROL_POWEREVENT, PBT_APMSUSPEND, None)
    assert runner.controls == [
        (SERVICE_CONTROL_STOP, 0),
        (SERVICE_CONTROL_SHUTDOWN, 0),
        (SERVICE_CONTROL_PRESHUTDOWN, 0),
        (SERVICE_CONTROL_POWEREVENT, PBT_APMSUSPEND),
    ]
    assert reported == [win32service.SERVICE_STOP_PENDING] * 2  # stop and preshutdown
    service.SvcDoRun()
    assert runner.ran


def test_the_installing_user_is_read_from_the_service_parameters(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class Key:
        def __enter__(self) -> "Key":
            return self

        def __exit__(self, *_: object) -> None:
            return None

    values = {"UserSid": "S-1-5-21-1-2-3-1001"}
    monkeypatch.setattr(winreg, "OpenKey", lambda *_a: Key())
    monkeypatch.setattr(winreg, "QueryValueEx", lambda _k, name: (values[name], 1))
    assert winservice.installing_user() == "S-1-5-21-1-2-3-1001"
    values["UserSid"] = "S-1-1-0"  # Everyone is never admitted
    assert winservice.installing_user() is None

    def missing(*_a: object) -> None:
        raise FileNotFoundError

    monkeypatch.setattr(winreg, "OpenKey", missing)
    assert winservice.installing_user() is None


def test_the_self_check_reports_where_code_came_from() -> None:
    report = winservice.self_check()
    assert report["frozen"] is False
    assert report["modules"] > 0
    assert Path(report["root"]).is_dir()
    assert isinstance(report["outside"], list)


def test_the_entry_point(capsys: pytest.CaptureFixture[str]) -> None:
    assert winservice.main(["--version"]) == 0
    assert capsys.readouterr().out.strip()
    assert winservice.main(["--self-check"]) == 0
    assert '"modules"' in capsys.readouterr().out
    assert winservice.main(["--bogus"]) == 2


def test_the_installer_is_blocked_in_tests(tmp_path: Path) -> None:
    with pytest.raises(installer.RealServiceManagerBlockedError):
        installer.install(tmp_path, None)
    with pytest.raises(installer.RealServiceManagerBlockedError):
        installer.start()
    with pytest.raises(installer.RealServiceManagerBlockedError):
        installer.stop()
    with pytest.raises(installer.RealServiceManagerBlockedError):
        installer.uninstall()


def test_no_prohori_service_is_installed_where_tests_run() -> None:
    assert installer.query() == ServiceState(installed=False)


def test_the_admin_step_of_the_executable(tmp_path: Path) -> None:
    # Reading the service control manager is allowed; changing anything is blocked in tests.
    assert winservice.main(["--admin", "start"]) == AdminExit.NOT_INSTALLED
    assert winservice.main(["--admin", "install", "--source", str(tmp_path)]) == AdminExit.FAILED
    assert winservice.main(["--admin", "nonsense"]) == AdminExit.USAGE


def test_no_real_administrator_prompt_in_tests(tmp_path: Path) -> None:
    assert isinstance(elevate.is_elevated(), bool)
    with pytest.raises(elevate.RealPromptBlockedError):
        elevate.relaunch(tmp_path / "prohori-service.exe", ["--admin", "start"])
