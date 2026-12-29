# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The pywin32 service shell and the installer, without Windows' service control manager.

Windows only. Nothing here creates, starts or stops a service (R8, R12): the installer is
blocked by an autouse fixture, and the service class is built without registering with the
service control manager. The live test on a GitHub runner installs the real build."""

import contextlib
import shutil
import sys
import threading
import uuid
from pathlib import Path
from typing import Any

import pytest

assert sys.platform == "win32"  # collected on Windows only (tests/conftest.py)

import winreg

import pywintypes
import win32api
import win32event
import win32security
import win32service

from prohori.endpoint.service import acl, elevate, installer, winservice
from prohori.endpoint.service.admin import AdminExit, BusyError
from prohori.endpoint.service.layout import EXE_NAME, Layout, ServiceState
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


def test_an_update_copies_beside_and_clears_the_one_before(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(installer, "SCM_BLOCKED", False)  # nothing below asks Windows' manager
    for name in ("own_as_administrators", "enable_privileges", "secure_folder", "reset_children"):
        monkeypatch.setattr(acl, name, lambda *_: None)
    monkeypatch.setattr(installer, "_delete_at_restart", lambda _: False)
    monkeypatch.setattr(acl, "delete_tree", shutil.rmtree)
    layout = Layout(tmp_path / "installed", tmp_path / "data")
    before = layout.executable("old")
    source = tmp_path / "source"
    for folder in (before.parent, source):
        folder.mkdir(parents=True)
        (folder / before.name).write_bytes(b"MZ")
    state = ServiceState(True, "running", 5, "C:\\other.exe")
    monkeypatch.setattr(installer, "query", lambda: state)
    with pytest.raises(installer.InstallError, match="is not touched"):
        installer.place(source, layout)
    assert list(layout.install_dir.iterdir()) == [before.parent]
    state = ServiceState(True, "running", 5, f'"{before}"')
    new = installer.place(source, layout)
    assert before.is_file()  # it may be running
    installer.clear(new, layout)
    assert before.is_file()  # the service still runs it, whatever somebody else believes
    state = ServiceState(True, "running", 5, new)
    installer.clear(new, layout)
    assert not before.parent.exists()
    assert (layout.installed(new) or tmp_path / "none").is_file()
    installer.clear("C:\\other.exe", layout)  # not ours: nothing is deleted
    assert len(list(layout.install_dir.iterdir())) == 1
    with pytest.raises(installer.InstallError, match="not a Prohori service build"):
        installer.place(tmp_path, layout)
    with pytest.raises(installer.InstallError, match="is not Prohori's program"):
        installer.point("C:\\other.exe", layout)
    with pytest.raises(installer.InstallError, match="is not there"):
        installer.point(f'"{before}"', layout)
    monkeypatch.setattr(shutil, "copytree", _half_a_copy)
    with pytest.raises(OSError, match="disk is full"):
        installer.place(source, layout)
    assert len(list(layout.install_dir.iterdir())) == 1  # the half is gone again


def _half_a_copy(_source: Path, target: Path) -> None:
    target.mkdir()
    (target / "half").write_bytes(b"x")
    raise OSError("the disk is full")


def test_only_one_at_a_time_puts_a_build_in_place() -> None:
    name, everybody = f"Local\\prohori-test-{uuid.uuid4().hex}", "D:P(A;;GA;;;WD)"
    said: list[str] = []

    def other() -> None:
        try:
            with installer.alone(name, everybody):
                said.append("in")
        except BusyError:
            said.append("busy")

    def ask() -> None:
        thread = threading.Thread(target=other)  # the lock belongs to a thread
        thread.start()
        thread.join(10)

    with installer.alone(name, everybody):
        ask()
    ask()
    assert said == ["busy", "in"]


def test_a_program_that_took_the_name_cannot_forbid_an_update(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def refuse(*_: object) -> None:
        raise pywintypes.error(5, "CreateMutex", "Access is denied.")

    monkeypatch.setattr(win32event, "CreateMutex", refuse)
    with installer.alone():
        pass


def test_a_service_that_does_not_listen_is_ended(monkeypatch: pytest.MonkeyPatch) -> None:
    ended: list[int] = []

    def refuse(_timeout: float) -> ServiceState:
        raise installer.InstallError("it hangs")

    monkeypatch.setattr(installer, "stop", refuse)
    monkeypatch.setattr(installer, "_end", ended.append)
    monkeypatch.setattr(installer, "_wait_for_exit", lambda *_: None)
    monkeypatch.setattr(installer, "query", lambda: ServiceState(True, "starting", 7))
    installer.halt()
    monkeypatch.setattr(installer, "query", lambda: ServiceState(True, "stopped"))
    installer.halt()
    assert ended == [7]


@pytest.mark.parametrize(("code", "fine"), [(1056, True), (5, False)])
def test_a_start_that_windows_made_itself_is_a_start(
    monkeypatch: pytest.MonkeyPatch, code: int, fine: bool
) -> None:
    def refuse(*_: object) -> None:
        raise pywintypes.error(code, "StartService", "said Windows")

    monkeypatch.setattr(installer, "SCM_BLOCKED", False)  # everything below is a stand-in
    monkeypatch.setattr(installer, "_service", lambda _: contextlib.nullcontext(1))
    monkeypatch.setattr(win32service, "StartService", refuse)
    monkeypatch.setattr(installer, "query", lambda: ServiceState(True, "running", 7))
    if fine:
        assert installer.start().state == "running"
    else:
        with pytest.raises(pywintypes.error):
            installer.start()


def test_the_installer_is_blocked_in_tests(tmp_path: Path) -> None:
    with pytest.raises(installer.RealServiceManagerBlockedError):
        installer.install(tmp_path, None)
    with pytest.raises(installer.RealServiceManagerBlockedError):
        installer.start()
    with pytest.raises(installer.RealServiceManagerBlockedError):
        installer.stop()
    with pytest.raises(installer.RealServiceManagerBlockedError):
        installer.uninstall()
    with pytest.raises(installer.RealServiceManagerBlockedError):
        installer.point("x")


def test_new_files_belong_to_the_administrators_even_from_git_bash(tmp_path: Path) -> None:
    """Git Bash hands its programs a token whose new files belong to the user. As an administrator
    (on GitHub's runners) that is put right; without administrator rights nothing changes."""
    token = win32security.OpenProcessToken(
        win32api.GetCurrentProcess(),
        win32security.TOKEN_ADJUST_DEFAULT | win32security.TOKEN_QUERY,
    )
    before = win32security.GetTokenInformation(token, win32security.TokenOwner)
    user = win32security.GetTokenInformation(token, win32security.TokenUser)[0]
    try:
        win32security.SetTokenInformation(token, win32security.TokenOwner, user)
        (tmp_path / "first").touch()
        assert not acl.trusted_owner(tmp_path / "first")
        worked = acl.own_as_administrators()
        assert worked == elevate.is_elevated()
        (tmp_path / "second").touch()
        assert acl.trusted_owner(tmp_path / "second") == worked
    finally:
        win32security.SetTokenInformation(token, win32security.TokenOwner, before)


def test_a_copy_that_vanished_is_noticed_before_a_service_is_made(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = tmp_path / "build"
    source.mkdir()
    (source / EXE_NAME).touch()
    layout = Layout(tmp_path / "installed", tmp_path / "data")
    monkeypatch.setattr(acl, "own_as_administrators", lambda: True)
    monkeypatch.setattr(acl, "secure_folder", lambda path, _sddl: path.mkdir(exist_ok=True))
    monkeypatch.setattr(acl, "reset_children", lambda _root: None)
    assert installer._copy_build(source, layout).is_file()

    def deletes(root: Path) -> None:
        for program in root.rglob(EXE_NAME):
            program.unlink()

    monkeypatch.setattr(acl, "reset_children", deletes)
    monkeypatch.setattr(acl, "delete_tree", lambda _path: None)
    with pytest.raises(installer.InstallError, match="missing after the copy"):
        installer._copy_build(source, layout)


def test_no_test_meets_an_installed_service() -> None:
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


def test_a_planted_hard_link_is_removed_without_touching_the_other_name(tmp_path: Path) -> None:
    other = tmp_path / "other.txt"
    other.write_text("kept", encoding="utf-8")
    (tmp_path / "taken").mkdir()
    planted = tmp_path / "taken" / "planted.txt"
    planted.hardlink_to(other)

    def rights() -> str:
        found = win32security.GetFileSecurity(
            str(other),
            win32security.OWNER_SECURITY_INFORMATION | win32security.DACL_SECURITY_INFORMATION,
        )
        return str(
            win32security.ConvertSecurityDescriptorToStringSecurityDescriptor(
                found, win32security.SDDL_REVISION_1, win32security.DACL_SECURITY_INFORMATION
            )
        )

    before = rights()
    acl.delete_tree(planted)
    assert not planted.exists()
    assert (other.read_text(encoding="utf-8"), rights()) == ("kept", before)


def test_what_is_handed_out_can_be_read_by_one_user_and_changed_by_none(
    tmp_path: Path,
) -> None:
    """With Windows' own rights, where the tests run as an administrator (on GitHub)."""
    import ctypes

    if not ctypes.windll.shell32.IsUserAnAdmin():
        pytest.skip("only an administrator can hand anything out")
    from datetime import UTC, datetime

    import win32security

    from prohori.endpoint.service import acl
    from prohori.endpoint.service.layout import handed_sddl
    from prohori.endpoint.vault import Settings, Vault

    home = tmp_path / "home"
    home.mkdir()
    (home / "a.txt").write_text("one", encoding="utf-8")
    (tmp_path / "vault").mkdir()  # the service makes it at its start
    vault = Vault(tmp_path / "vault", lambda: datetime.now(UTC))
    run = vault.back_up(Settings(folders=(str(home),)))
    sid = "S-1-5-21-1-2-3-1001"
    acl.enable_privileges()
    acl.own_as_administrators()
    vault.hand_out(run.id, lambda p: acl.secure_folder(p, handed_sddl(sid)))
    (file,) = list(vault.handed.rglob("a.txt"))
    rights = win32security.GetNamedSecurityInfo(
        str(file), win32security.SE_FILE_OBJECT, win32security.DACL_SECURITY_INFORMATION
    ).GetSecurityDescriptorDacl()
    found = {
        win32security.ConvertSidToStringSid(rights.GetAce(i)[2]): rights.GetAce(i)[1]
        for i in range(rights.GetAceCount())
    }
    assert set(found) == {"S-1-5-18", "S-1-5-32-544", sid}
    writes = 0x2 | 0x4 | 0x10000 | 0x40000 | 0x80000  # write, append, delete, change the rights
    assert found[sid] & writes == 0
    assert found[sid] & 0x1
