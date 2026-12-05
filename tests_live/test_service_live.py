# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The frozen Prohori service, installed for real on a disposable GitHub Windows runner (R8).

Never on anyone's PC (R12). The ``Service live`` job builds the service, sets
``PROHORI_SERVICE_BUILD`` to the build folder and runs this module; without that variable it is
skipped. In order, it:

1. plants what a non-administrator could leave in ``C:\\ProgramData\\Prohori`` before Prohori is
   installed: a junction to a folder outside, a policy and an audit key of their own;
2. installs, with a ``sitecustomize.py`` on the service's ``PYTHONPATH``, and starts;
3. checks the service answers (also to a Basic-User token), the folders were taken over, the
   install folder cannot be changed by users, and no code came from a user-writable folder;
4. stops (a ``stop`` record, then no gap at the next start) and uninstalls.
"""

import base64
import json
import os
import secrets
import subprocess
import sys
import time
import winreg
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from tests_live.conftest import LIVE

if not LIVE:  # a second guard, should the collection rule ever change
    pytest.skip("live Windows tests run only on GitHub Windows runners", allow_module_level=True)

BUILD = os.environ.get("PROHORI_SERVICE_BUILD")
if not BUILD:
    pytest.skip("PROHORI_SERVICE_BUILD names no service build", allow_module_level=True)

import ntsecuritycon
import win32security

from prohori.endpoint.audit import FileKeyStore, read_records
from prohori.endpoint.service import acl, installer, pipe
from prohori.endpoint.service.layout import DEFAULT_LAYOUT, SERVICE_NAME

LAYOUT = DEFAULT_LAYOUT
SYSTEM32 = Path(os.environ.get("SYSTEMROOT", "C:\\Windows")) / "System32"
PLANTED_KEY = b"p" * 32
#: Users who are not administrators, and the runner's own user (whose programs, AI agents
#: included, run unelevated).
UNPRIVILEGED = {"S-1-5-32-545", "S-1-5-11", "S-1-1-0", "S-1-5-4", "S-1-3-0"}
WRITE = (
    ntsecuritycon.FILE_WRITE_DATA
    | ntsecuritycon.FILE_APPEND_DATA
    | ntsecuritycon.FILE_WRITE_EA
    | ntsecuritycon.FILE_WRITE_ATTRIBUTES
    | ntsecuritycon.FILE_DELETE_CHILD
    | ntsecuritycon.DELETE
    | ntsecuritycon.WRITE_DAC
    | ntsecuritycon.WRITE_OWNER
    | ntsecuritycon.GENERIC_WRITE
    | ntsecuritycon.GENERIC_ALL
)
BASIC_USER_CHECK = """
import json, sys
import win32api, win32security
from prohori.endpoint.service.pipe import PipeClient

token = win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32security.TOKEN_QUERY)
out = {"elevated": bool(win32security.GetTokenInformation(token, win32security.TokenElevation))}
try:
    out["status_ok"] = PipeClient().send("status").ok
    answer = PipeClient().send("reset_breaker")
    out["reset_ok"] = answer.ok
    out["reset_error"] = answer.error.value if answer.error else None
except Exception as error:
    out["error"] = repr(error)
with open(sys.argv[1], "w", encoding="utf-8") as handle:
    json.dump(out, handle)
"""


def _sid(text: str) -> Any:
    return win32security.ConvertStringSidToSid(text)


def _own_as(path: Path, sid: str) -> None:
    """Make ``sid`` the owner, as if that user had created ``path``."""
    win32security.SetNamedSecurityInfo(
        str(path),
        win32security.SE_FILE_OBJECT,
        win32security.OWNER_SECURITY_INFORMATION,
        _sid(sid),
        None,
        None,
        None,
    )


def _aces(path: Path) -> list[tuple[str, int, int]]:
    """(SID, access mask, ACE type) for every entry of ``path``'s access list."""
    descriptor = win32security.GetNamedSecurityInfo(
        str(path), win32security.SE_FILE_OBJECT, win32security.DACL_SECURITY_INFORMATION
    )
    dacl = descriptor.GetSecurityDescriptorDacl()
    entries = []
    for index in range(dacl.GetAceCount()):
        (ace_type, _flags), mask, sid = dacl.GetAce(index)
        entries.append((str(win32security.ConvertSidToStringSid(sid)), int(mask), int(ace_type)))
    return entries


def _protected(path: Path) -> bool:
    descriptor = win32security.GetNamedSecurityInfo(
        str(path), win32security.SE_FILE_OBJECT, win32security.DACL_SECURITY_INFORMATION
    )
    control, _revision = descriptor.GetSecurityDescriptorControl()
    return bool(control & win32security.SE_DACL_PROTECTED)


def _plant(user_sid: str, outside: Path) -> None:
    data = LAYOUT.data_dir
    assert not data.exists(), "the runner already has a Prohori data folder"
    data.mkdir()
    outside.mkdir()
    subprocess.run(
        [str(SYSTEM32 / "cmd.exe"), "/d", "/c", "mklink", "/J", str(LAYOUT.audit_dir), outside],
        check=True,
        capture_output=True,
    )
    LAYOUT.policy_file.write_text("version: 1\nmode: enforce\n", encoding="utf-8")
    LAYOUT.keys_dir.mkdir()
    LAYOUT.key_file.write_bytes(base64.b64encode(PLANTED_KEY))
    for path in (LAYOUT.policy_file, LAYOUT.key_file, LAYOUT.keys_dir):
        _own_as(path, user_sid)


def _set_service_environment(writable: Path) -> None:
    key_path = f"SYSTEM\\CurrentControlSet\\Services\\{SERVICE_NAME}"
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path, 0, winreg.KEY_SET_VALUE) as key:
        winreg.SetValueEx(key, "Environment", 0, winreg.REG_MULTI_SZ, [f"PYTHONPATH={writable}"])


def _plant_sitecustomize(writable: Path) -> Path:
    marker = writable / "LOADED"
    code = f"import pathlib\npathlib.Path({str(marker)!r}).write_text('loaded')\n"
    (writable / "sitecustomize.py").write_text(code, encoding="utf-8")
    (writable / "usercustomize.py").write_text(code, encoding="utf-8")
    return marker


class Installed:
    def __init__(self, tmp: Path) -> None:
        self.user = pipe.current_user_sid()
        self.writable = tmp / "writable"
        self.writable.mkdir()
        self.outside = tmp / "outside"
        self.marker = _plant_sitecustomize(self.writable)


@pytest.fixture(scope="module")
def installed(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Installed]:
    state = Installed(tmp_path_factory.mktemp("service"))
    assert not installer.query().installed, "the runner already has a Prohori service"
    acl.enable_privileges()
    _plant(state.user, state.outside)
    try:
        installer.install(Path(BUILD or ""), state.user)
        _set_service_environment(state.writable)
        installer.start()
        yield state
    finally:
        installer.uninstall(keep_data=False)


def _records() -> list[dict[str, Any]]:
    return read_records(LAYOUT.audit_dir)


def _wait_for(check: Any, seconds: float = 30) -> None:
    deadline = time.monotonic() + seconds
    while not check():
        if time.monotonic() > deadline:
            pytest.fail("timed out")
        time.sleep(0.25)


def test_the_service_runs_and_answers(installed: Installed) -> None:
    state = installer.query()
    assert state.state == "running"
    assert state.command_line.strip('"').lower() == str(LAYOUT.executable).lower()
    answer = pipe.PipeClient().send("status")  # the real client, with the real server check
    assert answer.ok, answer.message
    print(json.dumps(answer.result, indent=2))
    assert answer.result["mode"] == "observe"  # the planted "enforce" policy was not used
    assert answer.result["last_gap"] is None
    assert answer.result["policy_problems"] == []


def test_the_data_folders_were_taken_over(installed: Installed) -> None:
    assert not acl.is_link(LAYOUT.audit_dir)
    assert LAYOUT.audit_dir.is_dir()
    assert list(installed.outside.iterdir()) == []  # nothing was written through the junction
    assert not LAYOUT.policy_file.exists()  # the planted policy was deleted, not adopted
    key = FileKeyStore(LAYOUT.key_file).get()
    assert key is not None
    assert key != PLANTED_KEY  # the planted key was deleted and a new one made
    for folder, _sddl in LAYOUT.folders():
        assert _protected(folder), folder
    for folder in (LAYOUT.keys_dir, LAYOUT.quarantine_dir, LAYOUT.snapshot_dir):
        assert {sid for sid, _m, _t in _aces(folder)} <= {"S-1-5-18", "S-1-5-32-544"}, folder
    assert {sid for sid, _m, _t in _aces(LAYOUT.key_file)} <= {"S-1-5-18", "S-1-5-32-544"}
    for folder in (LAYOUT.data_dir, LAYOUT.audit_dir, LAYOUT.checkpoint_dir):
        for sid, mask, ace_type in _aces(folder):
            if ace_type == win32security.ACCESS_ALLOWED_ACE_TYPE and sid in UNPRIVILEGED:
                assert not mask & WRITE, (folder, sid, hex(mask))


def test_users_cannot_change_the_installed_code(installed: Installed) -> None:
    checked = [LAYOUT.install_dir, LAYOUT.executable, LAYOUT.install_dir / "_internal"]
    checked += sorted((LAYOUT.install_dir / "_internal").glob("*.dll"))[:5]
    for path in checked:
        for sid, mask, ace_type in _aces(path):
            if ace_type != win32security.ACCESS_ALLOWED_ACE_TYPE:
                continue
            if sid in UNPRIVILEGED or sid == installed.user:
                assert not mask & WRITE, (path, sid, hex(mask))
    assert _protected(LAYOUT.install_dir)


def test_no_code_is_loaded_from_a_user_writable_folder(installed: Installed) -> None:
    env = dict(os.environ, PYTHONPATH=str(installed.writable), PYTHONHOME=str(installed.writable))
    result = subprocess.run(
        [str(LAYOUT.executable), "--self-check"],
        env=env,
        capture_output=True,
        text=True,
        check=True,
        timeout=60,
    )
    report = json.loads(result.stdout)
    print(json.dumps(report, indent=2))
    assert report["frozen"] is True
    assert report["outside"] == []
    assert report["ignore_environment"] is True
    assert all(str(LAYOUT.install_dir).lower() in p.lower() for p in report["sys_path"])
    assert not installed.marker.exists()  # neither here nor in the running service
    events = [r["data"].get("event") for r in _records() if r["kind"] == "note"]
    assert "code loaded from outside the install folder" not in events


def test_an_unelevated_token_can_check_the_service(installed: Installed) -> None:
    script = installed.writable / "basic_user.py"
    script.write_text(BASIC_USER_CHECK, encoding="utf-8")
    out = installed.writable / f"basic-{secrets.token_hex(4)}.json"
    launcher = installed.writable / "basic_user.cmd"
    launcher.write_text(f'@"{sys.executable}" "{script}" "{out}"\r\n', encoding="ascii")
    result = subprocess.run(
        [str(SYSTEM32 / "runas.exe"), "/trustlevel:0x20000", str(launcher)],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    print(result.returncode, result.stdout, result.stderr)
    _wait_for(out.exists, 90)
    time.sleep(0.5)
    report = json.loads(out.read_text(encoding="utf-8"))
    print(report)
    assert "error" not in report, report
    assert report["status_ok"] is True  # the client trusts the real service without admin
    if report["elevated"] is False:
        assert report["reset_ok"] is False
        assert report["reset_error"] == "not_permitted"


def test_a_stop_is_recorded_and_the_restart_reports_no_gap(installed: Installed) -> None:
    installer.stop()
    beats = [r["data"] for r in _records() if r["kind"] == "heartbeat"]
    assert beats[-1]["phase"] == "stop"
    installer.start()
    _wait_for(lambda: pipe.service_available())
    answer = pipe.PipeClient().send("status")
    assert answer.ok
    assert answer.result["last_gap"] is None


def test_uninstall_removes_the_service_and_keeps_the_audit_log(installed: Installed) -> None:
    installer.uninstall(keep_data=True)
    assert not installer.query().installed
    assert not pipe.service_available()
    left = list(LAYOUT.install_dir.rglob("*")) if LAYOUT.install_dir.exists() else []
    print(f"left in the install folder until a restart: {len(left)}")
    assert not LAYOUT.install_dir.exists()
    assert any(LAYOUT.audit_dir.iterdir())  # the audit log is kept
    beats = [r["data"] for r in _records() if r["kind"] == "heartbeat"]
    assert beats[-1]["phase"] == "stop"
