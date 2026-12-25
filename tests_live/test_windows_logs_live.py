# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Step 84a on a disposable GitHub Windows runner (R8), never on anyone's PC (R12): each thing is
done for real, and the installed service has to tell it.

A new account that becomes an administrator, Remote Desktop switched on, a program with the name of
a remote-access tool, a command in the Run window's list, a script in PowerShell 7, and a find of
Microsoft Defender. Every change is taken back at the end. Skipped without
``PROHORI_SERVICE_BUILD``.
"""

import contextlib
import os
import secrets
import shutil
import subprocess
import sys
import time
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from tests_live.conftest import LIVE

if not LIVE:  # a second guard, should the collection rule ever change
    pytest.skip("live Windows tests run only on GitHub Windows runners", allow_module_level=True)

BUILD = os.environ.get("PROHORI_SERVICE_BUILD")
if not BUILD:
    pytest.skip("PROHORI_SERVICE_BUILD names no service build", allow_module_level=True)

assert sys.platform == "win32"  # mypy: the rest of this module is Windows only

import winreg

from prohori.endpoint.audit import read_records
from prohori.endpoint.service import acl, installer, pipe
from prohori.endpoint.service.layout import DEFAULT_LAYOUT

SYSTEM32 = Path(os.environ.get("SYSTEMROOT", "C:\\Windows")) / "System32"
POWERSHELL = SYSTEM32 / "WindowsPowerShell" / "v1.0" / "powershell.exe"
PROCESS_CREATION = "{0CCE922B-69AE-11D9-BED3-505054503030}"
ACCOUNTS = "{0CCE9235-69AE-11D9-BED3-505054503030}"
TERMINAL = r"SYSTEM\CurrentControlSet\Control\Terminal Server"
DENY = "fDenyTSConnections"
RUN_LIST = r"Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU"
CORE_LOGGING = r"SOFTWARE\Policies\Microsoft\PowerShellCore\ScriptBlockLogging"
CORE_CHANNEL = "PowerShellCore/Operational"
LOGGING = "EnableScriptBlockLogging"


def _tool(*args: str | Path, check: bool = True) -> str:
    done = subprocess.run(
        [str(a) for a in args], capture_output=True, text=True, errors="replace", check=False
    )
    if check and done.returncode != 0:
        pytest.fail(f"{args[0]}: {done.returncode} {done.stdout[-500:]} {done.stderr[-500:]}")
    return done.stdout


def _powershell(command: str, check: bool = True) -> str:
    return _tool(POWERSHELL, "-NoProfile", "-NonInteractive", "-Command", command, check=check)


def _alerts(rule: str) -> list[dict[str, Any]]:
    return [
        r["data"]
        for r in read_records(DEFAULT_LAYOUT.audit_dir)
        if r["kind"] == "alert" and r["data"]["rule"] == rule
    ]


def _send(cmd: str) -> Any:
    answer = pipe.PipeClient().send(cmd)
    assert answer.ok, answer.message
    return answer.result


def _until(check: Any, what: str, seconds: float = 60) -> None:
    deadline = time.monotonic() + seconds
    while not check():
        assert time.monotonic() < deadline, f"timed out: {what}"
        time.sleep(0.5)


def _look() -> None:
    """Have the service compare what starts by itself, and wait until it has."""
    before = str(_send("startup").get("time", ""))
    deadline = time.monotonic() + 180
    while True:
        (mine,) = [r for r in _send("look_now") if r["what"] == "what starts by itself"]
        if mine["started"]:
            break
        assert time.monotonic() < deadline, mine["detail"]
        time.sleep(5)
    _until(lambda: str(_send("startup").get("time", "")) > before, "a look at what starts", 180)
    assert "error" not in _send("startup"), _send("startup")


def _channels() -> dict[str, str]:
    return {c["name"]: c["state"] for c in _send("status")["sensors"]["channels"]}


def _core_shell() -> Path | None:
    found = shutil.which("pwsh")
    return Path(found) if found else None


@pytest.fixture(scope="module")
def service() -> Iterator[None]:
    assert not installer.query().installed, "the runner already has a Prohori service"
    for part in (PROCESS_CREATION, ACCOUNTS):
        _tool(SYSTEM32 / "auditpol.exe", "/set", f"/subcategory:{part}", "/success:enable")
    shell = _core_shell()
    if shell is not None:
        manifest = shell.parent / "RegisterManifest.ps1"
        known = _tool(SYSTEM32 / "wevtutil.exe", "gl", CORE_CHANNEL, check=False)
        print("PowerShell 7's log:", " ".join(known.split())[:120] or "not registered")
        if not known and manifest.exists():
            _tool(shell, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", manifest)
        with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, CORE_LOGGING) as key:
            winreg.SetValueEx(key, LOGGING, 0, winreg.REG_DWORD, 1)
    acl.enable_privileges()
    try:
        installer.install(Path(BUILD or ""), pipe.current_user_sid())
        installer.start()
        _until(pipe.service_available, "the service", 120)
        _until(lambda: _channels().get("Security") == "reading", "the Security log")
        yield
    finally:
        installer.uninstall(keep_data=False)
        with contextlib.suppress(FileNotFoundError):
            winreg.DeleteKey(winreg.HKEY_LOCAL_MACHINE, CORE_LOGGING)
        _tool(
            SYSTEM32 / "auditpol.exe",
            "/set",
            f"/subcategory:{PROCESS_CREATION}",
            "/success:disable",
        )


def test_a_new_account_that_becomes_an_administrator(service: None) -> None:
    name = f"prohori-{secrets.token_hex(3)}"
    net = SYSTEM32 / "net.exe"
    _look()  # who is an administrator now
    before = len(_alerts("PRH-WIN-026")), len(_alerts("PRH-WIN-023"))
    _tool(net, "user", name, f"Pp1!{secrets.token_hex(5)}", "/add")
    try:
        _until(lambda: len(_alerts("PRH-WIN-026")) == before[0] + 1, "PRH-WIN-026")
        _tool(net, "localgroup", "Administrators", name, "/add")
        _look()
        _until(lambda: len(_alerts("PRH-WIN-023")) == before[1] + 1, "PRH-WIN-023")
    finally:
        _tool(net, "user", name, "/delete")


def test_remote_desktop_switched_on(service: None) -> None:
    access = winreg.KEY_QUERY_VALUE | winreg.KEY_SET_VALUE
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, TERMINAL, 0, access) as key:
        was = int(winreg.QueryValueEx(key, DENY)[0])
        print("Remote Desktop refused on this runner:", was)
        try:
            winreg.SetValueEx(key, DENY, 0, winreg.REG_DWORD, 1)
            _look()
            before = len(_alerts("PRH-WIN-025"))
            winreg.SetValueEx(key, DENY, 0, winreg.REG_DWORD, 0)
            _look()
            _until(lambda: len(_alerts("PRH-WIN-025")) == before + 1, "PRH-WIN-025")
        finally:
            winreg.SetValueEx(key, DENY, 0, winreg.REG_DWORD, was)


def test_a_program_for_remote_access_is_told_once(service: None, tmp_path: Path) -> None:
    """The name counts: a copy of a harmless program of Windows stands for the real one."""
    stand_in = tmp_path / "AnyDesk.exe"
    shutil.copy2(SYSTEM32 / "whoami.exe", stand_in)
    for _ in range(3):
        _tool(stand_in, check=False)
        time.sleep(1)
    _until(lambda: _alerts("PRH-WIN-027"), "PRH-WIN-027")
    time.sleep(3)
    (alert,) = _alerts("PRH-WIN-027")
    print(alert)


def test_a_command_in_the_run_windows_list(service: None) -> None:
    """Only the list is written; nothing runs."""
    slot = f"prohori{secrets.token_hex(2)}"
    text = " ".join(["cmd /c echo", "http" + "://127.0.0.1/x", "#", "I am not a robot"])
    with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, RUN_LIST) as key:
        time.sleep(5)  # the service has seen what was there
        winreg.SetValueEx(key, slot, 0, winreg.REG_SZ, f"{text}\\1")
        try:
            _until(lambda: _alerts("PRH-WIN-028"), "PRH-WIN-028")
        finally:
            winreg.DeleteValue(key, slot)
    assert len(_alerts("PRH-WIN-028")) == 1


def test_a_script_in_powershell_7(service: None) -> None:
    shell = _core_shell()
    if shell is None:
        pytest.skip("this runner has no PowerShell 7")
    print("channels:", _channels())
    _until(lambda: _channels().get(CORE_CHANNEL) == "reading", "PowerShell 7's log", 90)
    before = len(_alerts("PRH-EXEC-009"))
    pieces = " + ".join(f"'{letter}'" for letter in "harmless")
    _tool(shell, "-NoProfile", "-Command", f"Write-Output ({pieces})")
    _until(lambda: len(_alerts("PRH-EXEC-009")) > before, "PRH-EXEC-009")


def test_a_find_of_defender(service: None, tmp_path: Path) -> None:
    """With the industry's harmless test file. GitHub switches Defender's live protection off on
    its machines; it is switched on for this test and left as it was found."""
    state = _powershell(
        '$s = Get-MpComputerStatus; "$($s.AntivirusEnabled) $($s.RealTimeProtectionEnabled)";'
        "(Get-MpPreference).ExclusionPath -join ','",
        check=False,
    ).split("\n")
    print("Defender:", state)
    if not state[0].startswith("True"):
        pytest.skip("Microsoft Defender does not run on this runner")
    excluded = [p.strip() for p in state[1].split(",") if p.strip()] if len(state) > 1 else []
    parts = [
        "X5O!P%@AP[4",
        "\\PZX54(P^)7CC)7}$",
        "EICAR-STANDARD-",
        "ANTIVIRUS-TEST-",
        "FILE!$H+H*",
    ]
    sample = tmp_path / "sample.com"
    try:
        for path in excluded:
            _powershell(f"Remove-MpPreference -ExclusionPath '{path}'")
        _powershell("Set-MpPreference -DisableRealtimeMonitoring $false")
        time.sleep(10)
        with contextlib.suppress(OSError):  # Defender may take it away while it is written
            sample.write_text("".join(parts), encoding="ascii")
        scanner = Path(os.environ["PROGRAMFILES"]) / "Windows Defender" / "MpCmdRun.exe"
        print(_tool(scanner, "-Scan", "-ScanType", "3", "-File", tmp_path, check=False)[-600:])
        try:
            _until(lambda: _alerts("PRH-WIN-024"), "PRH-WIN-024", 120)
        except AssertionError:  # twice in some forty runs: what did Windows write down, and when?
            print("now:", datetime.now(UTC).isoformat(), "sensors:", _send("status")["sensors"])
            print(
                _powershell(
                    "Get-WinEvent -MaxEvents 15 'Microsoft-Windows-Windows Defender/Operational' |"
                    " ForEach-Object { \"$($_.TimeCreated.ToUniversalTime().ToString('o'))"
                    ' $($_.Id) $($_.RecordId)" }',
                    check=False,
                )
            )
            raise
        print(_alerts("PRH-WIN-024")[0])
    finally:
        if "False" in state[0]:
            _powershell("Set-MpPreference -DisableRealtimeMonitoring $true", check=False)
        for path in excluded:
            _powershell(f"Add-MpPreference -ExclusionPath '{path}'", check=False)


def test_a_script_that_follows_the_keyboard(service: None) -> None:
    """Step 85c, through the installed service."""
    from scripts.live_drills import measured
    from tests_live.test_windows_live import FOLLOWER

    print("keyboard:", _send("status")["keyboard"])
    assert _send("status")["keyboard"] == {"problem": ""}
    before = len(_alerts("PRH-SPY-007"))
    helper = subprocess.Popen([sys.executable, "-c", FOLLOWER])
    began = time.monotonic()
    try:
        _until(lambda: len(_alerts("PRH-SPY-007")) > before, "PRH-SPY-007", 30)
        measured("keyboard", time.monotonic() - began)
        print(_alerts("PRH-SPY-007")[-1])
    finally:
        helper.kill()
        helper.wait(timeout=30)


def test_a_watched_file_that_changes(service: None, tmp_path: Path) -> None:
    """Step 88b: the policy names a folder, and the installed service tells of a change in it."""
    from scripts.live_drills import measured

    policy = DEFAULT_LAYOUT.policy_file
    before = policy.read_text(encoding="utf-8") if policy.exists() else None
    file = tmp_path / "contract.txt"
    file.write_text("as it was signed", encoding="utf-8")
    policy.write_text(f"version: 1\nwatch:\n  - '{tmp_path}'\n", encoding="utf-8")
    try:
        assert _send("reload_policy")["reloaded"]
        _until(lambda: (_send("status")["watched"] or {}).get("files") == 1, "the baseline", 120)
        file.write_text("as somebody else wants it", encoding="utf-8")
        began = time.monotonic()
        _until(lambda: _alerts("PRH-FILE-001"), "PRH-FILE-001", 120)
        measured("watched-file", time.monotonic() - began)
        (alert,) = _alerts("PRH-FILE-001")
        assert alert["entities"]["file.path"] == str(file)
    finally:
        if before is None:
            policy.unlink()
        else:
            policy.write_text(before, encoding="utf-8")
        _send("reload_policy")
