# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The checkup's Windows reader with Windows faked: the registry, PowerShell and the Windows
calls are replaced, so nothing on the PC running the tests is read (R8)."""

import subprocess
import sys
import winreg
from datetime import UTC, datetime
from typing import Any

import pytest

assert sys.platform == "win32"  # collected only on Windows (tests/conftest.py)

from prohori.endpoint.checkup import Reason, Unreadable
from prohori.endpoint.checkup import windows as reader
from prohori.endpoint.checkup.collect import REG_BUILD, REG_EDITION, SECTIONS

NOW = datetime(2026, 12, 6, 12, 0, tzinfo=UTC)


def test_unit_tests_cannot_read_the_pc() -> None:
    assert reader.COLLECT_BLOCKED
    for call in (
        reader.collect,
        lambda: reader.read_registry(["HKLM\\SOFTWARE\\X\\Y"]),
        lambda: reader.run_probe(NOW),
        reader.kernel_dma,
        lambda: reader.user_is_admin(None),
        reader.doh_servers,
        lambda: reader.process_creation_audit(False),
    ):
        with pytest.raises(AssertionError, match="build Facts by hand"):
            call()


class _Key:
    def __init__(self, path: str) -> None:
        self.path = path

    def __enter__(self) -> "_Key":
        return self

    def __exit__(self, *_exc: object) -> None:
        return None


@pytest.fixture
def unblocked(monkeypatch: pytest.MonkeyPatch) -> pytest.MonkeyPatch:
    monkeypatch.setattr(reader, "COLLECT_BLOCKED", False)
    return monkeypatch


def test_registry_values_and_their_failures(unblocked: pytest.MonkeyPatch) -> None:
    opened: list[tuple[str, str, str | None]] = []

    def fake_open(hive: str, key: str, user_sid: str | None) -> _Key:
        opened.append((hive, key, user_sid))
        if key == "Locked":
            raise PermissionError
        if key == "Gone":
            raise FileNotFoundError
        if key == "Broken":
            raise OSError("broken")
        return _Key(key)

    answers: dict[str, tuple[Any, int]] = {
        "Dword": (1, winreg.REG_DWORD),
        "Text": ("Warn", winreg.REG_SZ),
        "Multi": (["a", "b"], winreg.REG_MULTI_SZ),
        "Binary": (b"\x00", winreg.REG_BINARY),
    }

    def fake_query(_key: _Key, name: str) -> tuple[Any, int]:
        if name not in answers:
            raise FileNotFoundError
        return answers[name]

    unblocked.setattr(reader, "_open", fake_open)
    unblocked.setattr(winreg, "QueryValueEx", fake_query)
    paths = [
        "HKLM\\Soft\\Dword",
        "HKCU\\Soft\\Text",
        "HKLM\\Soft\\Multi",
        "HKLM\\Soft\\Binary",
        "HKLM\\Soft\\Absent",
        "HKLM\\Gone\\Value",
        "HKLM\\Locked\\Value",
        "HKLM\\Broken\\Value",
    ]
    found = reader.read_registry(paths, user_sid="S-1-5-21-1-1001")
    assert found["HKLM\\Soft\\Dword"] == 1
    assert found["HKCU\\Soft\\Text"] == "Warn"
    assert found["HKLM\\Soft\\Multi"] == ["a", "b"]
    assert found["HKLM\\Soft\\Binary"] is None
    assert found["HKLM\\Soft\\Absent"] is None
    assert found["HKLM\\Gone\\Value"] is None
    assert found["HKLM\\Locked\\Value"].reason is Reason.NEEDS_ADMIN
    assert found["HKLM\\Broken\\Value"].reason is Reason.FAILED
    assert ("HKCU", "Soft", "S-1-5-21-1-1001") in opened
    elevated = reader.read_registry(["HKLM\\Locked\\Value"], elevated=True)
    assert elevated["HKLM\\Locked\\Value"].reason is Reason.FAILED


def test_the_probe_runs_windows_powershell_with_an_encoded_command(
    unblocked: pytest.MonkeyPatch,
) -> None:
    seen: list[list[str]] = []

    def fake_run(command: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        seen.append(command)
        out = '{"tpm": {"present": true}, "update": {"last": "2026-12-01T00:00:00Z"}}'
        return subprocess.CompletedProcess(command, 0, out, "")

    unblocked.setattr(subprocess, "run", fake_run)
    found = reader.run_probe(NOW)
    assert found["tpm"] == {"present": True}
    assert found["update"]["days"] == 5
    (command,) = seen
    assert command[0].lower().endswith("system32\\windowspowershell\\v1.0\\powershell.exe")
    assert command[1:4] == ["-NoProfile", "-NonInteractive", "-EncodedCommand"]


def test_a_probe_that_fails_makes_its_facts_unreadable(unblocked: pytest.MonkeyPatch) -> None:
    def broken(command: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(command, 1, "", "something broke")

    unblocked.setattr(subprocess, "run", broken)
    found = reader.run_probe(NOW)
    assert found["firewall"] == Unreadable(Reason.FAILED, "something broke")

    def missing(command: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        raise subprocess.TimeoutExpired(command, 1)

    unblocked.setattr(subprocess, "run", missing)
    assert "TimeoutExpired" in reader.run_probe(NOW)["tpm"].detail


def test_collect_puts_the_facts_together(unblocked: pytest.MonkeyPatch) -> None:
    unblocked.setattr(reader, "is_elevated", lambda: False)
    unblocked.setattr(
        reader,
        "read_registry",
        lambda paths, **_kw: {
            p: "26300" if p == REG_BUILD else "Core" if p == REG_EDITION else None for p in paths
        },
    )
    unblocked.setattr(reader, "run_probe", lambda now: dict.fromkeys(SECTIONS))
    unblocked.setattr(reader, "kernel_dma", lambda: True)
    unblocked.setattr(reader, "sign_in_after_sleep", lambda: {"battery": False})
    unblocked.setattr(reader, "user_is_admin", lambda sid: sid is None)
    unblocked.setattr(reader, "doh_servers", lambda: 0)
    unblocked.setattr(
        reader, "process_creation_audit", lambda elevated: Unreadable(Reason.NEEDS_ADMIN)
    )
    found = reader.collect(now=NOW)
    assert found.windows.build == 26300
    assert found.windows.home
    assert not found.elevated
    assert found.get("dma") is True
    assert found.get("sleep.sign_in") == {"battery": False}
    assert found.get("user.is_admin") is True
    assert f"reg:{REG_BUILD}" in found.values
    assert found.get("audit.process_creation").reason is Reason.NEEDS_ADMIN


def test_the_audit_policy_without_rights_needs_an_administrator(
    unblocked: pytest.MonkeyPatch,
) -> None:
    from prohori.endpoint.sensors import winevent

    unblocked.setattr(winevent, "audit_success", lambda _guid: None)
    assert reader.process_creation_audit(False) == Unreadable(
        Reason.NEEDS_ADMIN, "the audit policy needs SYSTEM or an administrator's privilege"
    )
    assert reader.process_creation_audit(True) == Unreadable(
        Reason.FAILED, "the audit policy needs SYSTEM or an administrator's privilege"
    )
    unblocked.setattr(winevent, "audit_success", lambda _guid: True)
    assert reader.process_creation_audit(False) is True


# ---------------------------------------------------------------- the hardener (step 47b)

from prohori.endpoint.checkup import harden_windows
from prohori.endpoint.checkup.fixes import FIXES, Kind, Setting


def test_unit_tests_cannot_change_the_pc() -> None:
    assert harden_windows.HARDEN_BLOCKED
    hardener = harden_windows.WindowsHardener()
    setting = FIXES["autorun"].settings[0]
    for call in (
        hardener.windows,
        lambda: hardener.read(setting),
        lambda: hardener.write(setting, None),
    ):
        with pytest.raises(AssertionError, match="fake Hardener"):
            call()


@pytest.fixture
def commands(monkeypatch: pytest.MonkeyPatch) -> list[list[str]]:
    monkeypatch.setattr(harden_windows, "HARDEN_BLOCKED", False)
    seen: list[list[str]] = []
    answers = {"Get-MpPreference": "1", "wevtutil": "maxSize: 20971520", "Get-NetFirewall": "False"}

    def fake_run(args: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        text = " ".join(args)
        if "-EncodedCommand" in args:
            import base64

            text = base64.b64decode(args[-1]).decode("utf-16-le")
        seen.append([*args[:-1], text] if "-EncodedCommand" in args else args)
        out = next((v for k, v in answers.items() if k in text), "")
        return subprocess.CompletedProcess(args, 0, out, "")

    monkeypatch.setattr(subprocess, "run", fake_run)
    return seen


def test_powershell_settings_are_built_from_the_fix_list(commands: list[list[str]]) -> None:
    hardener = harden_windows.WindowsHardener()
    assert hardener.read(FIXES["defender-pua"].settings[0]) == 1
    hardener.write(FIXES["defender-realtime"].settings[0], False)
    hardener.write(FIXES["firewall-logging"].settings[2], "True")
    assert hardener.read(FIXES["firewall-logging"].settings[2]) == "False"
    rule = FIXES["asr-rules"].settings[0]
    hardener.write(rule, 1)
    hardener.write(rule, None)
    hardener.write(FIXES["smb1"].settings[0], "Disabled")
    hardener.write(FIXES["smb1"].settings[0], "Enabled")
    assert hardener.read(FIXES["security-log-size"].settings[0]) == 20971520
    hardener.write(FIXES["security-log-size"].settings[0], 134217728)
    scripts = [c[-1] for c in commands]
    assert any("Set-MpPreference -DisableRealtimeMonitoring $false" in s for s in scripts)
    assert any(
        "Set-NetFirewallProfile -Name Public -PolicyStore PersistentStore -LogBlocked True" in s
        for s in scripts
    )
    assert any(
        f"Add-MpPreference -AttackSurfaceReductionRules_Ids {rule.target}" in s for s in scripts
    )
    assert any(
        f"Remove-MpPreference -AttackSurfaceReductionRules_Ids {rule.target}" in s for s in scripts
    )
    assert any(
        "Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart" in s
        for s in scripts
    )
    assert not any("-Remove" in s.replace("Remove-MpPreference", "") for s in scripts)
    assert commands[-1][-2:] == ["Security", "/ms:134217728"]
    for command in commands:
        assert command[0].lower().startswith(str(harden_windows._system32()).lower())


def test_the_rule_against_neighbours_may_be_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    """Runs the real PowerShell: it ends with 1 when the last thing it looked for is not there. The
    firewall's commands are replaced, so nothing on this PC is read or changed."""
    monkeypatch.setattr(harden_windows, "HARDEN_BLOCKED", False)
    real = harden_windows._powershell
    stand_ins = (
        "function Get-NetFirewallRule { [CmdletBinding()] param($Name) "
        "$e = [Management.Automation.ErrorRecord]::new([Exception]::new('no rule'), 'x', "
        "'ObjectNotFound', $Name); $PSCmdlet.WriteError($e) }; "
        "function Remove-NetFirewallRule { param([Parameter(ValueFromPipeline)]$r) }; "
        "function New-NetFirewallRule { throw 'refused' }; "
    )
    with pytest.raises(harden_windows.HardenError):  # the trap itself
        real(stand_ins + "Get-NetFirewallRule -Name x -ErrorAction SilentlyContinue")
    monkeypatch.setattr(harden_windows, "_powershell", lambda script: real(stand_ins + script))
    hardener = harden_windows.WindowsHardener()
    assert hardener._neighbours_read("22,445") is None
    hardener._neighbours_write("22,445", None)
    with pytest.raises(harden_windows.HardenError, match="refused"):  # real errors still count
        hardener._neighbours_write("22,445", True)


@pytest.mark.parametrize(
    ("setting", "value"),
    [
        (Setting(Kind.DEFENDER, "MAPSReporting; Remove-Item C:\\", 1, "x"), 1),
        (Setting(Kind.DEFENDER, "MAPSReporting", 1, "x"), "2; evil"),
        (Setting(Kind.DEFENDER, "MAPSReporting", 1, "x"), None),
        (Setting(Kind.ASR, "not-a-rule", 1, "x"), 1),
        (Setting(Kind.FIREWALL, "Public:DefaultInboundAction", "Allow", "x"), "Allow"),
        (Setting(Kind.FIREWALL, "Public:Enabled", "True", "x"), "Maybe"),
        (Setting(Kind.FEATURE, "SMB1Protocol", "Disabled", "x"), "Removed"),
        (Setting(Kind.LOG_SIZE, "Security", 1, "x"), -5),
        (Setting(Kind.AUDIT, "not-a-guid", None, "x"), {"success": True}),
        (Setting(Kind.REGISTRY, r"HKCU\Software\X\Y", None, "x"), {"type": "dword", "data": 1}),
        (Setting(Kind.REGISTRY, r"HKLM\Software\X\Y", None, "x"), {"type": "binary", "data": 1}),
        (Setting(Kind.REGISTRY, r"HKLM\Software\X\Y", None, "x"), {"type": "dword", "data": "1"}),
    ],
)
def test_values_outside_the_fix_list_are_refused(
    commands: list[list[str]], setting: Setting, value: object
) -> None:
    with pytest.raises(harden_windows.HardenError):
        harden_windows.WindowsHardener().write(setting, value)
    assert commands == []


def test_registry_values_keep_their_type(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(harden_windows, "HARDEN_BLOCKED", False)
    store: dict[str, tuple[object, int]] = {}

    class Handle:
        def __enter__(self) -> "Handle":
            return self

        def __exit__(self, *_exc: object) -> None:
            return None

    monkeypatch.setattr(winreg, "OpenKey", lambda *_a: Handle())
    monkeypatch.setattr(winreg, "CreateKeyEx", lambda *_a: Handle())

    def query(_h: Handle, name: str) -> tuple[object, int]:
        if name not in store:
            raise FileNotFoundError
        return store[name]

    def delete(_h: Handle, name: str) -> None:
        if name not in store:
            raise FileNotFoundError
        del store[name]

    monkeypatch.setattr(winreg, "QueryValueEx", query)
    monkeypatch.setattr(
        winreg, "SetValueEx", lambda _h, name, _r, kind, data: store.update({name: (data, kind)})
    )
    monkeypatch.setattr(winreg, "DeleteValue", delete)
    hardener = harden_windows.WindowsHardener()
    setting = FIXES["script-block-logging"].settings[0]
    assert hardener.read(setting) is None
    hardener.write(setting, {"type": "dword", "data": 1})
    assert hardener.read(setting) == {"type": "dword", "data": 1}
    hardener.write(setting, None)
    hardener.write(setting, None)  # deleting what is gone is fine
    assert hardener.read(setting) is None
    smartscreen = FIXES["smartscreen"].settings[0]
    hardener.write(smartscreen, {"type": "string", "data": "Warn"})
    assert hardener.read(smartscreen) == {"type": "string", "data": "Warn"}
    store["SmartScreenEnabled"] = (b"\x00", winreg.REG_BINARY)
    assert hardener.read(smartscreen) == {"type": "other", "data": None}


def test_a_tool_that_fails_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(harden_windows, "HARDEN_BLOCKED", False)
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda args, **_k: subprocess.CompletedProcess(args, 1, "", "Access is denied."),
    )
    with pytest.raises(harden_windows.HardenError, match="Access is denied"):
        harden_windows.WindowsHardener().write(FIXES["defender-pua"].settings[0], 1)
