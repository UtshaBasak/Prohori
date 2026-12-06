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
