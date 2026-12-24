# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori respond list``: the undo journal, read from the audit log."""

import json
import re
import sys
from pathlib import Path

import keyring
import pytest
from typer.testing import CliRunner

from prohori.cli import app
from prohori.cli import respond as respond_cli
from prohori.cli.exit_codes import ExitCode
from prohori.endpoint.audit import CURRENT, AuditLog, KeyringKeyStore
from prohori.endpoint.audit import keys as audit_keys
from prohori.endpoint.os import FakeOS, OSActionError
from prohori.endpoint.os import windows as windows_backend
from prohori.endpoint.pipeline import Response
from prohori.endpoint.policy import decide, parse_policy
from prohori.endpoint.response import ResponseEngine
from prohori.schema import Alert, Severity

runner = CliRunner(env={"COLUMNS": "200", "NO_COLOR": "1"})
EXE = "C:\\Users\\me\\Downloads\\invoice.exe"


def _plain(output: str) -> str:
    text = re.sub(r"\x1b\[[0-9;]*m", "", output)
    text = re.sub(r"[\u2500-\u257f|+]", " ", text)
    return " ".join(text.split())


def _journal(directory: Path, *, undo_block: bool = True) -> FakeOS:
    """Suspend a process and block an address, then (by default) undo the block."""
    machine = FakeOS()
    app_process = machine.start_process(EXE)
    machine.advance(1)
    policy, _ = parse_policy(
        {
            "version": 1,
            "mode": "enforce",
            "playbooks": [
                {
                    "id": "contain",
                    "when": {"rule": "*"},
                    "do": ["suspend_process", "block_address"],
                    "mode": "enforce",
                }
            ],
        }
    )
    assert policy is not None
    alert = Alert(
        detector_id="PRH-TEST-001",
        title="test",
        severity=Severity.HIGH,
        event_ids=("evt-1",),
        entities={
            "process.pid": str(app_process.pid),
            "process.executable": EXE,
            "destination.ip": "203.0.113.9",
        },
        first_seen=machine.now(),
        last_seen=machine.now(),
    )
    with AuditLog(directory, clock=machine.now, keys=KeyringKeyStore(), fsync=False) as log:
        engine = ResponseEngine(machine, log, policy)
        results = engine.handle(Response(alert, decide(alert, policy))).results
        if undo_block:
            engine.undo(results[1].id)
    return machine


def test_list_shows_what_is_in_effect(tmp_path: Path) -> None:
    _journal(tmp_path)
    result = runner.invoke(app, ["respond", "list", "--dir", str(tmp_path)])
    assert result.exit_code == 0, result.output
    text = _plain(result.stdout)
    assert "Actions in effect (1)" in text
    assert "suspend_process" in text
    assert "block_address" not in text


def test_list_all_as_json(tmp_path: Path) -> None:
    _journal(tmp_path)
    result = runner.invoke(app, ["respond", "list", "--dir", str(tmp_path), "--all", "-f", "json"])
    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)
    assert data["journal_trusted"] is True
    assert data["breaker_tripped"] is False
    states = {a["action"]: a["state"] for a in data["actions"]}
    assert states == {"suspend_process": "active", "block_address": "undone"}
    block = next(a for a in data["actions"] if a["action"] == "block_address")
    assert block["expires"].endswith("Z")


def test_a_broken_log_is_flagged(tmp_path: Path) -> None:
    _journal(tmp_path)
    current = tmp_path / CURRENT
    current.write_bytes(current.read_bytes().replace(b"203.0.113.9", b"203.0.113.8"))
    result = runner.invoke(app, ["respond", "list", "--dir", str(tmp_path)])
    assert result.exit_code == 0
    assert "cannot be trusted" in result.stderr
    data = json.loads(
        runner.invoke(app, ["respond", "list", "--dir", str(tmp_path), "-f", "json"]).stdout
    )
    assert data["journal_trusted"] is False
    assert data["problems"]


def test_list_needs_a_folder(tmp_path: Path) -> None:
    result = runner.invoke(app, ["respond", "list", "--dir", str(tmp_path / "missing")])
    assert result.exit_code == 2


# ---------------------------------------------------------------------- undo and release


def _use(monkeypatch: pytest.MonkeyPatch, machine: FakeOS) -> None:
    monkeypatch.setattr(respond_cli, "make_machine", lambda: machine)


def test_undo_one_action(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    machine = _journal(tmp_path)
    _use(monkeypatch, machine)
    active = json.loads(
        runner.invoke(app, ["respond", "list", "--dir", str(tmp_path), "-f", "json"]).stdout
    )["actions"]
    result = runner.invoke(app, ["respond", "undo", active[0]["id"], "--dir", str(tmp_path)])
    assert result.exit_code == 0, result.output
    assert "OK" in result.stdout
    assert "resumed" in result.stdout
    assert not any(p.suspended for p in machine.processes())
    listed = runner.invoke(app, ["respond", "list", "--dir", str(tmp_path)])
    assert "Actions in effect (0)" in _plain(listed.stdout)


def test_undo_an_unknown_id(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _use(monkeypatch, _journal(tmp_path))
    result = runner.invoke(app, ["respond", "undo", "act-999", "--dir", str(tmp_path)])
    assert result.exit_code == ExitCode.USAGE


def test_release_all(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    machine = _journal(tmp_path, undo_block=False)
    _use(monkeypatch, machine)
    assert len(machine.firewall_rules()) == 2
    result = runner.invoke(app, ["respond", "release", "--all", "--dir", str(tmp_path)])
    assert result.exit_code == 0, result.output
    assert machine.firewall_rules() == []
    assert not any(p.suspended for p in machine.processes())
    again = runner.invoke(app, ["respond", "release", "--all", "--dir", str(tmp_path)])
    assert again.exit_code == 0
    assert "Nothing is in effect" in again.stdout


def test_release_needs_all(tmp_path: Path) -> None:
    result = runner.invoke(app, ["respond", "release", "--dir", str(tmp_path)])
    assert result.exit_code == ExitCode.USAGE


def test_a_failed_undo_exits_1(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    machine = _journal(tmp_path, undo_block=False)
    _use(monkeypatch, machine)

    def broken(name: str) -> None:
        msg = "the firewall service is not running"
        raise OSActionError(msg)

    monkeypatch.setattr(machine, "remove_firewall_rule", broken)
    result = runner.invoke(app, ["respond", "release", "--all", "--dir", str(tmp_path)])
    assert result.exit_code == ExitCode.UNDO_FAILED
    assert "FAIL" in result.stdout


def test_a_broken_log_is_not_acted_on(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    machine = _journal(tmp_path, undo_block=False)
    _use(monkeypatch, machine)
    current = tmp_path / CURRENT
    current.write_bytes(current.read_bytes().replace(b"203.0.113.9", b"203.0.113.8"))
    before = len(machine.actions())
    result = runner.invoke(app, ["respond", "release", "--all", "--dir", str(tmp_path)])
    assert result.exit_code == ExitCode.UNDO_FAILED
    assert "does not verify" in result.stderr
    assert machine.actions()[before:] == []


def test_undo_never_creates_a_key(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    machine = _journal(tmp_path)
    keyring.delete_password(audit_keys.SERVICE, audit_keys.ACCOUNT)  # the key went missing
    _use(monkeypatch, machine)
    result = runner.invoke(app, ["respond", "release", "--all", "--dir", str(tmp_path)])
    assert result.exit_code == ExitCode.UNDO_FAILED
    assert "no audit key" in result.stderr
    assert KeyringKeyStore().get() is None


def test_the_real_machine_is_never_reached_from_tests(tmp_path: Path) -> None:
    _journal(tmp_path)
    if sys.platform in {"win32", "linux"}:
        with pytest.raises(windows_backend.RealMachineBlockedError):
            respond_cli.make_machine()
    else:
        result = runner.invoke(app, ["respond", "release", "--all", "--dir", str(tmp_path)])
        assert result.exit_code == ExitCode.USAGE


# ---------------------------------------------------------------------- the recovery script


def test_recovery_script_is_printed_and_written(tmp_path: Path) -> None:
    result = runner.invoke(app, ["respond", "recovery-script"])
    assert result.exit_code == 0
    assert "Remove-NetFirewallRule -Group $Group" in result.stdout
    assert result.stdout.isascii()
    target = tmp_path / "prohori-recover.ps1"
    written = runner.invoke(app, ["respond", "recovery-script", "-o", str(target)])
    assert written.exit_code == 0
    data = target.read_bytes()
    assert data.startswith(b"\xef\xbb\xbf")  # a BOM, so Windows PowerShell reads it as UTF-8
    assert b"\r\n" in data
    assert runner.invoke(app, ["respond", "recovery-script", "-o", str(target)]).exit_code == 2


def test_recovery_script_does_the_safe_steps_and_gates_the_rest() -> None:
    script = respond_cli.recovery_script()
    for needed in (
        "Remove-NetFirewallRule -Group $Group",
        "NtResumeProcess",
        "'resume_tree'",
        "[switch]$RestoreRegistry",
        "[switch]$RestoreFiles",
        "[switch]$DryRun",
        "Get-FileHash",
        "if (Test-BehindLink $original)",
        "IsInRole",
    ):
        assert needed in script
    # registry and file restores happen only behind their switches
    assert "if (-not $RestoreRegistry -or $DryRun)" in script
    assert "if (-not $RestoreFiles -or $DryRun)" in script
