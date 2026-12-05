# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori service status`` and ``prohori respond undo/release`` through a running service.
The service is a ServiceCore on FakeOS behind a loopback client; no pipe, no real service."""

import json
import re
from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path

import pytest
from typer.testing import CliRunner

from prohori.cli import app
from prohori.cli import service as service_cli
from prohori.cli.exit_codes import ExitCode
from prohori.endpoint.audit import AuditLog, MemoryKeyStore
from prohori.endpoint.os import FakeOS
from prohori.endpoint.scenario import builtin
from prohori.endpoint.service import (
    Caller,
    LoopbackClient,
    Response,
    ServiceCore,
    UntrustedServerError,
)

runner = CliRunner(env={"COLUMNS": "200", "NO_COLOR": "1"})
USER = Caller(user="S-1-5-21-1-1001", elevated=False)
ADMIN = Caller(user="S-1-5-21-1-1001", elevated=True)
POLICY = """version: 1
mode: enforce
playbooks:
  - id: office-shell
    when: {rule: PRH-PROC-002}
    do: [isolate_host]
    mode: enforce
"""


@pytest.fixture
def core(tmp_path: Path) -> Iterator[ServiceCore]:
    machine = FakeOS()
    (tmp_path / "policy.yml").write_text(POLICY, encoding="utf-8")
    log = AuditLog(tmp_path / "audit", clock=machine.now, keys=MemoryKeyStore(), fsync=False)
    running = ServiceCore(
        machine,
        log,
        builtin(),
        policy_file=tmp_path / "policy.yml",
        heartbeat_interval=timedelta(minutes=1),
    )
    running.start()
    word = machine.start_process(
        "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE",
        signer="Microsoft Corporation",
    )
    machine.advance(4)
    machine.start_process("C:\\Windows\\System32\\cmd.exe", parent=word.pid)
    running.feed(machine.take_events())
    yield running
    log.close()


def _connect(monkeypatch: pytest.MonkeyPatch, core: ServiceCore, caller: Caller) -> None:
    monkeypatch.setattr(service_cli, "connect_service", lambda: LoopbackClient(core.handle, caller))


def test_status_when_no_service_runs(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(service_cli, "connect_service", lambda: None)
    result = runner.invoke(app, ["service", "status"])
    assert result.exit_code == ExitCode.SERVICE_DOWN
    assert "not running" in result.stdout
    as_json = runner.invoke(app, ["service", "status", "-f", "json"])
    assert json.loads(as_json.stdout) == {"running": False}


def test_status_of_a_running_service(monkeypatch: pytest.MonkeyPatch, core: ServiceCore) -> None:
    _connect(monkeypatch, core, USER)
    result = runner.invoke(app, ["service", "status"])
    assert result.exit_code == 0, result.output
    assert "The Prohori service is running." in result.stdout
    assert "enforce" in result.stdout
    data = json.loads(runner.invoke(app, ["service", "status", "-f", "json"]).stdout)
    assert data["running"] is True
    assert data["in_effect"] == 1


def test_status_shows_gaps_and_problems(monkeypatch: pytest.MonkeyPatch, core: ServiceCore) -> None:
    def status() -> dict[str, object]:
        return {
            "mode": "observe",
            "breaker_tripped": True,
            "last_gap": {
                "since": "2026-12-01T01:00:00+00:00",
                "until": "2026-12-01T03:00:00+00:00",
            },
            "policy_problems": ["policy.yml:2: mode: not allowed"],
            "journal_problems": ["seq 9 does not follow seq 8"],
        }

    monkeypatch.setattr(core, "status", status)
    _connect(monkeypatch, core, USER)
    text = runner.invoke(app, ["service", "status"]).stdout
    assert "limited itself" in text
    assert "stopped without notice" in text
    assert "policy problem" in text
    assert "audit log problem" in text


def test_a_fake_service_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    class Impostor:
        def send(self, cmd: str, **args: object) -> Response:
            msg = "the Prohori pipe is served by C:\\Users\\me\\evil.exe, not by the service"
            raise UntrustedServerError(msg)

    monkeypatch.setattr(service_cli, "connect_service", Impostor)
    result = runner.invoke(app, ["service", "status"])
    assert result.exit_code == ExitCode.SERVICE_DOWN
    assert "pretending to be Prohori" in result.stderr


def test_undo_goes_through_the_service(monkeypatch: pytest.MonkeyPatch, core: ServiceCore) -> None:
    _connect(monkeypatch, core, ADMIN)
    action = core.engine.in_effect()[0].id
    result = runner.invoke(app, ["respond", "undo", action])
    assert result.exit_code == 0, result.output
    assert f"OK   {action} isolate_host" in result.stdout
    assert core.machine.firewall_rules() == []
    unknown = runner.invoke(app, ["respond", "undo", "act-999"])
    assert unknown.exit_code == ExitCode.USAGE


def test_release_goes_through_the_service(
    monkeypatch: pytest.MonkeyPatch, core: ServiceCore
) -> None:
    _connect(monkeypatch, core, ADMIN)
    result = runner.invoke(app, ["respond", "release", "--all"])
    assert result.exit_code == 0, result.output
    assert core.engine.in_effect() == []
    again = runner.invoke(app, ["respond", "release", "--all"])
    assert "Nothing is in effect" in again.stdout


def test_an_unelevated_undo_is_refused_by_the_service(
    monkeypatch: pytest.MonkeyPatch, core: ServiceCore
) -> None:
    _connect(monkeypatch, core, USER)
    result = runner.invoke(app, ["respond", "release", "--all"])
    assert result.exit_code == ExitCode.UNDO_FAILED
    assert "administrator" in result.stderr
    assert len(core.engine.in_effect()) == 1


def test_without_a_service_undo_needs_the_folder(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(service_cli, "connect_service", lambda: None)
    monkeypatch.delenv("PROHORI_AUDIT_DIR", raising=False)
    result = runner.invoke(app, ["respond", "undo", "act-1"])
    assert result.exit_code == ExitCode.USAGE
    plain = re.sub(r"\x1b\[[0-9;]*m", "", result.output)  # CI forces colour in error panels
    words = " ".join(re.sub(r"[\u2500-\u257f|]", " ", plain).split())
    assert "give the audit folder with" in words
