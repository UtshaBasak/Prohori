# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori respond list``: the undo journal, read from the audit log."""

import json
import re
from pathlib import Path

from typer.testing import CliRunner

from prohori.cli import app
from prohori.endpoint.audit import CURRENT, AuditLog, KeyringKeyStore
from prohori.endpoint.os import FakeOS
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


def _journal(directory: Path) -> None:
    """Suspend a process and block an address, then undo the block."""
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
        engine.undo(results[1].id)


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
