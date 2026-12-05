# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori audit verify`` and ``prohori audit show``; the path's audit hook."""

import json
import re
from pathlib import Path

from typer.testing import CliRunner

from prohori.cli import app
from prohori.cli.exit_codes import ExitCode
from prohori.endpoint.audit import CURRENT, AuditLog, KeyringKeyStore, verify
from prohori.endpoint.os import FakeOS
from prohori.endpoint.pipeline import EndpointPath
from prohori.endpoint.policy import parse_policy
from prohori.endpoint.scenario import builtin

runner = CliRunner(env={"COLUMNS": "200", "NO_COLOR": "1"})


def _plain(output: str) -> str:
    text = re.sub(r"\x1b\[[0-9;]*m", "", output)
    text = re.sub(r"[\u2500-\u257f|+]", " ", text)
    return " ".join(text.split())


def _log(directory: Path, notes: int = 3) -> None:
    machine = FakeOS()
    with AuditLog(directory, clock=machine.now, keys=KeyringKeyStore(), fsync=False) as log:
        for n in range(notes):
            machine.advance(1)
            log.append("note", {"n": n, "text": f"note \x1b[31m{n}"})


def test_verify_ok_with_the_stored_key(tmp_path: Path) -> None:
    _log(tmp_path)
    result = runner.invoke(app, ["audit", "verify", "--dir", str(tmp_path)])
    assert result.exit_code == ExitCode.OK, result.output
    assert "OK" in result.stdout
    assert "5 records (seq 1 to 5)" in result.stdout
    assert "1 signature(s) checked" in result.stdout
    assert "warning" not in result.output


def test_verify_without_a_key(tmp_path: Path) -> None:
    _log(tmp_path)
    result = runner.invoke(app, ["audit", "verify", "--dir", str(tmp_path), "--no-key"])
    assert result.exit_code == ExitCode.OK
    assert "0 signature(s) checked" in result.stdout
    assert "only the chain" in result.output


def test_verify_reports_where_the_log_breaks(tmp_path: Path) -> None:
    _log(tmp_path)
    lines = (tmp_path / CURRENT).read_bytes().split(b"\n")
    del lines[1]
    (tmp_path / CURRENT).write_bytes(b"\n".join(lines))
    result = runner.invoke(app, ["audit", "verify", "--dir", str(tmp_path)])
    assert result.exit_code == ExitCode.AUDIT_BROKEN
    assert "BROKEN" in result.output
    assert "seq 2 missing" in result.output
    assert "audit.jsonl line 2, last good record seq 1" in result.output


def test_verify_json(tmp_path: Path) -> None:
    _log(tmp_path)
    result = runner.invoke(app, ["audit", "verify", "--dir", str(tmp_path), "-f", "json"])
    data = json.loads(result.stdout)
    assert data["ok"] is True
    assert data["records"] == 5
    assert len(data["key_id"]) == 12


def test_verify_from_the_environment(tmp_path: Path) -> None:
    _log(tmp_path)
    result = runner.invoke(app, ["audit", "verify"], env={"PROHORI_AUDIT_DIR": str(tmp_path)})
    assert result.exit_code == ExitCode.OK


def test_verify_never_creates_a_key(tmp_path: Path) -> None:
    machine = FakeOS()
    with AuditLog(tmp_path, clock=machine.now, fsync=False):
        pass
    result = runner.invoke(app, ["audit", "verify", "--dir", str(tmp_path)])
    assert result.exit_code == ExitCode.OK
    assert "no audit key in the credential store" in result.output
    assert KeyringKeyStore().get() is None


def test_missing_folder_is_a_usage_error(tmp_path: Path) -> None:
    result = runner.invoke(app, ["audit", "verify", "--dir", str(tmp_path / "nope")])
    assert result.exit_code == ExitCode.USAGE
    assert "not a folder" in _plain(result.output)


def test_show(tmp_path: Path) -> None:
    _log(tmp_path, notes=5)
    result = runner.invoke(app, ["audit", "show", "--dir", str(tmp_path), "--kind", "note"])
    assert result.exit_code == ExitCode.OK
    assert result.stdout.count('"n": ') == 5
    assert "\x1b[31m" not in result.stdout
    last = runner.invoke(
        app, ["audit", "show", "--dir", str(tmp_path), "--last", "2", "-f", "json"]
    )
    records = [json.loads(line) for line in last.stdout.splitlines()]
    assert [r["kind"] for r in records] == ["note", "checkpoint"]
    bad = runner.invoke(app, ["audit", "show", "--dir", str(tmp_path), "--kind", "gossip"])
    assert bad.exit_code == ExitCode.USAGE
    assert "unknown kind 'gossip'" in _plain(bad.output)


def test_the_endpoint_path_records_alerts_and_decisions(tmp_path: Path) -> None:
    policy, _ = parse_policy(
        {
            "version": 1,
            "mode": "ask",
            "playbooks": [
                {"id": "p", "when": {"rule": "PRH-PROC-002"}, "do": ["isolate_host"], "mode": "ask"}
            ],
        }
    )
    assert policy is not None
    machine = FakeOS()
    with AuditLog(tmp_path, clock=machine.now, keys=KeyringKeyStore(), fsync=False) as audit:
        path = EndpointPath(machine, builtin(), policy, audit=audit)
        word = machine.start_process(
            "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE"
        )
        machine.start_process("C:\\Windows\\System32\\cmd.exe", parent=word.pid)
        path.feed(machine.take_events())
    records = [json.loads(x) for x in (tmp_path / CURRENT).read_bytes().splitlines()]
    kinds = [r["kind"] for r in records]
    assert kinds == ["open", "alert", "decision", "checkpoint"]
    assert records[1]["data"]["rule"] == "PRH-PROC-002"
    assert records[2]["data"]["outcome"] == "ask"
    assert records[2]["data"]["actions"] == ["isolate_host"]
    assert records[2]["data"]["alert"] == records[1]["data"]["id"]
    assert verify(tmp_path, key=KeyringKeyStore().get()).ok
