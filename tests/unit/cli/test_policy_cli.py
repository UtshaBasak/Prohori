# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori policy validate`` and ``prohori policy explain``."""

import json
import re
from pathlib import Path

from typer.testing import CliRunner

from prohori.cli import app
from prohori.cli.exit_codes import ExitCode

ROOT = Path(__file__).resolve().parents[3]
POLICY = ROOT / "samples" / "policy.yml"
ALERTS = ROOT / "samples" / "alerts" / "endpoint-alerts.jsonl"

runner = CliRunner(env={"COLUMNS": "200", "NO_COLOR": "1"})


def _plain(output: str) -> str:
    """Usage errors are drawn in a box that may wrap and colour the text; compare words only."""
    text = re.sub(r"\x1b\[[0-9;]*m", "", output)
    text = re.sub(r"[\u2500-\u257f|+]", " ", text)
    return " ".join(text.split())


def test_validate_sample() -> None:
    result = runner.invoke(app, ["policy", "validate", str(POLICY)])
    assert result.exit_code == ExitCode.OK, result.output
    assert "mode ask, 1 allow entry, 2 playbook(s), 1 quota(s)" in result.stdout
    assert "warning" not in result.output


def test_invalid_policy_exits_2_with_the_field_path(tmp_path: Path) -> None:
    file = tmp_path / "policy.yml"
    file.write_text(
        "version: 1\nmode: observe\nplaybooks:\n  - id: p\n    when: {rule: PRH-PROC-*}\n"
        "    do: [suspend_process]\n    mode: maybe\n",
        encoding="utf-8",
    )
    result = runner.invoke(app, ["policy", "validate", str(file)])
    assert result.exit_code == ExitCode.USAGE
    assert "INVALID" in result.output
    assert ":7: playbooks[0].mode: Input should be 'observe', 'ask' or 'enforce'" in result.output


def test_never_touch_key_is_refused(tmp_path: Path) -> None:
    file = tmp_path / "policy.yml"
    file.write_text("version: 1\nnever_touch: []\n", encoding="utf-8")
    result = runner.invoke(app, ["policy", "validate", str(file)])
    assert result.exit_code == ExitCode.USAGE
    assert "never_touch: the never-touch list is built into Prohori" in result.output


def test_validate_prints_warnings_and_exits_0(tmp_path: Path) -> None:
    file = tmp_path / "policy.yml"
    file.write_text(
        "version: 1\nallow:\n  - {id: old, rule: PRH-PROC-001, match: {host: a}, reason: lab,"
        " owner: me, expires: 2020-01-01}\n",
        encoding="utf-8",
    )
    result = runner.invoke(app, ["policy", "validate", str(file)])
    assert result.exit_code == ExitCode.OK
    assert "warning: old: expired on 2020-01-01 (owner: me)" in result.output


def test_validate_missing_file() -> None:
    result = runner.invoke(app, ["policy", "validate", "no-such-policy.yml"])
    assert result.exit_code == ExitCode.USAGE
    assert "not found" in _plain(result.output)


def test_explain_sample() -> None:
    result = runner.invoke(app, ["policy", "explain", str(ALERTS), "--policy", str(POLICY)])
    assert result.exit_code == ExitCode.OK, result.output
    out = result.stdout
    assert "outcome: ask: Prohori would propose these actions and wait for you" in out
    assert "actions: suspend_process, block_process_network for 30m" in out
    assert "also matched, not used: suspicious-processes (first match wins)" in out
    assert "'C:\\Windows\\explorer.exe' is on the built-in never-touch list" in out
    assert "allow entry 'onedrive-sync' covers it" in out
    assert "Nothing was done" in out


def test_explain_json_and_one_alert() -> None:
    first = json.loads(ALERTS.read_text(encoding="utf-8").splitlines()[0])
    result = runner.invoke(
        app, ["policy", "explain", str(ALERTS), "--policy", str(POLICY), "-f", "json"]
    )
    rows = json.loads(result.stdout)
    assert [r["outcome"] for r in rows] == ["ask", "nothing", "nothing"]
    assert rows[0]["rule"] == first["detector_id"]
    picked = runner.invoke(
        app,
        [
            "policy",
            "explain",
            str(ALERTS),
            "--policy",
            str(POLICY),
            "-f",
            "json",
            "--alert",
            rows[0]["alert"],
        ],
    )
    assert [r["alert"] for r in json.loads(picked.stdout)] == [rows[0]["alert"]]


def test_explain_without_policy_uses_the_default() -> None:
    result = runner.invoke(app, ["policy", "explain", str(ALERTS)])
    assert result.exit_code == ExitCode.OK
    assert "Using the built-in policy (observe, no playbooks)" in result.stdout
    assert result.stdout.count("no playbook matches") == 3


def test_explain_reads_stdin_array() -> None:
    lines = ALERTS.read_text(encoding="utf-8").splitlines()
    array = "[" + ",".join(lines) + "]"
    result = runner.invoke(app, ["policy", "explain", "-", "-f", "json"], input=array)
    assert len(json.loads(result.stdout)) == 3


def test_explain_bad_input() -> None:
    result = runner.invoke(app, ["policy", "explain", "-"], input='{"detector_id": "X"}')
    assert result.exit_code == ExitCode.USAGE
    assert "alert 1:" in _plain(result.output)
    missing = runner.invoke(app, ["policy", "explain", str(ALERTS), "--alert", "alr-nope"])
    assert missing.exit_code == ExitCode.USAGE
    assert "no alert 'alr-nope'" in _plain(missing.output)


def test_explain_with_invalid_policy(tmp_path: Path) -> None:
    file = tmp_path / "policy.yml"
    file.write_text("version: 3\n", encoding="utf-8")
    result = runner.invoke(app, ["policy", "explain", str(ALERTS), "--policy", str(file)])
    assert result.exit_code == ExitCode.USAGE
    assert "version 3 is not supported" in result.output


def test_hostile_entity_values_are_sanitised(tmp_path: Path) -> None:
    alert = json.loads(ALERTS.read_text(encoding="utf-8").splitlines()[1])
    alert["entities"]["process.executable"] = "C:\\Windows\\explorer.exe\x1b[2J"
    file = tmp_path / "alert.json"
    file.write_text(json.dumps(alert), encoding="utf-8")
    result = runner.invoke(app, ["policy", "explain", str(file), "--policy", str(POLICY)])
    assert "\x1b[2J" not in result.output
