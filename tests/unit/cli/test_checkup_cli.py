# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori checkup`` with scripted facts: the PC running the tests is never read (R8)."""

import json
import sys

import pytest
from typer.testing import CliRunner

from prohori.cli import app
from prohori.cli import checkup as checkup_cli
from prohori.cli.exit_codes import ExitCode
from prohori.endpoint.checkup import CHECK_IDS, Facts
from prohori.endpoint.checkup import checks as c
from tests.unit.endpoint.test_checkup import DENIED, HOME_24H2_OLD, facts

runner = CliRunner(env={"COLUMNS": "200", "NO_COLOR": "1"})


@pytest.fixture
def scripted(monkeypatch: pytest.MonkeyPatch) -> list[Facts]:
    shown = [facts()]
    monkeypatch.setattr(checkup_cli, "collect_facts", lambda: shown[0])
    return shown


def test_a_hardened_pc(scripted: list[Facts]) -> None:
    done = runner.invoke(app, ["checkup"])
    assert done.exit_code == 0, done.output
    assert "Security checkup: Windows 11 Pro 26H2, build 26300.7300" in done.output
    assert "Nothing needs attention." in done.output
    assert f"Summary: {len(CHECK_IDS)} ok." in done.output
    assert "Prohori changed nothing" in done.output
    for heading in ("Antivirus", "Firewall and network", "Device security", "Logging"):
        assert f"\n{heading}\n" in done.output


def test_what_needs_attention_comes_first_with_advice(scripted: list[Facts]) -> None:
    scripted[0] = facts(
        {
            f"reg:{c.REG_UAC_LUA}": 0,
            "user.is_admin": True,
            "tpm": DENIED,
            "firewall": [{"Name": "Public", "Enabled": "False", "LogBlocked": "True"}],
        },
        windows=HOME_24H2_OLD,
    )
    done = runner.invoke(app, ["checkup"])
    assert done.exit_code == 0, done.output
    out = done.output
    assert "Not run as administrator: 1 check(s) need an administrator prompt" in out
    attention = out[out.index("What needs attention") :]
    assert attention.index("User Account Control: off") < attention.index("Everyday account")
    assert attention.index(
        "Windows Firewall: off for Public (at risk, high risk)"
    ) < attention.index("Everyday account")
    assert "What to do: Turn the firewall on" in attention
    assert "N/A" in out  # Home: no attack surface reduction rules, no Remote Desktop
    assert "1 needs admin" in out


def test_json(scripted: list[Facts]) -> None:
    scripted[0] = facts({f"reg:{c.REG_SECURE_BOOT}": 0})
    done = runner.invoke(app, ["checkup", "-f", "json"])
    assert done.exit_code == 0, done.output
    data = json.loads(done.output)
    assert data["windows"]["build"] == 26300
    assert data["elevated"] is True
    assert data["summary"]["at_risk"] == 1
    assert len(data["results"]) == len(CHECK_IDS)
    secure_boot = next(r for r in data["results"] if r["id"] == "secure-boot")
    assert secure_boot["status"] == "at_risk"
    assert secure_boot["advice"]


def test_one_check_with_details(scripted: list[Facts]) -> None:
    done = runner.invoke(app, ["checkup", "--check", "smb1", "-c", "uac"])
    assert done.exit_code == 0, done.output
    assert "SMBv1 file sharing" in done.output
    assert "Why: The 1980s file-sharing protocol" in done.output
    assert "Windows Firewall" not in done.output
    assert "Summary: 2 ok." in done.output


def test_list_and_unknown_checks(scripted: list[Facts]) -> None:
    done = runner.invoke(app, ["checkup", "--list"])
    assert done.output.split() == list(CHECK_IDS)
    bad = runner.invoke(app, ["checkup", "--check", "nope"])
    assert bad.exit_code == ExitCode.USAGE
    assert "no check named nope" in bad.output


def test_state_text_from_the_pc_is_sanitized(scripted: list[Facts]) -> None:
    passive = facts()
    values = dict(passive.values)
    values["defender.status"] = {**values["defender.status"], "AMRunningMode": "Passive Mode"}
    values["av.products"] = ["Evil\x1b[31mAV"]
    scripted[0] = Facts(values, passive.windows, passive.elevated)
    done = runner.invoke(app, ["checkup", "-c", "defender-realtime"])
    assert "\x1b" not in done.output
    assert "protected by Evil" in done.output


@pytest.mark.skipif(sys.platform == "win32", reason="the checkup runs on Windows")
def test_other_systems_are_told_it_is_for_windows() -> None:
    done = runner.invoke(app, ["checkup"])
    assert done.exit_code == ExitCode.USAGE
    assert "runs on Windows only" in done.output
