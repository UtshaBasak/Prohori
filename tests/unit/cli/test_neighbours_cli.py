# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori neighbours`` on made-up settings (step 71b); no firewall is touched."""

import json

import pytest
from typer.testing import CliRunner

from prohori.cli import service as service_cli
from prohori.cli.app import app
from prohori.endpoint.neighbours import DOORS, FIX_ID, refuse_fix
from tests.unit.cli.test_checkup_cli import FixRig
from tests.unit.cli.test_checkup_cli import service as service

runner = CliRunner(env={"COLUMNS": "200", "NO_COLOR": "1"})


def test_refuse_status_and_allow(service: FixRig) -> None:
    (setting,) = refuse_fix().settings
    assert setting.target.split(",") == [str(port) for port in DOORS]
    assert "not refused" in runner.invoke(app, ["neighbours", "status"]).output
    declined = runner.invoke(app, ["neighbours", "refuse"], input="n\n")
    assert "no longer open shared folders of this PC" in " ".join(declined.output.split())
    assert setting.target not in service.hardener.values
    done = runner.invoke(app, ["neighbours", "refuse", "--yes"])
    assert done.exit_code == 0, done.output
    assert service.calls[-1] == ["--admin", "checkup-fix", "--fix", FIX_ID]
    assert service.hardener.values[setting.target] is True
    assert "Remote Desktop" in runner.invoke(app, ["neighbours", "status"]).output
    data = json.loads(runner.invoke(app, ["neighbours", "status", "-f", "json"]).stdout)
    assert data == {"refused": True, "ports": list(DOORS)}
    undone = runner.invoke(app, ["neighbours", "allow", "--yes"])
    assert undone.exit_code == 0, undone.output
    assert setting.target not in service.hardener.values


def test_without_the_service(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(service_cli, "connect_service", lambda: None)
    assert runner.invoke(app, ["neighbours", "status"]).exit_code == 1
