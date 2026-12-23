# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori extensions block``, ``unblock`` and ``blocked`` against a service with a fake
hardener and made-up browser profiles."""

import json

import pytest
from typer.testing import CliRunner

from prohori.cli import app
from prohori.cli import extensions as extensions_cli
from prohori.cli import service as service_cli
from prohori.cli.exit_codes import ExitCode
from prohori.endpoint.extensions.block import POLICY_KEYS
from prohori.endpoint.extensions.model import Extension
from prohori.endpoint.extensions.read import Inventory
from tests.unit.cli.test_checkup_cli import FixRig
from tests.unit.cli.test_checkup_cli import service as service

runner = CliRunner(env={"COLUMNS": "200", "NO_COLOR": "1"})
READER, TWICE, NOWHERE = "b" * 32, "c" * 32, "d" * 32


@pytest.fixture
def pc(service: FixRig, monkeypatch: pytest.MonkeyPatch) -> FixRig:
    found = Inventory()
    found.extensions = [
        Extension("Chrome", "Default", READER, "Page Reader", "3.0"),
        Extension("Chrome", "Profile 1", READER, "Page Reader", "3.0"),
        Extension("Chrome", "Default", TWICE, "Notes", "1.0"),
        Extension("Edge", "Default", TWICE, "Notes", "1.0"),
    ]
    monkeypatch.setattr(extensions_cli, "read_all", lambda _environ: found)
    return service


def _target(browser: str, extension_id: str) -> str:
    return rf"{POLICY_KEYS[browser]}\ExtensionInstallBlocklist\{extension_id}"


def test_block_asks_and_unblock_takes_it_back(pc: FixRig) -> None:
    declined = runner.invoke(app, ["extensions", "block", READER], input="n\n")
    assert "Page Reader 3.0 (Chrome, Default)" in declined.output
    assert "managed by your organization" in declined.output
    assert f"prohori extensions unblock {READER} --browser chrome" in declined.output
    assert "Nothing changed." in declined.output
    assert pc.calls == []
    done = runner.invoke(app, ["extensions", "block", READER, "--yes"])
    assert done.exit_code == 0, done.output
    assert pc.calls == [["--admin", "checkup-fix", "--fix", f"extension:chrome:{READER}"]]
    assert pc.hardener.values[_target("Chrome", READER)] is True
    listed = runner.invoke(app, ["extensions", "blocked"])
    assert f"{READER}  Chrome, since" in listed.output
    data = json.loads(runner.invoke(app, ["extensions", "blocked", "-f", "json"]).stdout)
    assert [b["id"] for b in data["blocked"]] == [READER]
    assert f"extension:chrome:{READER}" in runner.invoke(app, ["checkup", "fix", "--list"]).output
    undone = runner.invoke(app, ["extensions", "unblock", READER, "--yes"])
    assert undone.exit_code == 0, undone.output
    assert _target("Chrome", READER) not in pc.hardener.values
    assert "blocks no extension" in runner.invoke(app, ["extensions", "blocked"]).output


def test_the_browser_is_named_when_it_is_not_clear(pc: FixRig) -> None:
    unclear = runner.invoke(app, ["extensions", "block", TWICE, "--yes"])
    assert unclear.exit_code == ExitCode.USAGE
    assert "is in Chrome, Edge" in unclear.output
    missing = runner.invoke(app, ["extensions", "block", NOWHERE, "--yes"])
    assert missing.exit_code == ExitCode.USAGE
    assert "no browser here has" in missing.output
    assert pc.calls == []
    for args in ([TWICE, "--browser", "edge"], [NOWHERE, "--browser", "Brave"]):
        done = runner.invoke(app, ["extensions", "block", *args, "--yes", "-f", "json"])
        assert done.exit_code == 0, done.output
        assert json.loads(done.stdout)["exit"] == 0
    assert pc.hardener.values[_target("Edge", TWICE)] is True
    assert pc.hardener.values[_target("Brave", NOWHERE)] is True


def test_firefox_and_wrong_ids_are_refused(pc: FixRig) -> None:
    firefox = runner.invoke(app, ["extensions", "block", READER, "--browser", "firefox"])
    assert firefox.exit_code == ExitCode.USAGE
    assert "cannot be undone" in firefox.output
    addon = runner.invoke(app, ["extensions", "block", "addon@example.com"])
    assert addon.exit_code == ExitCode.USAGE
    assert "switch them off in Firefox" in addon.output
    never = runner.invoke(app, ["extensions", "unblock", READER])
    assert never.exit_code == ExitCode.USAGE
    assert "does not block" in never.output
    assert pc.calls == []


def test_a_policy_that_wins_fails_with_the_reason(pc: FixRig) -> None:
    allowed = rf"{POLICY_KEYS['Chrome']}\ExtensionInstallAllowlist\{READER}"
    pc.hardener.values[allowed] = True
    done = runner.invoke(app, ["extensions", "block", READER, "--yes"])
    assert done.exit_code == ExitCode.SERVICE_FAILED
    assert "wins over this change" in done.output


def test_without_the_service_nothing_is_done(pc: FixRig, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(service_cli, "connect_service", lambda: None)
    for args in (["block", READER], ["unblock", READER], ["blocked"]):
        down = runner.invoke(app, ["extensions", *args])
        assert down.exit_code == ExitCode.SERVICE_DOWN, down.output
    assert pc.calls == []
