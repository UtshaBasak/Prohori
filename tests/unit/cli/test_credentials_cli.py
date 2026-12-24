# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori credentials`` on made-up settings (step 69a); nothing on this PC is read or changed."""

import json

import pytest
from typer.testing import CliRunner

from prohori.cli import service as service_cli
from prohori.cli.app import app
from prohori.endpoint.checkup.fixes import READ_MARKS, Kind, Setting
from prohori.endpoint.credentials import FIX_ID, STORES, watch_fix
from tests.unit.cli.test_checkup_cli import FixRig
from tests.unit.cli.test_checkup_cli import service as service

runner = CliRunner(env={"COLUMNS": "200", "NO_COLOR": "1"})
SSH = next(path for path, name in STORES if name == "SSH keys")
CHROME = next(path for path, name in STORES if name == "Chrome's saved passwords")
OTHERS = "(AU;FA;SD;;;WD)"


def test_only_what_exists_is_marked_and_other_entries_stay() -> None:
    setting = Setting(Kind.WATCHED, SSH, True, "SSH keys")
    assert setting.matches(None)  # not on this PC
    assert not setting.matches("")
    assert setting.wanted("") == READ_MARKS[0]
    assert setting.wanted(OTHERS) == OTHERS + READ_MARKS[0]
    assert setting.matches(OTHERS + READ_MARKS[0])


def test_every_store_is_in_the_users_profile() -> None:
    assert all(path.startswith("%PROFILE%\\") for path, _name in STORES)
    assert len({name for _path, name in STORES}) == len(STORES)
    assert len(watch_fix().settings) == len(STORES) + 1


def test_watch_status_and_unwatch(service: FixRig) -> None:
    values = service.hardener.values
    values[SSH], values[CHROME] = "", OTHERS
    before = dict(values)
    assert "Nobody is watching" in runner.invoke(app, ["credentials", "status"]).output
    declined = runner.invoke(app, ["credentials", "watch"], input="n\n")
    assert "Nothing changed." in declined.output
    done = runner.invoke(app, ["credentials", "watch", "--yes"])
    assert done.exit_code == 0, done.output
    assert service.calls[-1] == ["--admin", "checkup-fix", "--fix", FIX_ID]
    assert values[SSH] == READ_MARKS[0]
    assert values[CHROME] == OTHERS + READ_MARKS[0]
    shown = runner.invoke(app, ["credentials", "status"]).output
    assert "SSH keys" in shown
    assert "AWS keys" not in shown
    data = json.loads(runner.invoke(app, ["credentials", "status", "-f", "json"]).stdout)
    assert data == {"watching": True, "watched": ["Chrome's saved passwords", "SSH keys"]}
    del values[SSH]  # deleted meanwhile: the undo has nothing to do there
    undone = runner.invoke(app, ["credentials", "unwatch", "--yes"])
    assert undone.exit_code == 0, undone.output
    assert values[CHROME] == before[CHROME]


def test_without_the_service(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(service_cli, "connect_service", lambda: None)
    assert runner.invoke(app, ["credentials", "status"]).exit_code == 1
