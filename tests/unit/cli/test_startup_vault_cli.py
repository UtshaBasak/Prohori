# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori startup`` and ``prohori vault status`` with a made-up service."""

import json
from types import SimpleNamespace
from typing import Any

import pytest
from typer.testing import CliRunner

from prohori.cli import service as service_cli
from prohori.cli.app import app

runner = CliRunner(env={"COLUMNS": "200", "NO_COLOR": "1"})
OLD = {
    "id": "st-00000001",
    "name": "App",
    "place": "at sign-in",
    "command": "app.exe",
    "since": "",
    "odd": "",
}
NEW = {
    "id": "st-00000002",
    "name": "Helper",
    "place": "as a scheduled task",
    "command": "h.exe",
    "since": "2026-12-24T09:00:00+00:00",
    "odd": "a script or hidden command",
}


@pytest.fixture
def answer(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    """What the service says to any command; empty means that it does not run."""
    says: dict[str, Any] = {}

    def client() -> object | None:
        if not says:
            return None
        reply = SimpleNamespace(ok=says.get("ok", True), message="no", result=says.get("result"))
        return SimpleNamespace(send=lambda _command: reply)

    monkeypatch.setattr(service_cli, "connect_service", client)
    return says


@pytest.mark.parametrize("command", [["startup", "list"], ["vault", "status"]])
def test_without_the_service_or_with_a_refusal(command: list[str], answer: dict[str, Any]) -> None:
    assert runner.invoke(app, command).exit_code == 1
    answer["ok"] = False
    refused = runner.invoke(app, command)
    assert (refused.exit_code, "no" in refused.output) == (1, True)


def test_the_start_up_list(answer: dict[str, Any]) -> None:
    answer["result"] = {"time": "2026-12-24T09:00:00", "startup": [NEW, OLD]}
    shown = runner.invoke(app, ["startup", "list"]).output
    assert "Helper (as a scheduled task, since 2026-12-24T09:00)" in shown
    assert "look at this: a script or hidden command" in shown
    assert "2 shown" in shown
    for option in ("--new", "--odd"):
        found = runner.invoke(app, ["startup", "list", option, "--output", "json"])
        assert [e["name"] for e in json.loads(found.stdout)["startup"]] == ["Helper"]
    answer["result"] = {"startup": []}
    assert "has not looked yet" in runner.invoke(app, ["startup", "list"]).output


@pytest.mark.parametrize(
    ("result", "words"),
    [
        ({"folders": 0}, "nothing is copied"),
        ({"folders": 1}, "Nothing was copied yet"),
        ({"folders": 1, "error": "OSError: full"}, "The last run failed: OSError: full"),
        ({"folders": 1, "id": "r1", "files": 9, "copied": 2}, "Last run r1: 9 files, 2 new"),
        (
            {"folders": 1, "id": "r1", "files": 9, "copied": 2, "no_room": 3, "mass_change": True},
            "3 not copied: no room left",
        ),
    ],
)
def test_the_state_of_the_vault(result: dict[str, Any], words: str, answer: dict[str, Any]) -> None:
    answer["result"] = result
    shown = runner.invoke(app, ["vault", "status"])
    assert shown.exit_code == 0
    assert words in shown.output
    assert ("Most files changed" in shown.output) == bool(result.get("mass_change"))
    found = runner.invoke(app, ["vault", "status", "-f", "json"])
    assert json.loads(found.stdout) == result
