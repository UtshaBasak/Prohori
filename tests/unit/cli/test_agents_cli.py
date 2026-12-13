# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori agents check`` (step 51a) against a synthetic profile: the table, JSON, exit codes,
and no secret in either."""

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from prohori.cli.app import app
from prohori.cli.exit_codes import ExitCode
from prohori.endpoint.agents.context import Places
from tests.unit.endpoint.test_agents_inventory import HOOKED, _everywhere, _pieces, places, put
from tests.unit.endpoint.test_guard_dlp import GITHUB

runner = CliRunner()


@pytest.fixture
def profile(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Places:
    chosen = places(tmp_path)
    seen: list[tuple[str, ...]] = []

    def here(cls: type[Places], projects: tuple[str, ...] = ()) -> Places:
        seen.append(tuple(projects))
        return chosen

    monkeypatch.setattr(Places, "here", classmethod(here))
    return chosen


def test_risky_settings_are_shown_without_secrets(profile: Places) -> None:
    home = Path(profile.home)
    put(home / ".claude" / "settings.json", {"permissions": {"defaultMode": "bypassPermissions"}})
    put(
        home / ".claude.json",
        {
            "mcpServers": {
                "gh": {
                    "command": "npx",
                    "args": ["-y", "gh-server"],
                    "env": {"GITHUB_TOKEN": GITHUB},
                }
            }
        },
    )
    result = runner.invoke(app, ["agents", "check", "--details"])
    assert result.exit_code == ExitCode.ALERTS_FOUND
    out = result.output
    assert "Claude Code: 2 settings files read, 1 MCP server" in out
    assert "MCP gh: npx -y gh-server" in out
    assert "[high] Claude Code starts with every permission check skipped" in out
    assert "[REDACTED:github-token]" in out
    assert "Prohori can help: prohori guard hook-config" in out
    assert "Prohori changed nothing" in out
    assert GITHUB not in out


def test_json_output(profile: Places) -> None:
    put(
        Path(profile.home) / ".claude" / "settings.json",
        {"permissions": {"allow": ["Bash"]}, **HOOKED},
    )
    result = runner.invoke(app, ["agents", "check", "-f", "json"])
    assert result.exit_code == ExitCode.ALERTS_FOUND
    data = json.loads(result.output)
    assert data["summary"]["findings"] == {"high": 1, "medium": 0, "low": 0}
    assert data["findings"][0]["kind"] == "broad-allow"
    assert data["agents"][0]["id"] == "claude-code"


def test_nothing_to_report_exits_zero(profile: Places) -> None:
    result = runner.invoke(app, ["agents", "check"])
    assert result.exit_code == ExitCode.OK
    assert "No AI agents or AI apps found" in result.output
    assert "Nothing needs attention." in result.output


def test_broken_files_are_listed_as_not_checked(profile: Places) -> None:
    put(Path(profile.home) / ".claude" / "settings.json", "{ broken")
    result = runner.invoke(app, ["agents", "check"])
    assert "not checked:" in result.output
    assert "not valid JSON: line 1" in result.output


def test_projects_are_passed_on(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[tuple[str, ...]] = []

    def here(cls: type[Places], projects: tuple[str, ...] = ()) -> Places:
        seen.append(tuple(projects))
        return places(tmp_path)

    monkeypatch.setattr(Places, "here", classmethod(here))
    runner.invoke(app, ["agents", "check", "-p", "one", "--project", "two"])
    assert seen == [("one", "two")]


def test_places_here_reads_this_profile() -> None:
    here = Places.here(())
    assert Path(here.home).is_dir()
    assert all(Path(p).is_dir() for p in here.projects)


def test_no_secret_in_the_table_or_json(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    chosen, values = _everywhere(tmp_path)
    monkeypatch.setattr(Places, "here", classmethod(lambda cls, projects=(): chosen))
    table = runner.invoke(app, ["agents", "check", "--details"]).output
    as_json = runner.invoke(app, ["agents", "check", "-f", "json"]).output
    assert "[REDACTED" in table
    for piece in _pieces(values):
        assert piece not in table
        assert piece not in as_json
