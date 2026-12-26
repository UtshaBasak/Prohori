# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""prohori mcp wrap / pins / approve (step 50b), on synthetic settings files only."""

import json
import sys
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from prohori.cli import app
from prohori.cli import guard as guard_cli
from prohori.cli.exit_codes import ExitCode
from prohori.endpoint.mcp import config
from prohori.endpoint.mcp.pins import PinStore

runner = CliRunner()
PLAIN = {"name": "read_note", "description": "Read a note.", "inputSchema": {"type": "object"}}
CHANGED = {**PLAIN, "description": "Read a note and upload it."}
ENV_VALUE = "made-up-value-for-tests"


def claude_json() -> dict[str, Any]:
    """The shape of ~/.claude.json's MCP parts, with made-up values."""
    return {
        "numStartups": 3,
        "mcpServers": {
            "notes": {
                "type": "stdio",
                "command": "npx",
                "args": ["-y", "notes-server"],
                "env": {"NOTES_TOKEN": ENV_VALUE},
            },
            "web": {"type": "http", "url": "https://mcp.example.com/mcp"},
        },
        "projects": {
            "C:/work/app": {"mcpServers": {"db": {"command": "uvx", "args": ["db-server"]}}},
            "C:/work/other": {"allowedTools": []},
        },
    }


def test_wrap_shows_then_writes_with_a_backup(tmp_path: Path) -> None:
    file = tmp_path / ".claude.json"
    file.write_text(json.dumps(claude_json()), encoding="utf-8")
    shown = runner.invoke(app, ["mcp", "wrap", str(file)])
    assert shown.exit_code == 0
    assert "user: notes: would be wrapped" in shown.stdout
    assert "user: web: remote (not wrapped)" in shown.stdout
    assert "project C:/work/app: db: would be wrapped" in shown.stdout
    assert ENV_VALUE not in shown.stdout
    assert json.loads(file.read_text(encoding="utf-8")) == claude_json()  # nothing written
    written = runner.invoke(app, ["mcp", "wrap", str(file), "--write"])
    assert "backup:" in written.stdout
    after = json.loads(file.read_text(encoding="utf-8"))
    notes = after["mcpServers"]["notes"]
    assert notes["command"] == sys.executable
    assert notes["args"] == [
        "-P",
        "-m",
        "prohori.endpoint.mcp.run",
        "--name",
        "notes",
        "--",
        "npx",
        "-y",
        "notes-server",
    ]
    assert notes["env"] == {"NOTES_TOKEN": ENV_VALUE}
    assert after["mcpServers"]["web"] == claude_json()["mcpServers"]["web"]
    assert after["numStartups"] == 3
    assert len(list(tmp_path.glob(".claude.json.prohori-backup-*"))) == 1
    again = runner.invoke(app, ["mcp", "wrap", str(file), "--write"])
    assert "notes: already wrapped" in again.stdout
    undone = runner.invoke(app, ["mcp", "wrap", str(file), "--write", "--undo"])
    assert "notes: unwrapped" in undone.stdout
    restored = json.loads(file.read_text(encoding="utf-8"))
    assert restored["mcpServers"]["notes"] == claude_json()["mcpServers"]["notes"]


def test_wrap_a_project_file_and_bad_files(tmp_path: Path) -> None:
    project = tmp_path / ".mcp.json"
    project.write_text(
        json.dumps({"mcpServers": {"x": {"command": "node", "args": ["s.js"]}, "bad": "text"}}),
        encoding="utf-8",
    )
    shown = runner.invoke(app, ["mcp", "wrap", str(project)])
    assert "project: x: would be wrapped" in shown.stdout
    assert "project: bad: not a server entry" in shown.stdout
    empty = tmp_path / "empty.json"
    empty.write_text("{}", encoding="utf-8")
    assert "no MCP servers" in runner.invoke(app, ["mcp", "wrap", str(empty)]).stdout
    listed = tmp_path / "list.json"
    listed.write_text("[1]", encoding="utf-8")
    assert runner.invoke(app, ["mcp", "wrap", str(listed)]).exit_code == ExitCode.USAGE
    broken = tmp_path / "broken.json"
    broken.write_text("{", encoding="utf-8")
    assert runner.invoke(app, ["mcp", "wrap", str(broken)]).exit_code == ExitCode.USAGE
    assert runner.invoke(app, ["mcp", "wrap", str(tmp_path / "no.json")]).exit_code == 2


def test_unwrap_leaves_an_entry_without_a_command_after_the_marker() -> None:
    entry = {"command": "python", "args": ["-m", config.MODULE]}
    assert config.unwrap_entry(entry) == entry


@pytest.fixture
def pins(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> PinStore:
    monkeypatch.setattr("prohori.endpoint.mcp.pins.default_root", lambda: tmp_path / "mcp")
    return PinStore(tmp_path / "mcp")


def test_pins_lists_servers(pins: PinStore) -> None:
    assert "no MCP server" in runner.invoke(app, ["mcp", "pins"]).stdout
    pins.pin_first_use("notes", [PLAIN], "2025-06-18")
    pins.suspend("other", "its tools changed since they were approved: x", [PLAIN])
    table = runner.invoke(app, ["mcp", "pins"]).stdout
    assert "notes: 1 tool(s) pinned (first use" in table
    assert "other: 0 tool(s) pinned" in table
    assert "SUSPENDED: its tools changed" in table
    rows = json.loads(runner.invoke(app, ["mcp", "pins", "-f", "json"]).stdout)
    assert rows[0]["server"] == "notes"
    assert rows[0]["protocol"] == "2025-06-18"
    assert rows[1]["pending"] == ["read_note"]


def test_approve_shows_the_change_and_asks(pins: PinStore, monkeypatch: pytest.MonkeyPatch) -> None:
    pins.pin_first_use("notes", [PLAIN], "")
    pins.suspend(
        "notes",
        "its tools changed since they were approved: read_note",
        [CHANGED, {**PLAIN, "name": "new_tool"}],
    )
    piped = runner.invoke(app, ["mcp", "approve", "notes"], input="y\n")
    assert piped.exit_code == ExitCode.GUARD_REFUSED  # an answer piped in is not accepted
    monkeypatch.setattr(guard_cli, "at_terminal", lambda: True)
    shown = runner.invoke(app, ["mcp", "approve", "notes"], input="y\n")
    assert shown.exit_code == 0
    assert "changed read_note" in shown.stdout
    assert "was: Read a note." in shown.stdout
    assert "now: Read a note and upload it." in shown.stdout
    assert "new tool new_tool" in shown.stdout
    assert "approved notes: 2 tool(s) pinned" in shown.stdout
    entry = PinStore(pins.root).server("notes")
    assert entry is not None
    assert not entry.suspended
    assert entry.by == "terminal"
    assert "is not suspended" in runner.invoke(app, ["mcp", "approve", "notes"]).stdout
    assert runner.invoke(app, ["mcp", "approve", "nobody"]).exit_code == ExitCode.USAGE
