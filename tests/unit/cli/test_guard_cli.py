# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori guard check`` and ``prohori guard hook-config``."""

import json
import subprocess
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

from prohori.cli import app
from prohori.cli import guard as guard_cli
from prohori.cli.exit_codes import ExitCode
from prohori.endpoint.guard.hook import installed_protected_paths

FIXTURES = Path(__file__).parents[2] / "fixtures" / "guard" / "claude-code"
runner = CliRunner(env={"COLUMNS": "200", "NO_COLOR": "1"})


@pytest.fixture(autouse=True)
def _no_installed_policy(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    missing = tmp_path / "none.yml"
    monkeypatch.setattr(
        guard_cli, "installed_protected_paths", lambda file=missing: installed_protected_paths(file)
    )


def test_check_refuses(tmp_path: Path) -> None:
    result = runner.invoke(
        app, ["guard", "check", "--shell", "bash", "--cwd", str(tmp_path), "git push --force"]
    )
    assert result.exit_code == ExitCode.ALERTS_FOUND
    assert result.output.splitlines()[0] == "deny: refused"
    assert "history-rewrite" in result.output


def test_check_allows(tmp_path: Path) -> None:
    result = runner.invoke(app, ["guard", "check", "-s", "cmd", "--cwd", str(tmp_path), "dir"])
    assert result.exit_code == ExitCode.OK
    assert result.output.startswith("allow:")


def test_check_json_joins_words(tmp_path: Path) -> None:
    result = runner.invoke(
        app,
        [
            "guard",
            "check",
            "-s",
            "powershell",
            "--cwd",
            str(tmp_path),
            "-f",
            "json",
            "--",
            "git",
            "push",
            "origin",
            "main",
        ],
    )
    data = json.loads(result.output)
    assert result.exit_code == ExitCode.ALERTS_FOUND
    assert data["shell"] == "powershell"
    assert data["verdict"] == "ask"
    assert data["findings"][0]["check"] == "outbound"


def test_check_with_a_policy(tmp_path: Path) -> None:
    policy = tmp_path / "policy.yml"
    target = tmp_path / "keep"
    policy.write_text(f"version: 1\nprotected_paths: ['{target}']\n", encoding="utf-8")
    result = runner.invoke(
        app,
        [
            "guard",
            "check",
            "-s",
            "bash",
            "--policy",
            str(policy),
            "--cwd",
            str(tmp_path),
            f"rm -rf '{target}/old'",
        ],
    )
    assert result.exit_code == ExitCode.ALERTS_FOUND
    assert "delete-protected" in result.output


def test_check_missing_policy(tmp_path: Path) -> None:
    result = runner.invoke(app, ["guard", "check", "--policy", str(tmp_path / "nope.yml"), "ls"])
    assert result.exit_code == ExitCode.USAGE


def test_hook_config_prints_settings_only() -> None:
    result = runner.invoke(app, ["guard", "hook-config"])
    assert result.exit_code == ExitCode.OK
    entry = json.loads(result.output)["hooks"]["PreToolUse"][0]
    assert entry["matcher"].split("|") == [
        "Bash",
        "PowerShell",
        "Write",
        "Edit",
        "MultiEdit",
        "NotebookEdit",
        "Read",
        "Grep",
        "Glob",
    ]
    hook = entry["hooks"][0]
    assert hook["type"] == "command"
    assert hook["command"] == sys.executable
    assert hook["args"] == ["-m", "prohori.endpoint.guard.hook"]
    assert hook["onFailure"] == "block"


def test_printed_hook_runs_as_claude_code_starts_it() -> None:
    """With ``args`` Claude Code starts the command directly, without a shell: do the same."""
    hook = guard_cli.hook_settings(sys.executable)["hooks"]
    command = hook["PreToolUse"][0]["hooks"][0]  # type: ignore[index]
    payload = (FIXTURES / "bash-force-push.json").read_bytes()
    result = subprocess.run(  # noqa: S603 - this Python and the guard's module, no shell
        [command["command"], *command["args"]],
        input=payload,
        capture_output=True,
        timeout=60,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["hookSpecificOutput"]["permissionDecision"] == "deny"
