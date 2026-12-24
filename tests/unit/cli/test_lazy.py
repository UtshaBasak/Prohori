# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Commands are loaded when they are called, and the guard's hook loads nothing heavy (step 79)."""

import subprocess
import sys

import pytest
import typer
from typer.testing import CliRunner

from prohori.cli import app
from prohori.cli.app import PLACES
from prohori.cli.lazy import LazyCommands

runner = CliRunner()
#: What takes long to load, and what only some commands need.
HEAVY = ("httpx", "pydantic", "yaml", "duckdb", "sklearn", "prohori.schema", "prohori.rules")


def _loads(code: str) -> set[str]:
    """The heavy parts a fresh Python has loaded after ``code``."""
    shown = f"{code}\nimport sys\nprint(' '.join(m for m in {HEAVY!r} if m in sys.modules))"
    done = subprocess.run(  # noqa: S603 - this Python, our own code
        [sys.executable, "-c", shown], capture_output=True, text=True, check=True, timeout=60
    )
    return set(done.stdout.split())


def test_the_root_loads_nothing_heavy() -> None:
    assert _loads("import prohori.cli.app") == set()


@pytest.mark.parametrize("hook", ["prohori.endpoint.guard.hook", "prohori.endpoint.content.hook"])
def test_the_hooks_load_nothing_heavy(hook: str) -> None:
    """They run before and after every command of an AI agent. Typer and Rich are heavy too."""
    no_cli = "assert not {'typer', 'rich'} & sys.modules.keys()"
    assert _loads(f"import sys, {hook}; {no_cli}") == set()


def test_every_name_is_the_name_of_its_command() -> None:
    commands = vars(typer.main.get_command(app))["commands"]
    assert list(commands) == ["version", *PLACES]
    for name, command in commands.items():
        assert command.name == name
        assert command.help, name


def test_a_wrong_name_is_answered_as_before() -> None:
    done = runner.invoke(app, ["resond"])
    assert done.exit_code == 2
    assert "respond" in done.output


def test_only_what_is_asked_for_is_loaded() -> None:
    commands = LazyCommands({}, {"parse": "prohori.cli.parse:parse_command", "no": "no.such:thing"})
    assert "no" in commands
    assert len(commands) == 2
    assert commands["parse"] is commands["parse"]
    with pytest.raises(KeyError):
        assert commands["other"]
    with pytest.raises(ModuleNotFoundError):
        assert commands["no"]
    commands["own"] = "mine"
    del commands["no"]
    assert list(commands) == ["parse", "own"]
    assert list(commands.values())[1] == "mine"
