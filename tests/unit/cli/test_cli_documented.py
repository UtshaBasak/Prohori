# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Every command is in docs/CLI.md, and every command and option says what it is for."""

from collections.abc import Iterator
from pathlib import Path
from typing import Any

import typer

from prohori.cli import app

CLI_DOCUMENT = Path(__file__).parents[3] / "docs" / "CLI.md"


def commands(command: Any, path: tuple[str, ...] = ()) -> Iterator[tuple[str, Any]]:
    inner = getattr(command, "commands", None)
    if not inner:
        yield " ".join(path), command
        return
    for name, sub in inner.items():
        yield from commands(sub, (*path, name))


COMMANDS = dict(commands(typer.main.get_command(app)))


def test_every_command_is_in_the_reference() -> None:
    text = CLI_DOCUMENT.read_text(encoding="utf-8")
    assert len(COMMANDS) > 100
    assert [name for name in COMMANDS if f"prohori {name}" not in text] == []


def test_every_command_and_option_has_a_help_text() -> None:
    silent = [name for name, command in COMMANDS.items() if not (command.help or "").strip()]
    silent += [
        f"{name} {option.opts}"
        for name, command in COMMANDS.items()
        for option in command.params
        if option.param_type_name == "option"
        and not option.hidden
        and not (option.help or "").strip()
    ]
    assert silent == []
