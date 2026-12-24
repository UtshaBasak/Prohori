# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori decoys``: hidden files that give ransomware away (step 64b)."""

import json
import sys
from pathlib import Path
from typing import Annotated

import typer

from prohori.cli.exit_codes import ExitCode
from prohori.cli.parse import ListFormatOption, OutputFormat
from prohori.endpoint import decoys
from prohori.endpoint.decoys import State
from prohori.parsers import sanitize

decoys_app = typer.Typer(
    name="decoys",
    help="Hidden decoy files among your own that give ransomware away when it touches them.",
    add_completion=False,
    no_args_is_help=True,
)
FolderOption = Annotated[
    list[Path] | None,
    typer.Option("--folder", help="A folder instead of Desktop, Documents and Pictures."),
]
STATE_WORDS = {
    State.INTACT: "in place",
    State.CHANGED: "CHANGED since it was placed",
    State.MISSING: "not there",
}


def _folders(chosen: list[Path] | None) -> list[Path]:
    folders = chosen or decoys.user_folders()
    for folder in chosen or ():
        if not folder.is_dir():
            typer.echo(f"error: {sanitize(str(folder))} is not a folder", err=True)
            raise typer.Exit(ExitCode.USAGE)
    return [f for f in folders if f.is_dir()]


def on_windows() -> bool:
    """Replaced in tests."""
    return sys.platform == "win32"


@decoys_app.command("place")
def place_command(folder: FolderOption = None) -> None:
    """Put two small hidden files into your Desktop, Documents and Pictures. They hold nothing of
    yours. The Prohori service with Sysmon alerts when a program changes or deletes one."""
    if not on_windows():
        typer.echo(
            "error: the service watches decoys on Windows only, so they would protect nothing here",
            err=True,
        )
        raise typer.Exit(ExitCode.USAGE)
    refused = False
    for target in _folders(folder):
        try:
            made = decoys.place(target)
        except OSError as error:
            refused = True
            typer.echo(sanitize(f"  {target}: not possible ({error.strerror or error})"), err=True)
            continue
        typer.echo(sanitize(f"  {target}: {len(made)} placed" if made else f"  {target}: there"))
    if refused:
        typer.echo(
            "Windows' Controlled folder access may have refused it. It protects that folder "
            "already; the others are enough.",
            err=True,
        )
        raise typer.Exit(ExitCode.USAGE)


@decoys_app.command("list")
def list_command(
    folder: FolderOption = None, output: ListFormatOption = OutputFormat.TABLE
) -> None:
    """The decoys and whether they are untouched. Exit code 3 when one was changed."""
    found = decoys.look(_folders(folder))
    if output is OutputFormat.JSON:
        rows = [{"path": str(d.path), "state": d.state.value} for d in found]
        typer.echo(json.dumps({"decoys": rows}, indent=2))
    else:
        for decoy in found:
            typer.echo(sanitize(f"  {STATE_WORDS[decoy.state]}: {decoy.path}"))
    if any(d.state is State.CHANGED for d in found):
        raise typer.Exit(ExitCode.ALERTS_FOUND)


@decoys_app.command("remove")
def remove_command(folder: FolderOption = None) -> None:
    """Take the decoys away again. One that was changed stays, since it may be evidence."""
    for target in _folders(folder):
        removed, kept = decoys.remove(target)
        typer.echo(sanitize(f"  {target}: {len(removed)} removed"))
        for path in kept:
            typer.echo(sanitize(f"  kept, because it was changed: {path}"), err=True)
