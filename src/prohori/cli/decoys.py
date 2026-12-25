# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori decoys``: hidden files that give ransomware away (step 64b)."""

import json
import sys
from pathlib import Path
from typing import Annotated

import typer

from prohori.cli import service as service_cli
from prohori.cli.checkup import make_fix
from prohori.cli.exit_codes import ExitCode
from prohori.cli.parse import ListFormatOption, OutputFormat
from prohori.endpoint import decoys
from prohori.endpoint.decoys import State
from prohori.parsers import sanitize

decoys_app = typer.Typer(
    name="decoys",
    help="Hidden decoy files and false passwords among your own that give an attacker away.",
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


def watched_here() -> bool:
    """Whether the service of this system tells who touches them. Replaced in tests."""
    return on_windows() or sys.platform == "linux"


WatchOption = Annotated[
    bool,
    typer.Option(
        "--watch/--no-watch",
        help="Have Windows record who changes or opens them (administrator prompt).",
    ),
]


def _lures(chosen: list[Path] | None) -> list[Path]:
    """False passwords belong to the user's profile, not to a folder named by hand."""
    if chosen:
        return []
    return decoys.lures(Path.home(), decoys.user_documents())


@decoys_app.command("place")
def place_command(
    folder: FolderOption = None, watch: WatchOption = True, yes: service_cli.YesOption = False
) -> None:
    """Put three small hidden files into your Desktop, Documents and Pictures, and false passwords
    and keys where thieves look. They hold nothing of yours. The Prohori service alerts when a
    program changes one, or opens the false passwords."""
    if not watched_here():
        typer.echo(
            "error: the service watches decoys on Windows and Linux only; here they are no use",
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
    try:
        for path in decoys.place_lures(_lures(folder)):
            typer.echo(sanitize(f"  {path}: false passwords or keys"))
    except OSError as error:
        refused = True
        typer.echo(f"  false passwords: not possible ({error.strerror or error})", err=True)
    if refused:
        typer.echo(
            "Windows' Controlled folder access may have refused it. It protects that folder "
            "already; the others are enough."
            if on_windows()
            else "Is the folder yours, and is there room on the disk?",
            err=True,
        )
        raise typer.Exit(ExitCode.USAGE)
    if watch and folder is None and on_windows():
        make_fix(
            decoys.watch_fix(),
            undo=False,
            yes=yes,
            output=OutputFormat.TABLE,
            again="prohori decoys remove",
        )


@decoys_app.command("list")
def list_command(
    folder: FolderOption = None, output: ListFormatOption = OutputFormat.TABLE
) -> None:
    """The decoys and whether they are untouched. Exit code 3 when one was changed."""
    found = decoys.look(_folders(folder))
    found += [decoys.Decoy(path, decoys.lure_state(path)) for path in _lures(folder)]
    if output is OutputFormat.JSON:
        rows = [{"path": str(d.path), "state": d.state.value} for d in found]
        typer.echo(json.dumps({"decoys": rows}, indent=2))
    else:
        for decoy in found:
            typer.echo(sanitize(f"  {STATE_WORDS[decoy.state]}: {decoy.path}"))
    if any(d.state is State.CHANGED for d in found):
        raise typer.Exit(ExitCode.ALERTS_FOUND)


def _watched() -> bool:
    client = service_cli.connect_service()
    answer = client.send("checkup_fixes") if client is not None else None
    if answer is None or not answer.ok:
        return False
    return any(a.get("fix") == decoys.FIX_ID for a in answer.result.get("in_effect", []))


@decoys_app.command("remove")
def remove_command(folder: FolderOption = None, yes: service_cli.YesOption = False) -> None:
    """Take the decoys and false passwords away again. One that was changed stays, since it may be
    evidence. Windows stops recording who touches them first, or this would be an alert."""
    if folder is None and on_windows() and _watched():
        make_fix(
            decoys.watch_fix(),
            undo=True,
            yes=yes,
            output=OutputFormat.TABLE,
            again="prohori decoys place",
        )
    for target in _folders(folder):
        removed, kept = decoys.remove(target)
        typer.echo(sanitize(f"  {target}: {len(removed)} removed"))
        for path in kept:
            typer.echo(sanitize(f"  kept, because it was changed: {path}"), err=True)
    removed, kept = decoys.remove_lures(_lures(folder))
    if removed:
        typer.echo(f"  {len(removed)} false passwords or keys removed")
    for path in kept:
        typer.echo(sanitize(f"  kept, because it was changed: {path}"), err=True)


@decoys_app.command("refresh")
def refresh_command(yes: service_cli.YesOption = False) -> None:
    """Take them away and put new ones there, with other names and today's date."""
    remove_command(None, yes=yes)
    place_command(None, watch=True, yes=yes)
