# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori credentials``: watch who reads your saved passwords and keys (step 69a)."""

import json
from pathlib import Path
from typing import Annotated

import typer

from prohori.cli import service as service_cli
from prohori.cli.checkup import make_fix
from prohori.cli.exit_codes import ExitCode
from prohori.cli.parse import OutputFormat
from prohori.endpoint import plainkeys
from prohori.endpoint.credentials import FIX_ID, STORES, watch_fix
from prohori.parsers import sanitize

credentials_app = typer.Typer(
    name="credentials",
    help="Watch which programs read your saved passwords, sign-ins and key files.",
    add_completion=False,
    no_args_is_help=True,
)
FormatOption = Annotated[OutputFormat, typer.Option("--format", "-f", help="Output format.")]


@credentials_app.command("watch")
def watch_command(
    yes: service_cli.YesOption = False, output: FormatOption = OutputFormat.TABLE
) -> None:
    """Have Windows record who reads them. Only the files' audit list is changed, by the Prohori
    service behind the administrator prompt; nothing in them is read. Run it again after you
    installed another browser."""
    make_fix(watch_fix(), undo=False, yes=yes, output=output, again="prohori credentials unwatch")


@credentials_app.command("unwatch")
def unwatch_command(
    yes: service_cli.YesOption = False, output: FormatOption = OutputFormat.TABLE
) -> None:
    """Take the watch back; every file gets the audit list it had."""
    make_fix(watch_fix(), undo=True, yes=yes, output=output, again="prohori credentials watch")


@credentials_app.command("status")
def status_command(output: FormatOption = OutputFormat.TABLE) -> None:
    """Whether they are watched, and what that covers."""
    client = service_cli.connect_service()
    answer = client.send("checkup_fixes") if client is not None else None
    if answer is None or not answer.ok:
        reason = answer.message if answer is not None else service_cli.NOT_RUNNING
        typer.echo(f"error: {reason}", err=True)
        raise typer.Exit(ExitCode.SERVICE_DOWN)
    made = [a for a in answer.result.get("in_effect", []) if a.get("fix") == FIX_ID]
    names = {name for _path, name in STORES}
    labels = {str(c.get("label")) for a in made for c in a.get("changes", [])}
    watched = sorted(labels & names)
    if output is OutputFormat.JSON:
        typer.echo(json.dumps({"watching": bool(made), "watched": watched}, indent=2))
        return
    if not made:
        typer.echo("Nobody is watching. To start: prohori credentials watch")
        return
    typer.echo("Windows records who reads:")
    for name in watched:
        typer.echo(f"  {name}")


@credentials_app.command("find")
def find_command(
    folder: Annotated[Path, typer.Argument(metavar="DIR", help="The folder to look through.")],
    output: FormatOption = OutputFormat.TABLE,
) -> None:
    """Find keys and passwords that lie in ordinary files below a folder. Tells where they are and
    never what they are; nothing is changed or sent. Exit code 3 when there are any."""
    if not folder.is_dir():
        typer.echo(f"error: {sanitize(str(folder))} is not a folder", err=True)
        raise typer.Exit(ExitCode.USAGE)
    result = plainkeys.search(folder)
    if output is OutputFormat.JSON:
        rows = [
            {"path": str(f.path), "kinds": list(f.kinds), "in_git": f.in_git} for f in result.found
        ]
        data = {"found": rows, "looked_at": result.looked_at, "cut": result.cut}
        typer.echo(json.dumps(data, indent=2))
    else:
        for found in result.found:
            typer.echo(sanitize(f"  {found.path}: {', '.join(found.kinds)}"))
            if found.in_git:
                typer.echo("      Git keeps this file: everybody with the repository has the key")
        if result.found:
            typer.echo(
                "Every program that runs as you can read these. Replace a key that Git keeps, "
                "since it stays in the history. Keep keys in Windows' Credential Manager or a "
                "password manager, and .env files out of Git."
            )
        else:
            typer.echo(f"No key found in {result.looked_at} files.")
        if result.cut:
            typer.echo("Not everything was looked at: the folder is too large.", err=True)
    if result.found:
        raise typer.Exit(ExitCode.ALERTS_FOUND)
