# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori secrets``: keys and passwords that lie in your files (step 87b). Shows no value."""

import json
from pathlib import Path
from typing import Annotated

import typer

from prohori.cli.exit_codes import ExitCode
from prohori.cli.parse import OutputFormat
from prohori.endpoint.content import lying
from prohori.endpoint.content.lying import Lying
from prohori.parsers import sanitize
from prohori.supply.findings import Level

secrets_app = typer.Typer(
    name="secrets",
    help="Find keys and passwords that lie in your files, before a thief does.",
    add_completion=False,
    no_args_is_help=True,
)
SHOWN = 100
ADVICE = (
    "Put passwords into a password program and delete the file, also from the recycle bin. A key "
    "that lay in a synced or\nshared folder is better replaced by a new one at the service it "
    "belongs to."
)


@secrets_app.callback()
def _secrets() -> None:
    """Find keys and passwords that lie in your files, before a thief does."""


@secrets_app.command("scan")
def scan_command(
    places: Annotated[
        list[Path], typer.Argument(metavar="FOLDER...", help="Folders or files to look through.")
    ],
    everything: Annotated[
        bool,
        typer.Option("--all", help="Also weaker signs, such as password = ... in a settings file."),
    ] = False,
    output: Annotated[
        OutputFormat, typer.Option("--format", "-f", help="Output format.")
    ] = OutputFormat.TABLE,
) -> None:
    """Which files hold keys or passwords in the open? Knows the keys of about twenty services,
    private keys, password lists from browsers, and files named "passwords". Says where and what,
    never the value. Reads only; nothing is sent. Exit code 3 when something was found."""
    for place in places:
        if not place.exists():
            typer.echo(f"error: {sanitize(str(place))} does not exist", err=True)
            raise typer.Exit(ExitCode.USAGE)
    report = lying.scan(places, everything=everything)
    if output is OutputFormat.JSON:
        rows = [
            {
                "file": f.path,
                "line": f.line or None,
                "kind": f.kind,
                "what": f.words,
                "level": f.level.value,
                "synced": lying.is_synced(f.path),
            }
            for f in report.found
        ]
        data = {"files": report.files, "not_read": report.not_read, "found": rows}
        typer.echo(json.dumps(data, indent=2))
    else:
        for found in report.found[:SHOWN]:
            typer.echo(_line(found))
        if len(report.found) > SHOWN:
            typer.echo(f"  ... and {len(report.found) - SHOWN} more (-f json shows all)")
        cut = " (not all: there are more than that)" if report.cut else ""
        unread = f"; {report.not_read:,} could not be read" if report.not_read else ""
        typer.echo(f"{report.files:,} files looked at{cut}{unread}")
        if not report.found:
            typer.echo("No key or password was found in them.")
        else:
            typer.echo(f"\n{ADVICE}")
    if any(f.level is not Level.INFO for f in report.found):
        raise typer.Exit(ExitCode.ALERTS_FOUND)


def _line(found: Lying) -> str:
    where = f"{found.path}:{found.line}" if found.line else found.path
    synced = "  (in a synced folder)" if lying.is_synced(found.path) else ""
    return sanitize(f"{found.level.value:<6}  {where}  {found.words}{synced}")
