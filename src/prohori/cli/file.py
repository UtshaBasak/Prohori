# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori file``: may I open this (step 87a)? Reads the file, opens and unpacks nothing."""

import hashlib
import json
from dataclasses import asdict
from pathlib import Path
from typing import Annotated

import typer

from prohori.cli.exit_codes import ExitCode
from prohori.cli.parse import OutputFormat
from prohori.endpoint.content import files
from prohori.endpoint.content.files import FileError, Look
from prohori.parsers import sanitize

file_app = typer.Typer(
    name="file",
    help="May I open this file? Looks into it without opening it.",
    add_completion=False,
    no_args_is_help=True,
)
#: Names inside that are shown.
SHOWN = 12


@file_app.callback()
def _file() -> None:
    """May I open this file? Looks into it without opening it."""


@file_app.command("check")
def check_command(
    paths: Annotated[list[Path], typer.Argument(metavar="FILE...", help="The files.")],
    output: Annotated[
        OutputFormat, typer.Option("--format", "-f", help="Output format.")
    ] = OutputFormat.TABLE,
) -> None:
    """May I open this? Looks into archives, disk images, Office files, PDF, OneNote, web pages
    and shortcuts: programs that look like documents, macros, scripts, files put inside, things
    fetched from elsewhere. Nothing is opened, run, unpacked to disk or sent. Exit code 3 when
    something needs a closer look."""
    rows: list[tuple[Path, Look, str]] = []
    for path in paths:
        try:
            if not path.is_file():
                typer.echo(f"error: {sanitize(str(path))} is not a file", err=True)
                raise typer.Exit(ExitCode.USAGE)
            with path.open("rb") as handle:
                data = handle.read(files.MAX_FILE + 1)
            rows.append((path, files.look(path.name, data), hashlib.sha256(data).hexdigest()))
        except (OSError, FileError) as error:
            typer.echo(f"error: {sanitize(str(path))}: {sanitize(str(error))}", err=True)
            raise typer.Exit(ExitCode.USAGE) from None
    if output is OutputFormat.JSON:
        found = [
            {
                "file": str(path),
                "kind": look.kind,
                "sha256": digest,
                "serious": look.serious,
                "findings": [asdict(f) for f in look.findings],
                "inside": look.inside,
            }
            for path, look, digest in rows
        ]
        typer.echo(json.dumps({"files": found}, indent=2))
    else:
        for path, look, digest in rows:
            _show(path, look, digest)
    if any(look.serious for _path, look, _digest in rows):
        raise typer.Exit(ExitCode.ALERTS_FOUND)


def _show(path: Path, look: Look, digest: str) -> None:
    kind = "" if look.kind == "unknown" else f"  ({look.kind})"
    typer.echo(f"{sanitize(str(path))}{kind}")
    for finding in look.findings:
        where = f"{finding.subject}: " if finding.subject else ""
        typer.echo(f"  {finding.level.value:<6}  {sanitize(where + finding.reason)}")
    if not look.findings:
        typer.echo("  nothing odd found, which does not mean that it is safe")
    if look.inside:
        more = f" and {len(look.inside) - SHOWN} more" if len(look.inside) > SHOWN else ""
        names = ", ".join(sanitize(name) for name in look.inside[:SHOWN])
        typer.echo(f"  inside  {names}{more}")
    typer.echo(f"  sha256  {digest}")
