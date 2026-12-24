# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori startup``: what starts by itself on this PC, and since when (step 65a)."""

import json
from typing import Annotated

import typer

from prohori.cli import service as service_cli
from prohori.cli.exit_codes import ExitCode
from prohori.cli.parse import ListFormatOption, OutputFormat
from prohori.parsers import sanitize

startup_app = typer.Typer(
    name="startup",
    help="What starts by itself on this PC, and what is new.",
    add_completion=False,
    no_args_is_help=True,
)


@startup_app.command("list")
def list_command(
    new: Annotated[
        bool, typer.Option("--new", help="Only what came after the first look.")
    ] = False,
    odd: Annotated[bool, typer.Option("--odd", help="Only what looks odd.")] = False,
    output: ListFormatOption = OutputFormat.TABLE,
) -> None:
    """The programs, scripts, tasks and services that start by themselves, as the Prohori service
    saw them last; the newest first."""
    client = service_cli.connect_service()
    answer = client.send("startup") if client is not None else None
    if answer is None or not answer.ok:
        reason = answer.message if answer is not None else service_cli.NOT_RUNNING
        typer.echo(f"error: {reason}", err=True)
        raise typer.Exit(ExitCode.SERVICE_DOWN)
    entries = [
        e
        for e in answer.result.get("startup") or []
        if (e.get("since") or not new) and (e.get("odd") or not odd)
    ]
    if output is OutputFormat.JSON:
        typer.echo(json.dumps({"startup": entries}, indent=2))
        return
    if not answer.result.get("time"):
        typer.echo("The service has not looked yet; it does so a few minutes after its start.")
        return
    for entry in entries:
        since = f", since {entry['since'][:16]}" if entry.get("since") else ""
        typer.echo(sanitize(f"  {entry['name']} ({entry['place']}{since})"))
        typer.echo(sanitize(f"      {entry['command']}"))
        if entry.get("odd"):
            typer.echo(sanitize(f"      look at this: {entry['odd']}"))
    typer.echo(f"{len(entries)} shown")
