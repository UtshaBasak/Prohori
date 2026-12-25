# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori summary``: the last days on this PC in five lines (step 80c)."""

import json
from pathlib import Path
from typing import Annotated, Any

import typer

from prohori.cli import service as service_cli
from prohori.cli.exit_codes import ExitCode
from prohori.cli.parse import OutputFormat
from prohori.endpoint import tally
from prohori.parsers import sanitize


def _from_folder(directory: Path, days: int) -> dict[str, Any]:
    from datetime import UTC, datetime

    from prohori.endpoint.audit import read_records

    if not directory.is_dir():
        raise typer.BadParameter(f"not a folder: {directory}", param_hint="--dir")
    counted = tally.Tally()
    counted.load(read_records(directory))
    return counted.summary(datetime.now(UTC), days)


def summary_command(
    days: Annotated[
        int, typer.Option(min=1, max=tally.KEPT_DAYS, help="How many days, today included.")
    ] = 7,
    directory: Annotated[
        Path | None,
        typer.Option("--dir", help="Count this audit folder instead of asking the service."),
    ] = None,
    output: Annotated[
        OutputFormat, typer.Option("--format", "-f", help="Output format.")
    ] = OutputFormat.TABLE,
) -> None:
    """What happened on this PC in the last days, in five lines: alerts, what Prohori did, what
    waits for you, and what the checkup says. The service tells the same once a week."""
    if directory is not None:
        found = _from_folder(directory, days)
    else:
        client = service_cli.connect_service()
        answer = client.send("summary", days=days) if client is not None else None
        if answer is None or not answer.ok:
            reason = answer.message if answer is not None else service_cli.NOT_RUNNING
            typer.echo(f"error: {sanitize(reason)}", err=True)
            raise typer.Exit(ExitCode.SERVICE_DOWN)
        found = dict(answer.result)
    if output is OutputFormat.JSON:
        typer.echo(json.dumps(found, indent=2))
        return
    typer.echo(f"{found['from']} to {found['to']}")
    for line in tally.lines(found):
        typer.echo(f"  {line}")
