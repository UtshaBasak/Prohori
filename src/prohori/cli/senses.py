# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori senses``: who used your camera and microphone, and when (step 70)."""

import json
import sys
from typing import Annotated

import typer

from prohori.cli.parse import OutputFormat
from prohori.endpoint import senses
from prohori.parsers import sanitize


def senses_command(
    output: Annotated[
        OutputFormat, typer.Option("--format", "-f", help="Output format.")
    ] = OutputFormat.TABLE,
) -> None:
    """Which programs used your camera and microphone last, from Windows' own notes; the newest
    first. Prohori opens neither device and records nothing."""
    if sys.platform != "win32":
        typer.echo("note: only Windows keeps these notes", err=True)
    uses = senses.read()
    if output is OutputFormat.JSON:
        rows = [
            {
                "device": u.sense.value,
                "program": u.program,
                "began": u.began.isoformat(),
                "ended": u.ended.isoformat() if u.ended else None,
            }
            for u in uses
        ]
        typer.echo(json.dumps({"uses": rows}, indent=2))
        return
    for use in uses:
        when = f"{use.began.astimezone():%Y-%m-%d %H:%M}"
        state = "in use NOW, since" if use.ended is None else "last on"
        typer.echo(sanitize(f"  {use.sense.value}: {use.program}"))
        typer.echo(f"      {state} {when}")
    if not uses:
        typer.echo("Windows has no note of a program that used them.")
