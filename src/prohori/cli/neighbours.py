# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori neighbours``: close this PC's doors to the local network (step 71b)."""

import json
from typing import Annotated

import typer

from prohori.cli import service as service_cli
from prohori.cli.checkup import make_fix
from prohori.cli.exit_codes import ExitCode
from prohori.cli.parse import OutputFormat
from prohori.endpoint.neighbours import DOORS, FIX_ID, refuse_fix

neighbours_app = typer.Typer(
    name="neighbours",
    help="Refuse what other devices of your network ask of this PC.",
    add_completion=False,
    no_args_is_help=True,
)
FormatOption = Annotated[OutputFormat, typer.Option("--format", "-f", help="Output format.")]


@neighbours_app.command("refuse")
def refuse_command(
    yes: service_cli.YesOption = False, output: FormatOption = OutputFormat.TABLE
) -> None:
    """Refuse connections from the local network to file sharing, Remote Desktop, SSH and remote
    administration of this PC. One firewall rule, made by the Prohori service behind the
    administrator prompt. What this PC opens on other computers works on."""
    make_fix(refuse_fix(), undo=False, yes=yes, output=output, again="prohori neighbours allow")


@neighbours_app.command("allow")
def allow_command(
    yes: service_cli.YesOption = False, output: FormatOption = OutputFormat.TABLE
) -> None:
    """Take the rule back; everything is as it was before."""
    make_fix(refuse_fix(), undo=True, yes=yes, output=output, again="prohori neighbours refuse")


@neighbours_app.command("status")
def status_command(output: FormatOption = OutputFormat.TABLE) -> None:
    """Whether neighbours are refused, and what that closes."""
    client = service_cli.connect_service()
    answer = client.send("checkup_fixes") if client is not None else None
    if answer is None or not answer.ok:
        reason = answer.message if answer is not None else service_cli.NOT_RUNNING
        typer.echo(f"error: {reason}", err=True)
        raise typer.Exit(ExitCode.SERVICE_DOWN)
    refused = any(a.get("fix") == FIX_ID for a in answer.result.get("in_effect", []))
    if output is OutputFormat.JSON:
        typer.echo(json.dumps({"refused": refused, "ports": list(DOORS)}, indent=2))
        return
    if not refused:
        typer.echo("Neighbours are not refused by Prohori. To do so: prohori neighbours refuse")
        return
    typer.echo("Other devices of your network are refused at:")
    for port, words in DOORS.items():
        typer.echo(f"  {port}  {words}")
