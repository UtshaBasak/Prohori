# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori service``: talk to the Prohori service that runs in the background.

Installing, starting and stopping the service come with its Windows wrapper (step 45b). The
command group is ``service``, not ``agent``, so it is never confused with the AI agents that
Prohori guards (``prohori agents`` in later steps).
"""

import json
from typing import Annotated, Any

import typer

from prohori.cli.exit_codes import ExitCode
from prohori.cli.parse import OutputFormat
from prohori.endpoint.service import (
    Client,
    ProtocolError,
    Response,
    ServiceUnavailableError,
    UntrustedServerError,
    connect,
)
from prohori.parsers import sanitize

service_app = typer.Typer(
    name="service",
    help="Talk to the Prohori service that protects this PC in the background.",
    no_args_is_help=True,
    add_completion=False,
)

NOT_RUNNING = (
    "The Prohori service is not running on this PC, so nothing is being watched in the background."
)


def connect_service() -> Client | None:
    """A verified client for the installed service, or ``None``. Replaced in tests."""
    return connect()


def send(client: Client, cmd: str, **args: object) -> Response:
    """Send a command; connection and trust problems end the command with a clear message."""
    try:
        return client.send(cmd, **args)
    except UntrustedServerError as error:
        typer.echo(
            f"warning: {sanitize(str(error))}. This could be a program pretending to be "
            "Prohori; nothing was sent.",
            err=True,
        )
        raise typer.Exit(ExitCode.SERVICE_DOWN) from None
    except (ServiceUnavailableError, ProtocolError, OSError) as error:
        typer.echo(f"error: {sanitize(str(error))}", err=True)
        raise typer.Exit(ExitCode.SERVICE_DOWN) from None


def _line(label: str, value: Any) -> str:  # noqa: ANN401 - any JSON value
    return f"  {label + ':':<18} {sanitize(str(value))}"


@service_app.command("status")
def status_command(
    output: Annotated[
        OutputFormat, typer.Option("--format", "-f", help="Output format.")
    ] = OutputFormat.TABLE,
) -> None:
    """Show whether the service is running, in which mode, and what needs attention."""
    client = connect_service()
    if client is None:
        if output is OutputFormat.JSON:
            typer.echo(json.dumps({"running": False}))
        else:
            typer.echo(NOT_RUNNING)
        raise typer.Exit(ExitCode.SERVICE_DOWN)
    answer = send(client, "status")
    if not answer.ok:
        typer.echo(f"error: {sanitize(answer.message)}", err=True)
        raise typer.Exit(ExitCode.SERVICE_DOWN)
    status = dict(answer.result)
    if output is OutputFormat.JSON:
        typer.echo(json.dumps({"running": True, **status}, indent=2))
        return
    typer.echo("The Prohori service is running.")
    typer.echo(_line("mode", status.get("mode")))
    typer.echo(_line("running since", status.get("started")))
    typer.echo(_line("actions in effect", status.get("in_effect")))
    typer.echo(_line("waiting for you", status.get("proposals")))
    if status.get("breaker_tripped"):
        typer.echo("  Prohori limited itself (too many actions) and asks before acting.")
    gap = status.get("last_gap")
    if gap:
        typer.echo(
            f"  Prohori was stopped without notice from {sanitize(str(gap.get('since')))} to "
            f"{sanitize(str(gap.get('until')))}; something may have stopped it."
        )
    for problem in status.get("policy_problems") or []:
        typer.echo(f"  policy problem (the previous policy stays in force): {sanitize(problem)}")
    for problem in status.get("journal_problems") or []:
        typer.echo(f"  audit log problem: {sanitize(problem)}")
