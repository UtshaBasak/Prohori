# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori agents check``: which AI agents and AI apps are on this PC, what each may do
without asking, which MCP servers they start, and what in that setup is risky (step 51a).

Only reads, as the user who runs it: their own agent settings are what matter. A password or
key found in a file is never printed, only where it is and what kind. Exit 3 when something
needs attention, 0 when nothing does.
"""

import json
from typing import Annotated

import typer

from prohori.cli.exit_codes import ExitCode
from prohori.cli.parse import OutputFormat
from prohori.endpoint.agents import inventory
from prohori.endpoint.agents.model import FileStatus, Inventory
from prohori.parsers import sanitize

agents_app = typer.Typer(
    name="agents",
    help="Check the AI agents and AI apps on this PC: what they may do and what is risky.",
    add_completion=False,
    no_args_is_help=True,
)


def _echo(found: Inventory, *, details: bool) -> None:
    if not found.agents:
        typer.echo("No AI agents or AI apps found in the places Prohori knows.")
    else:
        typer.echo("AI agents and AI apps found")
    for agent in found.agents:
        checked = sum(f.status is FileStatus.CHECKED for f in agent.files)
        servers = len(agent.servers)
        extra = f", {servers} MCP server{'s' * (servers != 1)}" if servers else ""
        typer.echo(f"  {agent.name}: {checked} settings file{'s' * (checked != 1)} read{extra}")
        if details:
            for evidence in agent.evidence:
                typer.echo(f"      found: {sanitize(evidence)}")
            for server in agent.servers:
                how = server.command or server.transport
                proxy = ", behind Prohori's proxy" if server.wrapped else ""
                typer.echo(f"      MCP {sanitize(server.name)}: {sanitize(how)}{proxy}")
        for file in agent.files:
            if file.status is FileStatus.NOT_CHECKED:
                typer.echo(f"      not checked: {sanitize(file.path)} ({sanitize(file.reason)})")
    for what in found.not_checked:
        typer.echo(f"  Not checked: {sanitize(what)}")
    ordered = found.ordered()
    if not ordered:
        typer.echo("\nNothing needs attention.")
    else:
        typer.echo("\nWhat needs attention (most important first)")
        for number, f in enumerate(ordered, 1):
            typer.echo(f"{number:>3}. [{f.risk.value}] {f.title}")
            place = f"{sanitize(f.path)}" + (f" -> {sanitize(f.where)}" if f.where else "")
            if f.path or f.where:
                typer.echo(f"     Where: {place}")
            if f.detail:
                typer.echo(f"     Set to: {sanitize(f.detail)}")
            typer.echo(f"     Why it matters: {f.why}")
            typer.echo(f"     What to do: {f.fix}")
            if f.command:
                typer.echo(f"     Prohori can help: {sanitize(f.command)}")
    counts = {r: sum(f.risk.value == r for f in ordered) for r in ("high", "medium", "low")}
    typer.echo(
        f"\nSummary: {len(found.agents)} agent(s), {len(ordered)} finding(s) "
        f"({counts['high']} high, {counts['medium']} medium, {counts['low']} low)."
    )
    typer.echo("Prohori changed nothing; the check only reads. Secrets are never shown.")


@agents_app.command("check")
def check_command(
    project: Annotated[
        list[str] | None,
        typer.Option(
            "--project",
            "-p",
            help="Also check this project folder (repeatable). The current folder and the "
            "projects Claude Code knows are always checked.",
        ),
    ] = None,
    details: Annotated[
        bool, typer.Option("--details", help="Also list each agent's MCP servers and evidence.")
    ] = False,
    output: Annotated[
        OutputFormat, typer.Option("--format", "-f", help="Output format.")
    ] = OutputFormat.TABLE,
) -> None:
    """Check the AI agents and AI apps on this PC: settings that skip approval, MCP servers
    from unpinned packages, keys in plain text, missing Prohori protection, model servers open
    to the network, and agent files other users may change. Read-only."""
    found = inventory.check(inventory.Places.here(project or ()))
    if output is OutputFormat.JSON:
        typer.echo(json.dumps(found.as_dict(), indent=2))
    else:
        _echo(found, details=details)
    if found.findings:
        raise typer.Exit(ExitCode.ALERTS_FOUND)
