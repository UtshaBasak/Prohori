# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori mcp``: the MCP guard proxy's settings and pins (step 50b).

- ``wrap FILE`` shows which MCP servers in a ``.mcp.json`` or ``~/.claude.json`` would run
  behind the proxy; ``--write`` rewrites the file after a backup copy (close Claude Code
  first: it rewrites ``~/.claude.json`` itself); ``--undo`` takes them out again.
- ``pins`` lists each server seen, its pinned tools, and whether it is suspended and why.
- ``approve NAME`` pins the tools a suspended server listed and lifts the suspension, after
  showing what changed; the agent sees them from its next session. Only at your own terminal;
  the guard refuses an agent running it.
"""

import json
import sys
from pathlib import Path
from typing import Annotated, Any

import typer

from prohori.cli.exit_codes import ExitCode
from prohori.cli.guard import _confirm
from prohori.cli.parse import OutputFormat
from prohori.endpoint.mcp import config
from prohori.endpoint.mcp.pins import PinStore, Server, tool_hash
from prohori.parsers import sanitize

mcp_app = typer.Typer(
    name="mcp",
    help="The MCP guard proxy: wrap MCP servers in it, list pinned tools, approve changes.",
    add_completion=False,
)
FormatOption = Annotated[OutputFormat, typer.Option("--format", "-f", help="Output format.")]


@mcp_app.command("wrap")
def wrap_cmd(
    file: Annotated[Path, typer.Argument(help="A .mcp.json, or ~/.claude.json.")],
    write: Annotated[
        bool, typer.Option("--write", help="Rewrite the file (a backup copy is kept first).")
    ] = False,
    undo: Annotated[
        bool, typer.Option("--undo", help="Take the servers out of the proxy.")
    ] = False,
) -> None:
    """Run the MCP servers in FILE behind the proxy (shown only, unless --write)."""
    if not file.is_file():
        typer.echo(f"error: {sanitize(str(file))} is not a file", err=True)
        raise typer.Exit(ExitCode.USAGE)
    try:
        changes, backup = config.wrap_file(file, sys.executable, write=write, undo=undo)
    except (ValueError, OSError) as error:
        typer.echo(f"error: {sanitize(str(error))}", err=True)
        raise typer.Exit(ExitCode.USAGE) from None
    if not changes:
        typer.echo("no MCP servers in this file")
        return
    for change in changes:
        action = change.action
        if not write and action in {"wrapped", "unwrapped"}:
            action = f"would be {action}"
        typer.echo(f"{sanitize(change.scope)}: {sanitize(change.server)}: {action}")
    if backup is not None:
        typer.echo(f"backup: {sanitize(str(backup))}")
    elif not write and any(c.action in {"wrapped", "unwrapped"} for c in changes):
        typer.echo("nothing was written; add --write to rewrite the file (close Claude Code first)")


def _tools_row(name: str, server: Server) -> dict[str, Any]:
    return {
        "server": name,
        "tools": sorted(server.tools),
        "approved": server.approved,
        "by": server.by,
        "suspended": server.suspended or None,
        "pending": sorted(server.pending),
        "protocol": server.protocol or None,
    }


@mcp_app.command("pins")
def pins_cmd(output: FormatOption = OutputFormat.TABLE) -> None:
    """Each MCP server seen through the proxy: its pinned tools, and any suspension."""
    servers = PinStore().servers()
    if output is OutputFormat.JSON:
        typer.echo(json.dumps([_tools_row(n, s) for n, s in sorted(servers.items())], indent=2))
        return
    if not servers:
        typer.echo("no MCP server has run through the proxy yet")
        return
    for name, server in sorted(servers.items()):
        state = f"SUSPENDED: {sanitize(server.suspended)}" if server.suspended else "ok"
        typer.echo(
            f"{sanitize(name)}: {len(server.tools)} tool(s) pinned ({server.by}, "
            f"{server.approved or 'not yet'}); {state}"
        )


def _what_changed(server: Server) -> list[str]:
    lines = []
    for tool_name, tool in sorted(server.pending.items()):
        before = server.tools.get(tool_name)
        if before is None:
            lines.append(f"  new tool {tool_name}")
        elif tool_hash(before) != tool_hash(tool):
            lines.append(f"  changed {tool_name}")
            old, new = before.get("description"), tool.get("description")
            if old != new:
                lines.append(f"    was: {str(old)[:300]}")
                lines.append(f"    now: {str(new)[:300]}")
    return lines


@mcp_app.command("approve")
def approve_cmd(name: Annotated[str, typer.Argument(help="The server's name.")]) -> None:
    """Pin a suspended server's changed tools and lift the suspension (asked at a terminal)."""
    store = PinStore()
    server = store.server(name)
    if server is None:
        typer.echo(f"error: no MCP server {sanitize(name)!r} has run through the proxy", err=True)
        raise typer.Exit(ExitCode.USAGE)
    if not server.suspended:
        typer.echo(f"{sanitize(name)} is not suspended")
        return
    typer.echo(f"{sanitize(name)} is suspended: {sanitize(server.suspended)}")
    for line in _what_changed(server):
        typer.echo(sanitize(line))
    if not _confirm(f"Approve the tools {name} lists now?"):
        raise typer.Exit(ExitCode.GUARD_REFUSED)
    store.approve(name)
    typer.echo(f"approved {sanitize(name)}: {len(store.servers()[name].tools)} tool(s) pinned")
