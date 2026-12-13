# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori agents check``: which AI agents and AI apps are on this PC, what each may do
without asking, which MCP servers they start, and what in that setup is risky (step 51a).

Only reads, as the user who runs it: their own agent settings are what matter. A password or
key found in a file is never printed, only where it is and what kind. Exit 3 when something
needs attention, 0 when nothing does.

``prohori agents fix ID`` (step 51b) makes the fix for one finding, after showing the change
and asking at the terminal; each fix is recorded first, and ``--undo FIX`` takes it back.
"""

import json
import sys
from collections.abc import Mapping
from typing import Annotated

import typer

from prohori.cli import guard as guard_cli
from prohori.cli.exit_codes import ExitCode
from prohori.cli.parse import OutputFormat
from prohori.endpoint.agents import fixes, inventory
from prohori.endpoint.agents.credentials import KeyringCredentials
from prohori.endpoint.agents.model import FileStatus, Inventory
from prohori.endpoint.guard.registry import Registry
from prohori.endpoint.os.windows import Completed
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
            if f.fix_kind:
                typer.echo(f"     Prohori can fix it: prohori agents fix {f.id}")
            elif f.command:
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


ProjectOption = Annotated[
    list[str] | None,
    typer.Option("--project", "-p", help="Also check this project folder (repeatable)."),
]


def make_fixer() -> fixes.Fixer:
    """The fixer for this PC (replaced in tests)."""
    from prohori.endpoint.os.windows import WindowsOS

    registry = _user_registry()
    env_changed = _broadcast_environment if registry is not None else _no_broadcast
    return fixes.Fixer(
        WindowsOS(runner=_no_runner, processes=object(), registry=_NoRegistry(), lock=_no_lock),
        root=fixes.default_root(),
        python=sys.executable,
        hook_settings=guard_cli.hook_settings(sys.executable),
        registry=registry,
        credential_store=KeyringCredentials(),
        env_changed=env_changed,
    )


def _user_registry() -> Registry | None:
    """The real registry on Windows; ``None`` elsewhere (no environment fixes there)."""
    from prohori.endpoint.guard.registry import WinRegistry

    try:
        return WinRegistry()
    except ImportError:  # no winreg: not Windows
        return None


def _no_runner(args: list[str], *, env: Mapping[str, str] | None = None) -> Completed:
    msg = f"agents fix runs no programs ({args[:1]}, {bool(env)})"
    raise RuntimeError(msg)


def _no_lock() -> None:
    return None


class _NoRegistry:
    """The fixes change the registry through :class:`~prohori.endpoint.guard.registry.Registry`
    (typed values), never through the response engine's string-only one."""

    def _refuse(self) -> None:
        msg = "agents fix does not use this registry"
        raise RuntimeError(msg)

    def read(self, path: str) -> str | None:
        self._refuse()
        return path

    def write(self, path: str, data: str) -> None:
        self._refuse()

    def delete(self, path: str) -> None:
        self._refuse()

    def values(self, key: str) -> list[tuple[str, str]]:
        self._refuse()
        return [(key, key)]


def _no_broadcast() -> None:
    return None


def _broadcast_environment() -> None:
    """Tell running programs that the environment changed (new ones read it anyway)."""
    try:
        import ctypes

        user32 = ctypes.WinDLL("user32", use_last_error=True)  # type: ignore[attr-defined,unused-ignore]
        result = ctypes.c_ulong()
        user32.SendMessageTimeoutW(
            0xFFFF, 0x001A, 0, "Environment", 0x0002, 5000, ctypes.byref(result)
        )
    except (AttributeError, OSError):
        return


def _list_fixes(fixer: fixes.Fixer, output: OutputFormat) -> None:
    found = fixer.fixes()
    if output is OutputFormat.JSON:
        typer.echo(json.dumps({"fixes": [f.as_dict() for f in found]}, indent=2))
        return
    if not found:
        typer.echo("Prohori has made no fixes to AI agent settings.")
        return
    for f in found:
        kind = f.action.removeprefix("agents.")
        typer.echo(f"  {f.id}  {kind:<9} {f.state.value:<8} {f.time[:19]}  {sanitize(f.target)}")
    typer.echo("Undo one with `prohori agents fix --undo ID`.")


@agents_app.command("fix")
def fix_command(
    finding_id: Annotated[
        str | None, typer.Argument(help="The finding to fix, as `prohori agents check` shows it.")
    ] = None,
    undo: Annotated[
        str | None, typer.Option("--undo", help="Take back the fix with this id (see --list).")
    ] = None,
    list_fixes: Annotated[
        bool, typer.Option("--list", help="List the fixes Prohori made and whether they hold.")
    ] = False,
    version: Annotated[
        str | None,
        typer.Option("--version", help="The exact version to pin a package at (fix pin)."),
    ] = None,
    project: ProjectOption = None,
    output: Annotated[
        OutputFormat, typer.Option("--format", "-f", help="Output format (for --list).")
    ] = OutputFormat.TABLE,
) -> None:
    """Fix one finding of `prohori agents check`, or undo a fix. The change is shown and you
    are asked at the terminal; it is recorded before it is made, so `--undo` can take it back.
    Fixes: add Prohori's hook to Claude Code, run MCP servers behind Prohori's proxy, pin an MCP
    package's version, make Ollama listen on this PC only, move an MCP server's key into Windows
    Credential Manager."""
    fixer = make_fixer()
    if list_fixes or (finding_id is None and undo is None):
        _list_fixes(fixer, output)
        return
    if undo is not None:
        record = fixer.journal().actions.get(undo)
        if record is not None:
            typer.echo(
                f"This takes back fix {undo} ({record.action.removeprefix('agents.')}) "
                f"to {sanitize(record.target)}."
            )
        if not guard_cli._confirm("Undo it?"):
            typer.echo("Nothing changed.")
            raise typer.Exit(ExitCode.GUARD_REFUSED)
        try:
            typer.echo(sanitize(fixer.undo(undo)))
        except fixes.FixError as error:
            typer.echo(f"error: {sanitize(str(error))}", err=True)
            raise typer.Exit(ExitCode.UNDO_FAILED) from None
        return
    places = inventory.Places.here(project or ())
    found = inventory.check(places)
    finding = next((f for f in found.findings if f.id == finding_id), None)
    if finding is None:
        typer.echo(
            f"error: no finding {finding_id!r} now; run `prohori agents check` for the ids",
            err=True,
        )
        raise typer.Exit(ExitCode.USAGE)
    try:
        plan = fixer.plan(finding, places, version)
    except fixes.FixError as error:
        typer.echo(f"error: {sanitize(str(error))}", err=True)
        raise typer.Exit(ExitCode.USAGE) from None
    typer.echo(f"{finding.title}")
    typer.echo(f"Prohori would change {sanitize(plan.target)}:")
    for line in plan.lines:
        typer.echo(f"  - {sanitize(line)}")
    typer.echo("The change is recorded first and can be undone.")
    if not guard_cli._confirm("Make this change?"):
        typer.echo("Nothing changed.")
        raise typer.Exit(ExitCode.GUARD_REFUSED)
    try:
        action_id = fixer.apply(plan)
    except fixes.FixError as error:
        typer.echo(f"error: {sanitize(str(error))}", err=True)
        raise typer.Exit(ExitCode.SERVICE_FAILED) from None
    typer.echo(f"Done (fix {action_id}). To take it back: prohori agents fix --undo {action_id}")
    if plan.after:
        typer.echo(plan.after)
