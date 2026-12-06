# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori checkup``: which Windows protections are on, what each means, and what to do.

``prohori checkup`` only reads. Run from an ordinary prompt, a few checks need an administrator
prompt to read (the TPM's state, the audit policy, optional features), and say so; nothing is
guessed.

``prohori checkup fix ID`` (step 47b) makes one fix through the running service, behind the
administrator prompt, after saying what it changes and asking; ``--undo ID`` puts back what
Prohori recorded before; ``--list`` shows the fixes and those in effect.
"""

import json
import os
import sys
from collections import Counter
from datetime import UTC, datetime
from typing import Annotated

import typer

from prohori.cli import service as service_cli
from prohori.cli.exit_codes import ExitCode
from prohori.cli.parse import OutputFormat
from prohori.endpoint.checkup import (
    CHECK_IDS,
    STATUS_LABELS,
    Area,
    Facts,
    Result,
    Status,
    attention_order,
    run_checks,
)
from prohori.endpoint.checkup.fixes import FIX_IDS, FIXES, Fix
from prohori.endpoint.service import Client, admin
from prohori.parsers import sanitize

checkup_app = typer.Typer(
    name="checkup",
    help="Check which Windows protections are on, and what to do about those that are not.",
    add_completion=False,
)

_STATUS_WIDTH = max(len(label) for label in STATUS_LABELS.values()) + 2


def collect_facts() -> Facts:
    """Read this PC's security settings (read-only). Replaced in tests."""
    if sys.platform == "win32":
        from prohori.endpoint.checkup import windows

        return windows.collect()
    else:
        typer.echo(
            "error: the security checkup reads Windows settings; it runs on Windows only", err=True
        )
        raise typer.Exit(ExitCode.USAGE)


def summary(results: list[Result]) -> dict[str, int]:
    counts = Counter(r.status.value for r in results)
    return {status.value: counts.get(status.value, 0) for status in Status}


def _summary_line(results: list[Result]) -> str:
    counts = summary(results)
    parts = [f"{counts[s.value]} {STATUS_LABELS[s].lower()}" for s in Status if counts[s.value]]
    return "Summary: " + ", ".join(parts) + "."


def _echo_table(facts: Facts, results: list[Result], *, details: bool) -> None:
    typer.echo(f"Security checkup: {sanitize(facts.windows.describe())}")
    admin_needed = sum(r.status is Status.NEEDS_ADMIN for r in results)
    if admin_needed:
        typer.echo(
            f"Not run as administrator: {admin_needed} check(s) need an administrator prompt "
            "to read."
        )
    title_width = max(len(r.title) for r in results) + 2
    for area in Area:
        rows = [r for r in results if r.area is area]
        if not rows:
            continue
        typer.echo(f"\n{area.value}")
        for r in rows:
            label = STATUS_LABELS[r.status].ljust(_STATUS_WIDTH)
            typer.echo(f"  {label}{r.title.ljust(title_width)}{sanitize(r.state)}")
            if details:
                typer.echo(f"  {'':{_STATUS_WIDTH}}Why: {r.why}")
    flagged = attention_order(results)
    if flagged:
        typer.echo("\nWhat needs attention (most important first)")
        for number, r in enumerate(flagged, 1):
            typer.echo(
                f"{number:>3}. {r.title}: {sanitize(r.state)} "
                f"({STATUS_LABELS[r.status].lower()}, {r.risk.value} risk)"
            )
            typer.echo(f"     Why it matters: {r.why}")
            typer.echo(f"     What to do: {r.advice}")
            if r.id in FIXES:
                typer.echo(f"     Prohori can do it: prohori checkup fix {r.id}")
    else:
        typer.echo("\nNothing needs attention.")
    typer.echo(f"\n{_summary_line(results)}")
    typer.echo("Prohori changed nothing; every check only reads.")


@checkup_app.callback(invoke_without_command=True)
def checkup_command(
    ctx: typer.Context,
    check: Annotated[
        list[str] | None,
        typer.Option("--check", "-c", help="Run only this check (repeatable); see --list."),
    ] = None,
    list_checks: Annotated[bool, typer.Option("--list", help="List the checks and exit.")] = False,
    details: Annotated[
        bool, typer.Option("--details", help="Say why each check matters, not only the flagged.")
    ] = False,
    output: Annotated[
        OutputFormat, typer.Option("--format", "-f", help="Output format.")
    ] = OutputFormat.TABLE,
) -> None:
    """Check which Windows protections are on: antivirus, firewall, device security, updates,
    remote access and logging. Read-only; nothing is changed."""
    if ctx.invoked_subcommand is not None:
        return
    if list_checks:
        for check_id in CHECK_IDS:
            typer.echo(check_id)
        return
    unknown = sorted(set(check or ()) - set(CHECK_IDS))
    if unknown:
        typer.echo(
            f"error: no check named {', '.join(unknown)}; see `prohori checkup --list`", err=True
        )
        raise typer.Exit(ExitCode.USAGE)
    facts = collect_facts()
    results = run_checks(facts, check or None)
    if output is OutputFormat.JSON:
        typer.echo(
            json.dumps(
                {
                    "checked_at": datetime.now(UTC).isoformat(),
                    "windows": {
                        "product": facts.windows.product,
                        "edition": facts.windows.edition,
                        "build": facts.windows.build,
                        "ubr": facts.windows.ubr,
                        "server": facts.windows.server,
                    },
                    "elevated": facts.elevated,
                    "summary": summary(results),
                    "results": [
                        {**r.as_dict(), "fix": r.id if r.id in FIXES else None} for r in results
                    ],
                },
                indent=2,
            )
        )
        return
    _echo_table(facts, results, details=details or bool(check))


def _remote_session() -> bool:
    """Whether this prompt runs in a Remote Desktop session."""
    return os.environ.get("SESSIONNAME", "").upper().startswith("RDP-")


def _describe(fix: Fix, *, undo: bool, err: bool) -> None:
    """What the fix changes (to standard error when the output is JSON)."""
    if undo:
        typer.echo(
            err=err,
            message=f"This undoes Prohori's fix {fix.id}: what was there before is put back.",
        )
    else:
        typer.echo(err=err, message=f"{fix.summary} It changes:")
        for setting in fix.settings:
            typer.echo(err=err, message=f"  - {setting.label}")
        if fix.warning:
            typer.echo(err=err, message=f"Note: {fix.warning}")
    if fix.restart:
        typer.echo(err=err, message="It takes effect after a restart.")
    again = f"prohori checkup fix {fix.id}" if undo else f"prohori checkup fix --undo {fix.id}"
    typer.echo(err=err, message="Windows will ask for administrator rights.")
    typer.echo(err=err, message=f"To {'make it again' if undo else 'undo it'}: `{again}`.")


def _list_fixes(client: Client | None, output: OutputFormat) -> None:
    in_effect: list[dict[str, object]] = []
    if client is not None:
        answer = client.send("checkup_fixes")
        if answer.ok:
            in_effect = list(answer.result.get("in_effect", []))
    active = {str(a.get("fix")) for a in in_effect}
    if output is OutputFormat.JSON:
        typer.echo(
            json.dumps(
                {"fixes": [f.as_dict() for f in FIXES.values()], "in_effect": in_effect}, indent=2
            )
        )
        return
    width = max(len(i) for i in FIX_IDS) + 2
    for fix in FIXES.values():
        mark = "in effect" if fix.id in active else ""
        restart = " (restart)" if fix.restart else ""
        typer.echo(f"  {fix.id.ljust(width)}{fix.summary}{restart}  {mark}".rstrip())
    if client is None:
        typer.echo("")
        typer.echo("The Prohori service is not running, so fixes in effect cannot be shown.")


def _last_job(client: Client, fix_id: str) -> dict[str, object] | None:
    answer = client.send("checkup_fixes")
    if not answer.ok:
        return None
    jobs = [j for j in answer.result.get("jobs", []) if j.get("fix") == fix_id]
    return jobs[-1] if jobs else None


@checkup_app.command("fix")
def fix_command(
    fix_id: Annotated[str | None, typer.Argument(help="The check to fix (see --list).")] = None,
    undo: Annotated[
        bool, typer.Option("--undo", help="Put back what Prohori changed for this check.")
    ] = False,
    list_fixes: Annotated[
        bool, typer.Option("--list", help="List the fixes and which are in effect.")
    ] = False,
    yes: service_cli.YesOption = False,
    allow_remote_session: Annotated[
        bool,
        typer.Option(
            "--allow-remote-session",
            help="Turn Remote Desktop off even from a Remote Desktop session (it ends it).",
        ),
    ] = False,
    output: Annotated[
        OutputFormat, typer.Option("--format", "-f", help="Output format.")
    ] = OutputFormat.TABLE,
) -> None:
    """Fix what the checkup found, or undo a fix. Each fix runs in the Prohori service behind
    the administrator prompt, records what it changes first, and can be undone."""
    if list_fixes or fix_id is None:
        _list_fixes(service_cli.connect_service(), output)
        return
    fix = FIXES.get(fix_id)
    if fix is None:
        typer.echo(
            f"error: Prohori has no fix for {fix_id!r}; see `prohori checkup fix --list`", err=True
        )
        raise typer.Exit(ExitCode.USAGE)
    if fix.id == "remote-desktop" and not undo and _remote_session() and not allow_remote_session:
        typer.echo(
            "error: this prompt runs in a Remote Desktop session, which turning Remote Desktop "
            "off would end; run it at the PC, or add --allow-remote-session",
            err=True,
        )
        raise typer.Exit(ExitCode.USAGE)
    client = service_cli.connect_service()
    if client is None:
        typer.echo(f"error: {service_cli.NOT_RUNNING} Fixes are made by the service.", err=True)
        raise typer.Exit(ExitCode.SERVICE_DOWN)
    _describe(fix, undo=undo, err=output is OutputFormat.JSON)
    if not yes and not typer.confirm("Go ahead?", default=False):
        typer.echo("Nothing changed.")
        raise typer.Exit(ExitCode.OK)
    executable = service_cli.installed_executable()
    code = service_cli.run_admin(
        executable, admin.admin_arguments("checkup-fix", fix=fix.id, undo=undo)
    )
    job = _last_job(client, fix.id)
    result = job.get("result") if isinstance(job, dict) else None
    if output is OutputFormat.JSON:
        typer.echo(json.dumps({"exit": code, "job": job}, indent=2))
    elif isinstance(result, dict):
        typer.echo(sanitize(str(result.get("detail", ""))))
    if code != admin.AdminExit.OK:
        typer.echo(f"error: {admin.message(code)}", err=True)
        raise typer.Exit(ExitCode.SERVICE_FAILED)
