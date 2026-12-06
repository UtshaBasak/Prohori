# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori checkup``: which Windows protections are on, what each means, and what to do.

It only reads. Run from an ordinary prompt, a few checks need an administrator prompt to read
(the TPM's state, the audit policy, optional features), and say so; nothing is guessed.
"""

import json
import sys
from collections import Counter
from datetime import UTC, datetime
from typing import Annotated

import typer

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
                    "results": [r.as_dict() for r in results],
                },
                indent=2,
            )
        )
        return
    _echo_table(facts, results, details=details or bool(check))
