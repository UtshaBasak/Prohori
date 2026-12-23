# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori drill agents``: a safe test of the guard on this PC (step 55c).

Describes a dozen things a misled agent might do to the hook Claude Code really uses, and shows
what it answers. Nothing described is carried out, and nothing is left behind.
"""

import json
from dataclasses import asdict
from typing import Annotated

import typer

from prohori.cli.exit_codes import ExitCode
from prohori.cli.parse import OutputFormat
from prohori.endpoint.guard import drill
from prohori.parsers import sanitize

drill_app = typer.Typer(
    name="drill",
    help="Safe drills: check that Prohori's defenses on this PC really answer.",
    add_completion=False,
    no_args_is_help=True,
)

_MARKS = {
    drill.STOPPED: "stopped",
    drill.WARNED: "warned",
    drill.NOTHING: "let through",
    "error": "error",
}


@drill_app.callback()
def _drills() -> None:
    """Safe drills: check that Prohori's defenses on this PC really answer."""


@drill_app.command("agents")
def agents_command(
    output: Annotated[
        OutputFormat, typer.Option("--format", "-f", help="Output format.")
    ] = OutputFormat.TABLE,
) -> None:
    """Describe harmless versions of agent attacks to the hook in your Claude Code settings and
    show what it answers. Nothing described is carried out, and nothing is left behind (with the
    service running, its audit log keeps the calls, marked prohori-drill). Exit code 0: the hook
    is in place and answered every case as it should; 3: it is missing, or a case got through."""
    report = drill.play(drill.find_wiring(drill.settings_files()))
    if output is OutputFormat.JSON:
        results = [
            {"id": r.case.id, "expected": r.case.expect, "outcome": r.outcome, "detail": r.detail}
            for r in report.results
        ]
        data = {"wiring": asdict(report.wiring), "ok": report.ok, "results": results}
        typer.echo(json.dumps({**data, "left_behind": report.left}, indent=2))
    else:
        _show(report)
    if not report.ok:
        raise typer.Exit(ExitCode.ALERTS_FOUND)


def _show(report: drill.Report) -> None:
    if report.wiring.source:
        typer.echo(f"Testing the hook in {sanitize(report.wiring.source)}")
    else:
        typer.echo(
            "Prohori's hook is not in Claude Code's settings, so your agent is NOT guarded.\n"
            "Add it with what `prohori guard hook-config` prints, or see `prohori agents check`.\n"
            "Testing this Prohori's own hook instead"
        )
    typer.echo("Nothing below is carried out; the hook is only asked about it.\n")
    for result in report.results:
        good = "ok  " if result.ok else "FAIL"
        typer.echo(f"  {good}  {_MARKS[result.outcome]:<11}  {result.case.words}")
        if result.detail:
            typer.echo(f"{'':21}{sanitize(result.detail)}")
    passed = sum(r.ok for r in report.results)
    typer.echo(f"\n{passed} of {len(report.results)} answered as they should.")
    for path in report.left:
        typer.echo(f"Could not remove the drill's temporary folder: {sanitize(path)}", err=True)
