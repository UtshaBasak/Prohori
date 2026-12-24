# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori drill agents`` and ``prohori drill pc``: safe tests on this PC (steps 55c and 75a).

Describes a dozen things a misled agent might do to the hook Claude Code really uses, and shows
what it answers. Nothing described is carried out, and nothing is left behind. ``pc`` does harmless
things that look like steps of an attack and waits for the service's alerts.
"""

import json
from dataclasses import asdict
from typing import Annotated, Any

import typer

from prohori.cli import service as service_cli
from prohori.cli.exit_codes import ExitCode
from prohori.cli.parse import OutputFormat
from prohori.endpoint import pcdrill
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


@drill_app.command("pc")
def pc_command(
    output: Annotated[
        OutputFormat, typer.Option("--format", "-f", help="Output format.")
    ] = OutputFormat.TABLE,
) -> None:
    """Do three harmless things that look like steps of an attack, and show how soon the Prohori
    service alerts. No administrator, no network, none of your files; all of it is taken away again.
    On Windows your antivirus may react to the first two. Exit code 0: each was alerted in time;
    3: not."""
    client = service_cli.connect_service()
    if client is None:
        typer.echo(f"error: {service_cli.NOT_RUNNING}", err=True)
        raise typer.Exit(ExitCode.SERVICE_DOWN)

    def ask(cmd: str, **args: object) -> object:
        answer = client.send(cmd, **args)
        return answer.result if answer.ok else None

    if ask("alerts") is None:
        typer.echo("error: the service is older than this command; update it first", err=True)
        raise typer.Exit(ExitCode.SERVICE_DOWN)
    status = ask("status")
    level = _level(status if isinstance(status, dict) else {})
    if output is OutputFormat.TABLE:
        typer.echo(f"Under {level}:")
    results = []
    for one in pcdrill.drills():
        if output is OutputFormat.TABLE:
            typer.echo(f"  {one.words} ...")
        found = pcdrill.run(one, ask)
        results.append(found)
        if output is OutputFormat.TABLE:
            typer.echo(sanitize(f"      {_told(found)}"))
    good = sum(found.ok for found in results)
    if output is OutputFormat.JSON:
        rows = [
            {
                "id": found.drill.id,
                "rule": found.drill.rule,
                "ok": found.ok,
                "seconds": round(found.alerted, 2) if found.alerted is not None else None,
                "limit": found.drill.seconds,
                "actions": list(found.actions),
                "error": found.error,
            }
            for found in results
        ]
        typer.echo(
            json.dumps({"ok": good == len(results), "level": level, "results": rows}, indent=2)
        )
    else:
        typer.echo(f"\n{good} of {len(results)} were alerted in time.")
        if good < len(results):
            typer.echo("`prohori service status` shows which logs the service can read.")
    if good < len(results):
        raise typer.Exit(ExitCode.ALERTS_FOUND)


def _level(status: dict[str, Any]) -> str:
    """What the policy lets Prohori do: a drill under ``watch`` is alerted and not stopped."""
    if status.get("level"):
        return f"the level {sanitize(str(status['level']))}"
    return f"a policy of your own, mode {sanitize(str(status.get('mode', 'unknown')))}"


def _told(found: pcdrill.Result) -> str:
    if found.error:
        return f"FAIL  could not be played: {found.error}"
    if found.alerted is None:
        return f"FAIL  no alert of {found.drill.rule} within {found.drill.seconds:.0f} s"
    done = f"; Prohori: {', '.join(found.actions)}" if found.actions else ""
    return f"ok    {found.drill.rule} after {found.alerted:.1f} s{done}"
