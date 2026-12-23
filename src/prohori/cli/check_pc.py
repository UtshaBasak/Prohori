# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori check-pc``: has my PC been hacked? Looks back over Windows' own logs (step 60a)."""

import json
import os
from datetime import UTC, datetime
from typing import Annotated, Any

import typer

from prohori.cli.exit_codes import ExitCode
from prohori.cli.parse import OutputFormat
from prohori.endpoint.lookback.logs import Coverage, Finding, History, Report, Verdict, look_back
from prohori.endpoint.sensors.hub import ChannelState
from prohori.parsers import sanitize

ANSWERS = {
    Verdict.SIGNS: "There are signs of an attack.",
    Verdict.LOOK: "Nothing certain, but there are things worth a look.",
    Verdict.NOTHING: "Nothing suspicious was found in what Windows recorded.",
}
HEADINGS = {Verdict.SIGNS: "Signs of an attack", Verdict.LOOK: "Worth a look"}
_STATES = {
    ChannelState.DENIED: "not read: needs administrator rights",
    ChannelState.MISSING: "not on this PC",
    ChannelState.DISABLED: "turned off in Windows",
}


def open_history() -> History:
    """The logs of this PC."""
    if os.name != "nt":
        typer.echo("error: this looks at Windows' own logs, so it runs on Windows only", err=True)
        raise typer.Exit(ExitCode.USAGE)
    from prohori.endpoint.sensors import winevent

    history: History = winevent.WinHistory()  # type: ignore[attr-defined,unused-ignore]
    return history


def check_pc_command(
    days: Annotated[
        int, typer.Option("--days", min=1, max=365, help="How many days to look back.")
    ] = 30,
    output: Annotated[
        OutputFormat, typer.Option("--format", "-f", help="Output format.")
    ] = OutputFormat.TABLE,
) -> None:
    """Has my PC been hacked? Looks back over what Windows itself recorded and says in plain words
    what is suspicious and what to do. Only reads; nothing leaves the PC. Run it in an
    administrator prompt to include the security log. Exit code 3 when something was found."""
    from prohori.endpoint.scenario import builtin

    history = open_history()
    typer.echo("Reading Windows' logs; this can take a minute ...", err=True)
    report = look_back(history, builtin(), datetime.now(UTC), days)
    if output is OutputFormat.JSON:
        typer.echo(json.dumps(_as_dict(report), indent=2))
    else:
        _show(report, days)
    if report.verdict is not Verdict.NOTHING:
        raise typer.Exit(ExitCode.ALERTS_FOUND)


def _day(moment: datetime) -> str:
    local = moment.astimezone()
    return f"{local.day} {local:%B %Y}"


def _show(report: Report, days: int) -> None:
    typer.echo(ANSWERS[report.verdict])
    for verdict, heading in HEADINGS.items():
        found = [f for f in report.findings if f.verdict is verdict]
        if found:
            typer.echo(f"\n{heading}")
        for finding in found:
            _show_finding(finding)
    typer.echo(f"\nHow far back this looks ({days} days were asked for)")
    for coverage in report.coverage:
        typer.echo(sanitize(f"  {_covered(coverage, report)}"))
    denied = any(c.state is ChannelState.DENIED for c in report.coverage)
    if denied:
        typer.echo("\nTo include the security log, run this in an administrator prompt.")
    typer.echo(
        "\nThis cannot prove that a PC is clean: attackers can empty logs, and Windows does not "
        "record everything."
    )


def _show_finding(finding: Finding) -> None:
    times = "once" if finding.count == 1 else f"{finding.count} times"
    first, last = _day(finding.first), _day(finding.last)
    when = f"on {last}" if first == last else f"between {first} and {last}"
    typer.echo(f"  - {finding.what} ({times}, {when})")
    for example in finding.examples:
        typer.echo(sanitize(f"      {example}"))
    typer.echo(f"      {finding.advice}")


def _covered(coverage: Coverage, report: Report) -> str:
    name = coverage.log.removeprefix("Microsoft-Windows-").removesuffix("/Operational")
    if coverage.state is not ChannelState.READING:
        return f"{name}: {_STATES.get(coverage.state, coverage.note or 'could not be read')}"
    if coverage.oldest is None:
        return f"{name}: empty"
    start = max(coverage.oldest, report.since)
    if coverage.cut_at is not None:
        start = max(start, coverage.cut_at)
    text = f"{name}: back to {_day(start)}"
    if coverage.cut_at is not None:
        return f"{text} (more records than can be read)"
    return text if start == report.since else f"{text} (Windows kept no older records)"


def _as_dict(report: Report) -> dict[str, Any]:
    def text(moment: datetime | None) -> str | None:
        return moment.isoformat() if moment else None

    return {
        "verdict": report.verdict.value,
        "since": text(report.since),
        "until": text(report.until),
        "findings": [
            {
                "verdict": f.verdict.value,
                "kind": f.kind,
                "what": f.what,
                "advice": f.advice,
                "count": f.count,
                "first": text(f.first),
                "last": text(f.last),
                "examples": list(f.examples),
            }
            for f in report.findings
        ],
        "logs": [
            {
                "log": c.log,
                "state": c.state.value,
                "oldest": text(c.oldest),
                "records": c.records,
                "cut_at": text(c.cut_at),
                "note": c.note,
            }
            for c in report.coverage
        ],
    }
