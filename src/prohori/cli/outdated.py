# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori outdated``: programs with holes that attackers use now (step 88a)."""

import json
import os
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Any

import typer

from prohori.cli.exit_codes import ExitCode
from prohori.cli.parse import OutputFormat
from prohori.endpoint import holes, moving, programs
from prohori.endpoint.holes import Found, ListError
from prohori.parsers import sanitize

SHOWN = 3


def _place() -> Path:
    from prohori.enrich.config import EnrichSettings

    return EnrichSettings.load().cache_path.parent / "holes.json"


#: The database gives at most 2,000 holes at once, and answers a stranger five times in 30 s.
MAX_PAGES = 5


def _fetch(start: int = 0) -> bytes:
    """The holes from the ``start``-th on: the one address this command asks; replaced in tests."""
    import httpx

    from prohori import __version__
    from prohori.intel.update import fetch

    headers = {"User-Agent": f"prohori/{__version__}"}
    with httpx.Client(timeout=120, headers=headers) as client:
        address = f"{holes.SOURCE}&startIndex={start}" if start else holes.SOURCE
        return fetch(client, address, holes.MAX_ANSWER)


def _all_pages() -> dict[str, Any]:
    answer: dict[str, Any] = json.loads(_fetch())
    found, total = answer.get("vulnerabilities"), answer.get("totalResults")
    for _page in range(1, MAX_PAGES):
        if not isinstance(found, list) or not isinstance(total, int) or len(found) >= total:
            break
        more = json.loads(_fetch(len(found))).get("vulnerabilities")
        if not isinstance(more, list) or not more:
            break  # what is missing is told by the count
        found += more
    return answer


def _update(path: Path) -> None:
    from prohori.intel.update import DownloadError

    typer.echo("Fetching the list of holes in use (about 20 MB) ...", err=True)
    try:
        kept = holes.trim(_all_pages(), datetime.now(UTC))
        path.parent.mkdir(parents=True, exist_ok=True)
        handle, temporary = tempfile.mkstemp(dir=path.parent, prefix=".holes.")
        with os.fdopen(handle, "w", encoding="utf-8", newline="\n") as file:
            json.dump(kept, file)
        moving.replace(temporary, path)
    except (DownloadError, OSError, ValueError) as error:
        typer.echo(f"error: the list could not be fetched: {sanitize(str(error))}", err=True)
        raise typer.Exit(ExitCode.USAGE) from None
    typer.echo(
        f"{kept['all']:,} holes in use; {len(kept['holes']):,} entries are about programs that "
        "Prohori knows.",
        err=True,
    )


def outdated_command(
    update: Annotated[
        bool,
        typer.Option("--update", help="Fetch the list of holes in use first (about 20 MB)."),
    ] = False,
    output: Annotated[
        OutputFormat, typer.Option("--format", "-f", help="Output format.")
    ] = OutputFormat.TABLE,
) -> None:
    """Which installed programs have a hole that attackers use now, and how to update them. Also
    programs whose maker gives out no updates any more. Compares on this PC; no name of a program
    is sent. The list is only fetched with --update. Exit code 3 when something is found."""
    path = _place()
    if update:
        _update(path)
    try:
        stored = holes.load(path)
    except ListError as error:
        typer.echo(f"error: {error}: prohori outdated --update", err=True)
        raise typer.Exit(ExitCode.USAGE) from None
    installed = programs.read()
    if not installed:
        typer.echo("error: this looks at Windows' list of programs; there is none here", err=True)
        raise typer.Exit(ExitCode.USAGE)
    now = datetime.now(UTC)
    rows, when = stored if stored is not None else ([], None)
    found = holes.judge(installed, rows, now.date())
    known = sum(any(holes._is(k.pattern, p) for k in holes.KNOWN) for p in installed)
    if output is OutputFormat.JSON:
        data = {
            "list_of": when.isoformat() if when else None,
            "programs": len(installed),
            "compared": known if when else 0,
            "found": [_row(f) for f in found],
        }
        typer.echo(json.dumps(data, indent=2))
    else:
        _show(found, len(installed), known, when, now)
    if found:
        raise typer.Exit(ExitCode.ALERTS_FOUND)


def _row(found: Found) -> dict[str, Any]:
    return {
        "program": found.program.name,
        "version": found.program.version,
        "holes": [{"cve": h.cve, "title": h.title, "since": h.added} for h in found.holes],
        "update_to": found.update_to,
        "winget": found.winget,
        "ended": found.ended.since.isoformat() if found.ended else None,
        "instead": found.ended.instead if found.ended else "",
    }


def _show(found: list[Found], count: int, known: int, when: datetime | None, now: datetime) -> None:
    for one in found:
        typer.echo(sanitize(f"{one.program.name}  {one.program.version}"))
        if one.holes:
            many = len(one.holes)
            typer.echo(f"  attackers use {many} hole{'s' * (many != 1)} in this version:")
            for hole in one.holes[:SHOWN]:
                typer.echo(sanitize(f"    {hole.cve}  {hole.title}"))
            if many > SHOWN:
                typer.echo(f"    and {many - SHOWN} more")
            to = f" to {one.update_to} or newer" if one.update_to else ""
            typer.echo(sanitize(f"  update it{to}: in the program itself, or"))
            typer.echo(f"    winget upgrade --id {one.winget}" if one.winget else "    its page")
        if one.ended:
            typer.echo(f"  gets no updates since {one.ended.since}: {one.ended.instead}")
        typer.echo("")
    if not found:
        typer.echo("No program with a hole in use, and none without updates, was found.")
    if when is None:
        typer.echo(
            f"{count} programs. Holes were not compared: `prohori outdated --update` fetches the "
            "list first."
        )
        return
    age = (now - when).days
    typer.echo(f"{count} programs, {known} of them compared with the list of {when:%Y-%m-%d}.")
    if age > holes.STALE_DAYS:
        typer.echo(f"The list is {age} days old: `prohori outdated --update` gets a new one.")
    typer.echo("Windows itself is kept up to date by Windows Update: `prohori checkup`.")
