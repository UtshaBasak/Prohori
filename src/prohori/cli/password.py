# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori password``: is a password known from a leak (step 88b)? It is never shown or sent."""

import json
import sys
from collections import Counter
from pathlib import Path
from typing import Annotated, Any

import typer

from prohori.cli.exit_codes import ExitCode
from prohori.cli.parse import OutputFormat
from prohori.cli.terminal import asks_somebody
from prohori.endpoint import leaks
from prohori.parsers import sanitize

password_app = typer.Typer(
    name="password",
    help="Is a password weak, or known from a leak?",
    add_completion=False,
    no_args_is_help=True,
)
MAX_FILE = 20 * 1024 * 1024
WHAT_IS_SENT = (
    "Not compared with known leaks. With --online the first 5 of the 40 characters of its "
    "fingerprint go to\napi.pwnedpasswords.com, which fit several hundred known passwords; the "
    "password itself never leaves this PC."
)


@password_app.callback()
def _password() -> None:
    """Is a password weak, or known from a leak?"""


def _ask(start: str) -> str:
    """One question to the service: five characters. Replaced in tests."""
    import httpx

    from prohori import __version__
    from prohori.intel.update import fetch

    headers = {"User-Agent": f"prohori/{__version__}", **leaks.HEADERS}
    with httpx.Client(timeout=20, headers=headers) as client:
        return fetch(client, leaks.SERVICE + start, leaks.MAX_ANSWER).decode("ascii", "replace")


@password_app.command("check")
def check_command(
    listed: Annotated[
        Path | None,
        typer.Option("--list", help="A password list your browser wrote out (.csv)."),
    ] = None,
    online: Annotated[
        bool,
        typer.Option("--online", help="Compare with known leaks; sends 5 characters of a hash."),
    ] = False,
    output: Annotated[
        OutputFormat, typer.Option("--format", "-f", help="Output format.")
    ] = OutputFormat.TABLE,
) -> None:
    """Is this password weak, or known from a leak? Asks for it without showing it; it is never
    written down, shown or sent. With --list a whole list from your browser is checked: then
    delete that file. Exit code 3 when one is weak or known."""
    entries = _entries(listed) if listed is not None else [leaks.Entry("", _typed())]
    seen = _seen([e.value for e in entries]) if online else {}
    uses = Counter(e.value for e in entries)
    rows = []
    for entry in entries:
        weak = leaks.weaknesses(entry.value)
        if uses[entry.value] > 1:
            weak.append(f"it is used {uses[entry.value]} times in this list")
        rows.append({"site": entry.site, "weak": weak, "seen": seen.get(entry.value)})
    bad = [r for r in rows if r["weak"] or r["seen"]]
    if output is OutputFormat.JSON:
        data = {"checked": len(rows), "online": online, "found": bad}
        typer.echo(json.dumps(data, indent=2))
    elif listed is None:
        _show_one(rows[0], online=online)
    else:
        _show_list(bad, len(rows), online=online)
    if bad:
        raise typer.Exit(ExitCode.ALERTS_FOUND)


def _typed() -> str:
    if asks_somebody():
        return str(typer.prompt("Password (it is not shown)", hide_input=True, err=True))
    typed = sys.stdin.readline().rstrip("\r\n")  # from another program
    if not typed:
        typer.echo("error: there is no terminal to ask for the password at", err=True)
        raise typer.Exit(ExitCode.USAGE)
    return typed


def _entries(path: Path) -> list[leaks.Entry]:
    try:
        with path.open("rb") as file:
            text = file.read(MAX_FILE).decode("utf-8", "replace")
        entries = leaks.read_list(text)
    except (OSError, ValueError) as error:
        typer.echo(f"error: {sanitize(str(path))}: {sanitize(str(error))}", err=True)
        raise typer.Exit(ExitCode.USAGE) from None
    if not entries:
        typer.echo(f"error: {sanitize(str(path))} holds no password", err=True)
        raise typer.Exit(ExitCode.USAGE)
    return entries


def _seen(values: list[str]) -> dict[str, int]:
    from prohori.intel.update import DownloadError

    try:
        return leaks.times_seen(values, _ask)
    except (DownloadError, OSError) as error:
        typer.echo(f"error: the service cannot be asked: {sanitize(str(error))}", err=True)
        raise typer.Exit(ExitCode.USAGE) from None


def _words(row: dict[str, Any]) -> list[str]:
    seen = [f"known from leaks: seen {row['seen']:,} times"] if row["seen"] else []
    return [*seen, *row["weak"]]


def _show_one(row: dict[str, Any], *, online: bool) -> None:
    for words in _words(row):
        typer.echo(f"  {words}")
    if row["seen"]:
        typer.echo(
            "\nDo not use it anywhere any more. Change it wherever you do, first for your mail and "
            "bank,\nand use another one for each site; a password program remembers them."
        )
    elif online:
        typer.echo("  not found in known leaks, which does not mean that nobody has it")
    else:
        if not row["weak"]:
            typer.echo("  nothing weak about it was seen")
        typer.echo(f"\n{WHAT_IS_SENT}")


def _show_list(bad: list[dict[str, Any]], count: int, *, online: bool) -> None:
    ordered = sorted(bad, key=lambda r: (-(r["seen"] or 0), str(r["site"])))
    for row in ordered:
        typer.echo(sanitize(f"{row['site']}: {'; '.join(_words(row))}"))
    typer.echo(f"{count} passwords, {len(bad)} of them weak or known")
    if not online:
        typer.echo(f"\n{WHAT_IS_SENT}")
    typer.echo("\nDelete the list now, also from the recycle bin: it holds every password openly.")
