# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori check-pc``: has my PC been hacked? Looks back over the system's own logs (step 60a; on
Linux step 91c)."""

import io
import json
import os
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated

import typer

from prohori.cli.exit_codes import ExitCode
from prohori.cli.parse import OutputFormat
from prohori.endpoint.lookback.logs import History, Report, Verdict, look_back
from prohori.endpoint.lookback.places import Places, judge
from prohori.endpoint.lookback.render import as_bundle, as_dict, as_page, as_text
from prohori.endpoint.lookback.words import Language
from prohori.endpoint.os.provenance import check_signature
from prohori.parsers import sanitize

LOOKED_AT = (
    "Run keys",
    "Startup folders",
    "Scheduled tasks",
    "Services",
    "Remote Desktop",
    "Hosts file",
    "Defender's exclusions",
)


def open_history() -> History:
    """The logs of this PC."""
    if os.name != "nt":
        typer.echo("error: this runs on Windows and Linux only", err=True)
        raise typer.Exit(ExitCode.USAGE)
    from prohori.endpoint.sensors import winevent

    history: History = winevent.WinHistory()  # type: ignore[attr-defined,unused-ignore]
    return history


def read_places() -> Places:
    """The places where attackers hide, on this PC."""
    if sys.platform == "win32":
        from prohori.endpoint.lookback import places_windows

        return places_windows.read()
    else:
        return Places()


def refuse_existing(*paths: Path | None) -> None:
    """A file that exists is never replaced; say so before the work starts."""
    for path in paths:
        if path is not None and path.exists():
            typer.echo(f"error: {sanitize(str(path))} exists; choose another name", err=True)
            raise typer.Exit(ExitCode.USAGE)


def on_linux() -> bool:
    """Replaced in tests."""
    return sys.platform == "linux"


def _read_linux(days: int) -> tuple[Report, Places]:
    from prohori.endpoint.lookback import linux
    from prohori.endpoint.scenario import builtin

    typer.echo("Reading this PC's logs; this can take a minute ...", err=True)
    report = linux.look_back(builtin(), datetime.now(UTC), days)
    places, tree = linux.read_places()
    report.findings += linux.judge(places, tree)
    report.places = linux.LOOKED_AT
    report.not_read = linux.not_read(places)
    report.sort()
    return report, places


def read_report(days: int) -> tuple[Report, Places]:
    """Look back over this PC's logs, and at the places where attackers hide."""
    from prohori.endpoint.scenario import builtin

    if on_linux():
        return _read_linux(days)
    history = open_history()
    typer.echo("Reading Windows' logs; this can take a minute ...", err=True)
    report = look_back(history, builtin(), datetime.now(UTC), days)
    places = read_places()
    report.findings += judge(places, check_signature)
    report.places = LOOKED_AT
    report.not_read = places.not_read
    report.sort()
    return report, places


def check_pc_command(
    days: Annotated[
        int, typer.Option("--days", min=1, max=365, help="How many days to look back.")
    ] = 30,
    output: Annotated[
        OutputFormat, typer.Option("--format", "-f", help="Output format.")
    ] = OutputFormat.TABLE,
    language: Annotated[
        Language, typer.Option("--language", "-l", help="en (English) or bn (Bangla).")
    ] = Language.EN,
    page: Annotated[
        Path | None, typer.Option("--output", "-o", help="Also save the answer as a page (HTML).")
    ] = None,
    bundle: Annotated[
        Path | None,
        typer.Option("--bundle", help="Save a ZIP file for somebody who helps you."),
    ] = None,
) -> None:
    """Has my PC been hacked? Looks back over what Windows or Linux itself recorded, and at the
    places where attackers hide, and says in plain words what is suspicious and what to do. Only
    reads; nothing leaves the PC. Run it in an administrator prompt (on Linux with sudo) to see
    everything. Exit code 3 when something was found."""
    refuse_existing(page, bundle)
    report, _places = read_report(days)
    if output is OutputFormat.JSON:
        typer.echo(json.dumps(as_dict(report), indent=2))
    else:
        if language is Language.BN and isinstance(sys.stdout, io.TextIOWrapper):
            # Into a file or another program, Windows would write an encoding without Bangla.
            sys.stdout.reconfigure(encoding="utf-8")
        typer.echo(as_text(report, days, language))
    if page is not None:
        save(page, as_page(report, days, language).encode())
    if bundle is not None:
        save(bundle, as_bundle(report, days))
    if report.verdict is not Verdict.NOTHING:
        raise typer.Exit(ExitCode.ALERTS_FOUND)


def save(path: Path, content: bytes) -> None:
    """Write a new file; one that exists is never replaced."""
    try:
        with path.open("xb") as file:
            file.write(content)
    except FileExistsError:
        typer.echo(f"error: {sanitize(str(path))} exists; choose another name", err=True)
        raise typer.Exit(ExitCode.USAGE) from None
    except OSError as error:
        typer.echo(f"error: {sanitize(str(path))} cannot be written ({error.strerror})", err=True)
        raise typer.Exit(ExitCode.USAGE) from None
    typer.echo(f"wrote {sanitize(str(path))}", err=True)
