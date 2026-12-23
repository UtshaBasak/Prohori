# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori url``: is this link (step 59a), or this message (step 59b), what it seems?"""

import json
import sys
from dataclasses import asdict
from pathlib import Path
from typing import Annotated

import typer

from prohori.cli import intel as intel_cli
from prohori.cli.exit_codes import ExitCode
from prohori.cli.parse import OutputFormat
from prohori.endpoint.content import links, messages
from prohori.intel.formats import ListType
from prohori.parsers import sanitize
from prohori.supply.findings import Level

url_app = typer.Typer(
    name="url",
    help="Check a link or a message before you trust it.",
    add_completion=False,
    no_args_is_help=True,
)
#: At most this much of a message is read.
MAX_MESSAGE = 32 * 1024 * 1024
NO_LIST = (
    "no list of phishing sites is on this PC; `prohori intel update phishing-database` gets one"
)


@url_app.callback()
def _url() -> None:
    """Check a link or a message before you trust it."""


@url_app.command("check")
def check_command(
    addresses: Annotated[
        list[str], typer.Argument(metavar="URL...", help="Links, in quotes when they hold a &.")
    ],
    directory: intel_cli.DirOption = None,
    output: intel_cli.FormatOption = OutputFormat.TABLE,
    env_file: intel_cli.EnvFileOption = Path(".env"),
) -> None:
    """Is this link what it seems? Says which site it really goes to and what is odd about it:
    names that imitate a well-known site, addresses that hide their goal, files that are programs.
    Works offline: the link is not opened, and nobody is told about it. Exit code 3 when something
    needs a closer look."""
    store = intel_cli._store(directory, env_file)
    reports: list[tuple[str, links.Report | None, str]] = []
    for address in addresses:
        try:
            reports.append((address, links.check(address, store), ""))
        except links.LinkError as error:
            reports.append((address, None, str(error)))
    note = "" if store.has(ListType.DOMAIN) or store.has(ListType.URL) else NO_LIST
    if output is OutputFormat.JSON:
        rows = [
            {
                "url": address,
                "host": report.host if report else "",
                "site": report.site if report else "",
                "findings": [asdict(f) for f in report.findings] if report else [],
                "error": problem,
            }
            for address, report, problem in reports
        ]
        typer.echo(json.dumps({"links": rows, "note": note}, indent=2))
    else:
        for address, report, problem in reports:
            _show(address, report, problem)
        if note:
            typer.echo(f"note: {note}", err=True)
    if any(problem for _a, _r, problem in reports):
        raise typer.Exit(ExitCode.USAGE)
    if any(report.serious for _a, report, _e in reports if report):
        raise typer.Exit(ExitCode.ALERTS_FOUND)


def _show(address: str, report: links.Report | None, error: str) -> None:
    shown = sanitize(address)
    typer.echo(shown if len(shown) <= 120 else f"{shown[:117]}...")
    if report is None:
        typer.echo(f"  cannot be read: {sanitize(error)}")
        return
    if report.host:
        notes = [report.ascii_host] if report.ascii_host != report.host else []
        notes += [f"of {report.site}"] if report.site != report.host else []
        more = f" ({', '.join(notes)})" if notes else ""
        typer.echo(sanitize(f"  goes to {report.host}{more}"))
    for finding in sorted(report.findings, key=lambda f: list(Level).index(f.level)):
        typer.echo(f"  {finding.level.value:<6}  {sanitize(finding.reason)}")
    if not report.findings:
        typer.echo("  nothing odd found, which does not mean that it is safe")


@url_app.command("message")
def message_command(
    files: Annotated[
        list[str],
        typer.Argument(metavar="FILE...", help="A saved e-mail (.eml), page or text; - for input."),
    ],
    directory: intel_cli.DirOption = None,
    output: intel_cli.FormatOption = OutputFormat.TABLE,
    env_file: intel_cli.EnvFileOption = Path(".env"),
) -> None:
    """Is this message what it seems? Looks at who sent it, every link, the attachments' names and
    the words that press you. Works offline and opens nothing. Exit code 3 when something needs a
    closer look."""
    store = intel_cli._store(directory, env_file)
    reports = {name: messages.check(_read(name), store) for name in files}
    if output is OutputFormat.JSON:
        rows = [
            {
                "file": name,
                "links": report.count,
                "findings": [asdict(f) for f in report.findings],
                "odd_links": [
                    {"url": a, "host": r.host, "findings": [asdict(f) for f in r.findings]}
                    for a, r in report.links
                ],
            }
            for name, report in reports.items()
        ]
        typer.echo(json.dumps({"messages": rows}, indent=2))
    else:
        for name, report in reports.items():
            _show_message(name, report)
    if any(report.serious for report in reports.values()):
        raise typer.Exit(ExitCode.ALERTS_FOUND)


def _read(name: str) -> bytes:
    if name == "-":
        return sys.stdin.buffer.read(MAX_MESSAGE)
    path = Path(name)
    if not path.is_file():
        typer.echo(f"error: {sanitize(name)} is not a file", err=True)
        raise typer.Exit(ExitCode.USAGE)
    with path.open("rb") as handle:
        return handle.read(MAX_MESSAGE)


def _show_message(name: str, report: messages.MessageReport) -> None:
    typer.echo(f"{sanitize(name)}: {report.count} link{'s' * (report.count != 1)}")
    for finding in sorted(report.findings, key=lambda f: list(Level).index(f.level)):
        typer.echo(f"  {finding.level.value:<6}  {sanitize(finding.reason)}")
    for address, judged in report.links:
        if judged.serious:
            typer.echo("")
            _show(address, judged, "")
    quiet = sum(not judged.serious for _a, judged in report.links)
    if quiet:
        typer.echo(f"  info    {quiet} link{'s' * (quiet != 1)} with a small remark (-f json)")
    if not report.findings and not report.links:
        typer.echo("  nothing odd found, which does not mean that it is safe")
