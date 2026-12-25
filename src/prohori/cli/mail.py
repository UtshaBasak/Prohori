# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori mail``: is this mail what it seems (step 87b)? Opens and sends nothing."""

import json
import sys
from dataclasses import asdict
from pathlib import Path
from typing import Annotated, Any

import typer

from prohori.cli import intel as intel_cli
from prohori.cli.exit_codes import ExitCode
from prohori.cli.parse import OutputFormat
from prohori.endpoint.content import mails
from prohori.endpoint.content.mails import MailError, MailReport
from prohori.parsers import sanitize
from prohori.supply.findings import Finding, Level

mail_app = typer.Typer(
    name="mail",
    help="Is this mail what it seems? Its sender, links, attachments and words.",
    add_completion=False,
    no_args_is_help=True,
)
MAX_MAIL = 64 * 1024 * 1024
WORDS = {"pass": "confirmed", "none": "not stated", "fail": "WRONG", "softfail": "doubtful"}


@mail_app.callback()
def _mail() -> None:
    """Is this mail what it seems? Its sender, links, attachments and words."""


@mail_app.command("check")
def check_command(
    paths: Annotated[
        list[str], typer.Argument(metavar="FILE...", help="Saved mails (.eml); - for input.")
    ],
    directory: intel_cli.DirOption = None,
    output: intel_cli.FormatOption = OutputFormat.TABLE,
    env_file: intel_cli.EnvFileOption = Path(".env"),
) -> None:
    """Is this mail what it seems? Says which server it really came from and what your mail service
    noted about the sender, where the links go, what the attachments are, and which words press
    you. To save a mail: Gmail > Download message, Outlook > Save as, Thunderbird > Save as.
    Works offline; nothing is opened or saved. Exit code 3 when something needs a closer look."""
    store = intel_cli._store(directory, env_file)
    reports: dict[str, MailReport] = {}
    for name in paths:
        try:
            reports[name] = mails.check(_read(name), store)
        except (OSError, MailError) as error:
            typer.echo(f"error: {sanitize(name)}: {sanitize(str(error))}", err=True)
            raise typer.Exit(ExitCode.USAGE) from None
    if output is OutputFormat.JSON:
        typer.echo(json.dumps({"mails": [_row(n, r) for n, r in reports.items()]}, indent=2))
    else:
        for name, report in reports.items():
            _show(name, report)
    if any(report.serious for report in reports.values()):
        raise typer.Exit(ExitCode.ALERTS_FOUND)


def _read(name: str) -> bytes:
    if name == "-":
        return sys.stdin.buffer.read(MAX_MAIL)
    path = Path(name)
    if not path.is_file():
        msg = "is not a file"
        raise MailError(msg)
    with path.open("rb") as handle:
        return handle.read(MAX_MAIL)


def _row(name: str, report: MailReport) -> dict[str, Any]:
    return {
        "file": name,
        "serious": report.serious,
        "from": {"shown": report.shown, "address": report.address},
        "subject": report.subject,
        "came_from": {"server": report.came_from, "address": report.came_address},
        "noted": report.noted,
        "findings": [asdict(f) for f in (*report.findings, *report.message.findings)],
        "links": report.message.count,
        "odd_links": [
            {"url": address, "host": judged.host, "findings": [asdict(f) for f in judged.findings]}
            for address, judged in report.message.links
        ],
        "attachments": [asdict(a) for a in report.attachments],
    }


def _show(name: str, report: MailReport) -> None:
    typer.echo(sanitize(name))
    typer.echo(f"  shown as   {sanitize(report.shown) or '(no name)'}")
    typer.echo(f"  address    {sanitize(report.address) or '(none)'}")
    if report.came_address:
        typer.echo(f"  came from  {sanitize(report.came_from)} [{report.came_address}]")
    kinds = [k for k in ("spf", "dkim", "dmarc") if k in report.noted]
    if kinds:
        noted = ", ".join(f"{k} {WORDS.get(report.noted[k], report.noted[k])}" for k in kinds)
        typer.echo(f"  noted      {sanitize(noted)}")
    typer.echo("")
    found = [*report.findings, *report.message.findings]
    _tell(found, "  ")
    for address, judged in report.message.links:
        serious = [f for f in judged.findings if f.serious]
        if serious:
            typer.echo(f"  link {sanitize(address[:150])}")
            _tell(serious, "    ")
    for attachment in report.attachments:
        typer.echo(f"  attachment {sanitize(attachment.name)} ({attachment.size:,} bytes)")
        _tell(attachment.findings, "    ", subject=True)
    if not report.serious:
        typer.echo("  nothing odd found, which does not mean that it is honest")


def _tell(findings: Any, indent: str, *, subject: bool = False) -> None:  # noqa: ANN401
    ordered: list[Finding] = sorted(findings, key=lambda f: list(Level).index(f.level))
    for finding in ordered:
        where = f"{finding.subject}: " if subject and finding.subject else ""
        typer.echo(f"{indent}{finding.level.value:<6}  {sanitize(where + finding.reason)}")
