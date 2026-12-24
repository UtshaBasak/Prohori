# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori downloads``: where a program came from, and the ones the service noticed (step 59c)."""

import json
import sys
from pathlib import Path
from typing import Annotated, Any

import typer

from prohori.cli import service as service_cli
from prohori.cli.exit_codes import ExitCode
from prohori.cli.parse import OutputFormat
from prohori.endpoint.os import provenance
from prohori.endpoint.os.provenance import Signature
from prohori.parsers import sanitize

downloads_app = typer.Typer(
    name="downloads",
    help="Downloaded programs: where they came from, and whether they are signed.",
    add_completion=False,
    no_args_is_help=True,
)
FormatOption = Annotated[OutputFormat, typer.Option("--format", "-f", help="Output format.")]
SIGNATURE_WORDS = {
    Signature.VALID: "signed, and Windows trusts the signature",
    Signature.NONE: "not signed",
    Signature.BROKEN: "signed, but the signature does not fit the file or has expired",
    Signature.UNTRUSTED: "signed, but this Windows does not know who vouches for the signer",
    Signature.UNKNOWN: "the signature could not be checked",
}
STATE_WORDS = {
    "held": "held",
    "asked": "waits for your answer",
    "allowed": "you let it run",
    "seen": "alerted, ran on",
    "missed": "started, could not be held",
    "released": "you let it run once",
}


@downloads_app.command("check")
def check_command(
    files: Annotated[list[Path], typer.Argument(metavar="FILE...", help="Programs to look at.")],
    output: FormatOption = OutputFormat.TABLE,
) -> None:
    """Where did this file come from, and is it signed? Reads the file; does not run it, and asks no
    server. Exit code 3 for a downloaded file without a signature Windows trusts."""
    rows: list[dict[str, Any]] = []
    for file in files:
        if not file.is_file():
            typer.echo(f"error: {sanitize(str(file))} is not a file", err=True)
            raise typer.Exit(ExitCode.USAGE)
        path = str(file.resolve())
        mark = provenance.read_mark(path)
        rows.append(
            {
                "file": str(file),
                "downloaded": bool(mark and mark.downloaded),
                "from": mark.address if mark else "",
                "signature": provenance.check_signature(path).value,
                "sha256": provenance.sha256_of(path),
            }
        )
    if output is OutputFormat.JSON:
        typer.echo(json.dumps({"files": rows}, indent=2))
    else:
        if sys.platform != "win32":
            typer.echo("note: marks and signatures can be read on Windows only", err=True)
        for row in rows:
            typer.echo(sanitize(row["file"]))
            source = f" from {row['from']}" if row["from"] else ""
            words = f"downloaded{source}" if row["downloaded"] else "not marked as downloaded"
            typer.echo(sanitize(f"  {words}"))
            typer.echo(f"  {SIGNATURE_WORDS[Signature(row['signature'])]}")
            typer.echo(f"  SHA-256 {row['sha256']}")
    if any(r["downloaded"] and r["signature"] != Signature.VALID.value for r in rows):
        raise typer.Exit(ExitCode.ALERTS_FOUND)


@downloads_app.command("list")
def list_command(output: FormatOption = OutputFormat.TABLE) -> None:
    """The downloaded programs without a trusted signature that were started while the Prohori
    service ran, the newest first, and how to let a held one run."""
    client = service_cli.connect_service()
    answer = client.send("downloads") if client is not None else None
    if answer is None or not answer.ok:
        reason = answer.message if answer is not None else service_cli.NOT_RUNNING
        typer.echo(f"error: {reason}", err=True)
        raise typer.Exit(ExitCode.SERVICE_DOWN)
    if output is OutputFormat.JSON:
        typer.echo(json.dumps(answer.result, indent=2))
        return
    programs = answer.result.get("programs") or []
    for program in programs:
        host = f" from {program['host']}" if program.get("host") else ""
        state = STATE_WORDS.get(str(program.get("state")), str(program.get("state")))
        typer.echo(sanitize(f"  {state}: {program.get('path')}{host}"))
        if program.get("action"):
            typer.echo(sanitize(f"      let it run: prohori respond undo {program['action']}"))
    if not programs:
        typer.echo("No downloaded program without a trusted signature was started.")
