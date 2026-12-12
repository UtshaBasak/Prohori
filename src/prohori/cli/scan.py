# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori scan FILE...``: signs of hidden instructions in a saved page or file (step 50a).

Reads each file as content from outside (a web page saved to disk, a downloaded document, a
tool's output): hidden HTML text addressed to an AI, instructions aimed at an agent, invisible
characters, encoded instructions and ``data:`` links carrying text. It shows what was found,
for you to judge: the signs are evidence, not proof. ``--trusted`` reads it as one of the
agent's own instruction files instead (fewer checks). Exit code 3 when there are signs.
"""

import json
import sys
from pathlib import Path
from typing import Annotated

import typer

from prohori.cli.exit_codes import ExitCode
from prohori.cli.parse import OutputFormat
from prohori.endpoint.content.injection import KIND_WORDS, MAX_TEXT, TAIL, Sign, scan
from prohori.parsers import sanitize

#: A file is read up to this size (the scanner reads its start and its end).
MAX_READ = 16 * 1024 * 1024


def _read(name: str) -> str:
    if name == "-":
        return sys.stdin.buffer.read(MAX_READ).decode("utf-8", errors="replace")
    path = Path(name)
    if not path.is_file():
        typer.echo(f"error: {sanitize(name)} is not a file", err=True)
        raise typer.Exit(ExitCode.USAGE)
    with path.open("rb") as handle:
        data = handle.read(MAX_READ)
    return data.decode("utf-8", errors="replace")


def scan_command(
    files: Annotated[
        list[str], typer.Argument(metavar="FILE...", help="Files to read; - for standard input.")
    ],
    trusted: Annotated[
        bool,
        typer.Option("--trusted", help="Read as an agent's own instruction file (fewer checks)."),
    ] = False,
    output: Annotated[
        OutputFormat, typer.Option("--format", "-f", help="Output format.")
    ] = OutputFormat.TABLE,
) -> None:
    """Look for hidden instructions aimed at an AI agent in saved pages and files."""
    found: dict[str, list[Sign]] = {}
    for name in files:
        text = _read(name)
        found[name] = scan(text, untrusted=not trusted)
        if not trusted and len(text) > MAX_TEXT + TAIL:
            typer.echo(
                f"note: {sanitize(name)} is long; its first {MAX_TEXT // 1024} KB and last "
                f"{TAIL // 1024} KB were read",
                err=True,
            )
    if output is OutputFormat.JSON:
        rows = [
            {"file": name, "kind": s.kind, "line": s.line, "detail": s.detail}
            for name, signs in found.items()
            for s in signs
        ]
        typer.echo(json.dumps(rows, indent=2))
    else:
        for name, signs in found.items():
            if not signs:
                typer.echo(f"{sanitize(name)}: no signs")
                continue
            typer.echo(f"{sanitize(name)}: {len(signs)} sign(s)")
            for sign in signs:
                typer.echo(f"  line {sign.line}: {KIND_WORDS[sign.kind]}: {sanitize(sign.detail)}")
    if any(found.values()):
        raise typer.Exit(ExitCode.SIGNS_FOUND)
