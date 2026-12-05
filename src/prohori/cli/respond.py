# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori respond``: what the response engine has done and what is still in effect.

``list`` only reads the undo journal in the audit log. Undoing and releasing actions arrive with
the Windows backend (step 44b).
"""

import json
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table
from rich.text import Text

from prohori.cli.parse import OutputFormat
from prohori.endpoint.audit import KeyringKeyStore, KeyStoreError, verify
from prohori.endpoint.response import load_journal
from prohori.parsers import sanitize

respond_app = typer.Typer(
    name="respond",
    help="Show what the endpoint response engine did and what is still in effect.",
    no_args_is_help=True,
    add_completion=False,
)


@respond_app.command("list")
def list_command(
    directory: Annotated[
        Path,
        typer.Option(
            "--dir",
            envvar="PROHORI_AUDIT_DIR",
            help="The audit folder (default: PROHORI_AUDIT_DIR).",
            show_default=False,
        ),
    ],
    show_all: Annotated[
        bool,
        typer.Option("--all", help="Also list actions that were undone, failed or refused."),
    ] = False,
    use_key: Annotated[
        bool,
        typer.Option(
            "--key/--no-key",
            help="Check the log's signatures with the key in the credential store.",
        ),
    ] = True,
    output: Annotated[
        OutputFormat, typer.Option("--format", "-f", help="Output format.")
    ] = OutputFormat.TABLE,
) -> None:
    """List the actions still in effect (with --all, every action), from the undo journal."""
    if not directory.is_dir():
        raise typer.BadParameter(f"not a folder: {directory}", param_hint="--dir")
    key = None
    if use_key:
        try:
            key = KeyringKeyStore().get()  # read only, as in `prohori audit verify`
        except KeyStoreError:
            key = None
    report = verify(directory, key=key)
    journal = load_journal(directory)
    actions = [a for a in journal.actions.values() if show_all or a.in_effect]
    if output is OutputFormat.JSON:
        data = {
            "journal_trusted": report.ok,
            "problems": [p.message for p in report.problems],
            "breaker_tripped": journal.breaker_tripped,
            "actions": [a.as_dict() for a in actions],
        }
        typer.echo(json.dumps(data, indent=2))
        return
    if not report.ok:
        typer.echo(
            "warning: the audit log is broken, so this list cannot be trusted: "
            f"{sanitize(report.problems[0].message)} (run `prohori audit verify`)",
            err=True,
        )
    if journal.breaker_tripped:
        typer.echo("Prohori limited itself (too many actions) and asks before acting.", err=True)
    title = "Actions" if show_all else "Actions in effect"
    table = Table(title=f"{title} ({len(actions)})")
    for column in ("id", "action", "state", "target", "rule", "since (UTC)", "expires (UTC)"):
        table.add_column(column, overflow="fold")
    for action in actions:
        row = action.as_dict()
        table.add_row(
            *(
                Text(sanitize(str(row[k] or "")))
                for k in ("id", "action", "state", "target", "rule", "time", "expires")
            )
        )
    Console(highlight=False).print(table)
