# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori extensions check``: what the browser extensions on this PC may do (step 58a)."""

import json
import os
from datetime import UTC, datetime
from typing import Annotated

import typer

from prohori.cli.exit_codes import ExitCode
from prohori.cli.parse import OutputFormat
from prohori.endpoint.extensions.history import Change, History
from prohori.endpoint.extensions.model import Extension, Risk
from prohori.endpoint.extensions.read import Inventory, read_all
from prohori.parsers import sanitize

extensions_app = typer.Typer(
    name="extensions",
    help="Browser extensions: what is installed, what each may see, and what changed.",
    add_completion=False,
    no_args_is_help=True,
)


@extensions_app.callback()
def _extensions() -> None:
    """Browser extensions: what is installed, what each may see, and what changed."""


@extensions_app.command("check")
def check_command(
    all_of_them: Annotated[
        bool, typer.Option("--all", help="Also list extensions that can do little.")
    ] = False,
    forget: Annotated[
        bool, typer.Option("--no-history", help="Do not compare with, or keep, earlier looks.")
    ] = False,
    output: Annotated[
        OutputFormat, typer.Option("--format", "-f", help="Output format.")
    ] = OutputFormat.TABLE,
) -> None:
    """List the extensions in your Chrome, Edge, Brave and Firefox profiles, what each can do in
    plain words, and which ask for more than at the last look. Reads the browsers' files only; no
    browsing data. Exit code 3 when an extension came to ask for more, or a risky one is new."""
    found = read_all(os.environ)
    changes: list[Change] | None = None
    if not forget:
        history = History()
        changes = history.compare(found.extensions)
        try:
            history.remember(found.extensions, datetime.now(UTC))
        except OSError as error:
            typer.echo(f"note: this look could not be kept ({error})", err=True)
    if output is OutputFormat.JSON:
        typer.echo(json.dumps(_as_dict(found, changes), indent=2))
    else:
        _show(found, changes, all_of_them=all_of_them, compared=not forget)
    if any(c.serious for c in changes or ()):
        raise typer.Exit(ExitCode.ALERTS_FOUND)


def _as_dict(found: Inventory, changes: list[Change] | None) -> dict[str, object]:
    def one(e: Extension) -> dict[str, object]:
        return {
            "browser": e.browser,
            "profile": e.profile,
            "id": e.id,
            "name": e.name,
            "version": e.version,
            "enabled": e.enabled,
            "source": e.source.value,
            "risk": e.risk.value,
            "permissions": sorted(e.permissions),
            "sites": sorted(e.sites),
            "update_url": e.update_url,
        }

    return {
        "extensions": [one(e) for e in found.extensions],
        "changes": None
        if changes is None
        else [
            {"key": c.extension.key, "kind": c.kind, "words": c.words, "before": c.before}
            for c in changes
        ],
        "not_read": found.not_read,
    }


def _title(extension: Extension) -> str:
    off = "" if extension.enabled else ", switched off"
    where = f"{extension.browser}, {extension.profile}{off}"
    return sanitize(f"{extension.name} {extension.version} ({where})")


def _show(
    found: Inventory, changes: list[Change] | None, *, all_of_them: bool, compared: bool
) -> None:
    if not found.profiles:
        typer.echo("No Chrome, Edge, Brave or Firefox profile found.")
    if changes:
        typer.echo("Changed since the last look")
        for change in changes:
            mark = "!" if change.serious else " "
            before = f", was {change.before}" if change.before else ""
            typer.echo(f"  {mark} {_title(change.extension)}{sanitize(before)}: {change.words}")
        typer.echo("")
    for risk in reversed(Risk):
        group = [e for e in found.extensions if e.risk is risk]
        if not group:
            continue
        if risk is Risk.LOW and not all_of_them:
            typer.echo(f"{len(group)} more can do little (--all lists them).")
            continue
        typer.echo({"high": "Can do much harm", "medium": "Can see a lot", "low": "Little"}[risk])
        for extension in group:
            typer.echo(f"  {_title(extension)}, {sanitize(extension.origin)}")
            for _level, words in extension.abilities:
                typer.echo(f"      can {words}")
    for file in found.not_read:
        typer.echo(f"could not be read: {sanitize(file)}", err=True)
    if found.extensions:
        typer.echo(
            "\nThe list says what an extension could do, not that it does. Remove the ones you do "
            "not need, in the browser."
        )
    if compared and changes is None:
        typer.echo("This was the first look; the next one tells you what changed.")
