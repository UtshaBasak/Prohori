# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori extensions``: what the browser extensions on this PC may do (step 58a), and blocking
one (step 58b)."""

import json
import os
from datetime import UTC, datetime
from typing import Annotated

import typer

from prohori.cli import service as service_cli
from prohori.cli.checkup import make_fix
from prohori.cli.exit_codes import ExitCode
from prohori.cli.parse import OutputFormat
from prohori.endpoint.extensions.block import (
    POLICY_KEYS,
    block_id,
    find_fix,
    parse_block_id,
    valid_id,
)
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
            typer.echo(f"      ID {sanitize(extension.id)}")
    for file in found.not_read:
        typer.echo(f"could not be read: {sanitize(file)}", err=True)
    if found.extensions:
        typer.echo(
            "\nThe list says what an extension could do, not that it does. Remove the ones you do "
            "not need, in the browser, or switch one off with `prohori extensions block ID`."
        )
    if compared and changes is None:
        typer.echo("This was the first look; the next one tells you what changed.")


BrowserOption = Annotated[
    str | None, typer.Option("--browser", help="chrome, edge or brave, when it is in several.")
]
IdArgument = Annotated[
    str, typer.Argument(metavar="ID", help="The extension's ID (see `extensions check`).")
]


def _usage(text: str) -> typer.Exit:
    typer.echo(f"error: {text}", err=True)
    return typer.Exit(ExitCode.USAGE)


def _browser(extension_id: str, asked: str | None, found: set[str]) -> str:
    """The browser meant: the one asked for, or the only one that has the extension."""
    if asked is not None:
        name = next((b for b in POLICY_KEYS if b.lower() == asked.lower()), None)
        if name is None:
            raise _usage(
                f"{sanitize(asked)!r} is not chrome, edge or brave. Firefox would remove the "
                "extension with its data, which cannot be undone; switch it off in Firefox"
            )
        return name
    if len(found) == 1:
        return found.pop()
    if not found:
        raise _usage(f"no browser here has {extension_id}; add --browser to name one")
    raise _usage(f"{extension_id} is in {', '.join(sorted(found))}; add --browser to name one")


def _checked(extension_id: str) -> str:
    if not valid_id(extension_id):
        raise _usage(
            "that is not the ID of a Chrome, Edge or Brave extension (32 letters from a to p). "
            "Firefox extensions cannot be blocked with an undo; switch them off in Firefox"
        )
    return extension_id


def _blocks() -> list[dict[str, str]]:
    """The blocks in effect, as the service knows them."""
    client = service_cli.connect_service()
    answer = client.send("checkup_fixes") if client is not None else None
    if answer is None or not answer.ok:
        reason = answer.message if answer is not None else service_cli.NOT_RUNNING
        typer.echo(f"error: {reason}", err=True)
        raise typer.Exit(ExitCode.SERVICE_DOWN)
    found = []
    for action in answer.result.get("in_effect", []):
        block = parse_block_id(str(action.get("fix")))
        if block is not None:
            since = str(action.get("time", ""))
            found.append({"browser": block[0], "id": block[1], "since": since})
    return found


@extensions_app.command("block")
def block_command(
    extension_id: IdArgument,
    browser: BrowserOption = None,
    yes: service_cli.YesOption = False,
    output: Annotated[
        OutputFormat, typer.Option("--format", "-f", help="Output format.")
    ] = OutputFormat.TABLE,
) -> None:
    """Switch an extension off in Chrome, Edge or Brave, for everyone who uses this PC, so that it
    cannot be switched on again until you unblock it. Its data is kept. Made by the Prohori
    service behind the administrator prompt."""
    extension_id = _checked(extension_id)
    installed = [
        e
        for e in (read_all(os.environ).extensions if browser is None else [])
        if e.id == extension_id and e.browser in POLICY_KEYS
    ]
    name = _browser(extension_id, browser, {e.browser for e in installed})
    if installed:
        typer.echo(_title(installed[0]), err=output is OutputFormat.JSON)
    _change(name, extension_id, undo=False, yes=yes, output=output)


@extensions_app.command("unblock")
def unblock_command(
    extension_id: IdArgument,
    browser: BrowserOption = None,
    yes: service_cli.YesOption = False,
    output: Annotated[
        OutputFormat, typer.Option("--format", "-f", help="Output format.")
    ] = OutputFormat.TABLE,
) -> None:
    """Take back a block made with `prohori extensions block`; the browser then switches the
    extension on again."""
    extension_id = _checked(extension_id)
    found = {b["browser"] for b in _blocks() if b["id"] == extension_id} if not browser else set()
    if browser is None and not found:
        raise _usage(f"Prohori does not block {extension_id}; see `prohori extensions blocked`")
    name = _browser(extension_id, browser, found)
    _change(name, extension_id, undo=True, yes=yes, output=output)


def _change(
    browser: str, extension_id: str, *, undo: bool, yes: bool, output: OutputFormat
) -> None:
    fix = find_fix(block_id(browser, extension_id))
    if fix is None:  # pragma: no cover - both parts were checked
        raise typer.Exit(ExitCode.USAGE)
    word = "block" if undo else "unblock"
    again = f"prohori extensions {word} {extension_id} --browser {browser.lower()}"
    make_fix(fix, undo=undo, yes=yes, output=output, again=again)


@extensions_app.command("blocked")
def blocked_command(
    output: Annotated[
        OutputFormat, typer.Option("--format", "-f", help="Output format.")
    ] = OutputFormat.TABLE,
) -> None:
    """List the extensions Prohori blocks."""
    blocks = _blocks()
    if output is OutputFormat.JSON:
        typer.echo(json.dumps({"blocked": blocks}, indent=2))
        return
    for block in blocks:
        typer.echo(sanitize(f"  {block['id']}  {block['browser']}, since {block['since']}"))
    if not blocks:
        typer.echo("Prohori blocks no extension.")
