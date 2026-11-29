# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori intel``: download, import, list and look up offline threat-intel blocklists."""

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table
from rich.text import Text

from prohori.cli.exit_codes import ExitCode
from prohori.cli.parse import OutputFormat
from prohori.enrich import ConfigError, EnrichSettings
from prohori.enrich.http import make_client
from prohori.intel import (
    BUILTIN,
    IntelStore,
    IntelStoreError,
    ListFormatError,
    ListMeta,
    ListType,
    Match,
    import_list,
    update_lists,
)
from prohori.intel.formats import normalise_ip
from prohori.parsers import sanitize

intel_app = typer.Typer(
    name="intel",
    help="Offline threat-intel blocklists: download them, then look indicators up offline.",
    no_args_is_help=True,
)

#: Most values accepted by one lookup.
MAX_VALUES = 1000

DirOption = Annotated[
    Path | None,
    typer.Option(
        "--dir",
        help="Blocklist directory (default: PROHORI_INTEL_DIR, else next to the enrichment cache).",
        show_default=False,
    ),
]
EnvFileOption = Annotated[
    Path, typer.Option(help="Settings file read under the environment variables.")
]
FormatOption = Annotated[OutputFormat, typer.Option("--format", "-f", help="table or json.")]


def _store(directory: Path | None, env_file: Path) -> IntelStore:
    if directory is not None:
        return IntelStore(directory)
    try:
        settings = EnrichSettings.load(env_file=env_file)
    except ConfigError as exc:
        raise typer.BadParameter(str(exc)) from exc
    return IntelStore(settings.intel_directory)


def _settings(env_file: Path) -> EnrichSettings:
    try:
        return EnrichSettings.load(env_file=env_file)
    except ConfigError as exc:
        raise typer.BadParameter(str(exc)) from exc


def _date(value: datetime | None) -> str:
    return value.strftime("%Y-%m-%d %H:%M") if value is not None else "-"


@intel_app.command("update")
def update_command(
    names: Annotated[
        list[str] | None,
        typer.Argument(
            metavar="[LIST]...",
            help="Lists to download (default: every list marked default in 'prohori intel list').",
            show_default=False,
        ),
    ] = None,
    directory: DirOption = None,
    output: FormatOption = OutputFormat.TABLE,
    env_file: EnvFileOption = Path(".env"),
) -> None:
    """Download blocklists. This command uses the network; nothing else in Prohori needs it.

    Each list comes from the fixed URL of its publisher, redirects are refused and files are
    size-capped. A list downloaded more recently than its publisher allows is skipped, and a
    download that fails or does not parse keeps the stored list.

    Exit codes: 0 every list updated or skipped, 1 a list failed, 2 invalid usage.
    """
    chosen = list(dict.fromkeys(names or [n for n, s in BUILTIN.items() if s.default]))
    unknown = [n for n in chosen if n not in BUILTIN]
    if unknown:
        raise typer.BadParameter(
            f"unknown list(s): {', '.join(unknown)}; built-in lists: {', '.join(BUILTIN)}",
            param_hint="LIST",
        )
    store = _store(directory, env_file)
    settings = _settings(env_file)
    with make_client(settings.http_timeout) as client:
        results = update_lists(store, chosen, client, auth_key=settings.abusech_auth_key or None)
    if output is OutputFormat.JSON:
        typer.echo(json.dumps([r.as_dict() for r in results], indent=2))
    else:
        for result in results:
            typer.echo(f"{result.status.upper():8} {result.name}: {result.message}")
    if any(r.status == "failed" for r in results):
        raise typer.Exit(1)


@intel_app.command("import")
def import_command(
    path: Annotated[Path, typer.Argument(help="A list file: one entry per line, '#' comments.")],
    name: Annotated[
        str,
        typer.Option(
            "--name", help="Name for the list (lower case, digits, dashes).", show_default=False
        ),
    ],
    list_type: Annotated[
        ListType, typer.Option("--type", help="What the entries are.", show_default=False)
    ],
    category: Annotated[
        str, typer.Option(help="What a listed indicator is, shown in reasons.")
    ] = "listed by an imported list",
    match_subdomains: Annotated[
        bool,
        typer.Option(help="Domain lists: an entry also lists every name under it."),
    ] = False,
    directory: DirOption = None,
    env_file: EnvFileOption = Path(".env"),
) -> None:
    """Store a list you obtained yourself (such as an export from a service you have a key for).

    Its terms are yours to check. Importing again under the same name replaces the list.

    Exit codes: 0 imported, 2 invalid usage or a file that is not a list of that type.
    """
    store = _store(directory, env_file)
    try:
        meta = import_list(
            store,
            path,
            name=name,
            list_type=list_type,
            category=category,
            match_subdomains=match_subdomains,
        )
    except (IntelStoreError, ListFormatError) as exc:
        raise typer.BadParameter(sanitize(str(exc))) from exc
    skipped = (
        f" ({meta.skipped:,} lines left out: not {meta.type.value} entries)" if meta.skipped else ""
    )
    typer.echo(f"Imported {meta.entries:,} {meta.type.value} entries as {meta.name}{skipped}.")


@intel_app.command("remove")
def remove_command(
    name: Annotated[str, typer.Argument(help="The stored list to delete.")],
    directory: DirOption = None,
    env_file: EnvFileOption = Path(".env"),
) -> None:
    """Delete a stored list. Exit codes: 0 deleted, 1 no such list, 2 invalid name."""
    store = _store(directory, env_file)
    try:
        found = store.remove(name)
    except IntelStoreError as exc:
        raise typer.BadParameter(str(exc)) from exc
    typer.echo(f"Removed {name}." if found else f"No stored list named {name}.")
    if not found:
        raise typer.Exit(1)


@intel_app.command("list")
def list_command(
    directory: DirOption = None,
    output: FormatOption = OutputFormat.TABLE,
    env_file: EnvFileOption = Path(".env"),
) -> None:
    """Show the built-in lists, their terms and what is stored, with each list's age."""
    store = _store(directory, env_file)
    stored: dict[str, ListMeta] = {}
    problems: list[str] = []
    for item in store.metas():
        if isinstance(item, IntelStoreError):
            problems.append(str(item))
        else:
            stored[item.name] = item
    names = list(dict.fromkeys([*BUILTIN, *sorted(stored)]))
    if output is OutputFormat.JSON:
        rows = []
        for name in names:
            source = BUILTIN.get(name)
            meta = stored.get(name)
            rows.append(
                {
                    "list": name,
                    "builtin": source is not None,
                    "default": bool(source and source.default),
                    "type": (source.type if source else meta.type if meta else None),
                    "terms": source.terms_url if source else None,
                    "licence": source.licence if source else None,
                    "stored": meta.model_dump(mode="json") if meta else None,
                }
            )
        typer.echo(json.dumps({"directory": str(store.directory), "lists": rows}, indent=2))
    else:
        console = Console(highlight=False)
        table = Table(title=f"Blocklists in {store.directory}", title_justify="left")
        for column in ("list", "type", "entries"):
            table.add_column(column, no_wrap=True)
        for column in ("data as of (UTC)", "retrieved (UTC)"):
            table.add_column(column, overflow="fold")
        table.add_column("source and terms", overflow="fold", ratio=1)
        now = datetime.now(UTC)
        for name in names:
            source = BUILTIN.get(name)
            meta = stored.get(name)
            kind = (source.type if source else meta.type if meta else ListType.IP).value
            about = Text(sanitize(meta.title if meta else source.title if source else name))
            if source is not None:
                about.append(f"\n{source.licence}; {source.terms_url}", style="dim")
                if not source.default:
                    about.append("\nnot downloaded by default: name it", style="dim")
            if meta is not None and meta.copyright:
                about.append(f"\n{sanitize(meta.copyright)}", style="dim")
            if meta is None:
                table.add_row(Text(name), kind, "-", "not stored", "-", about)
                continue
            age = (now - meta.as_of).days
            as_of = Text(f"{_date(meta.as_of)} ({age} d)")
            if age > 7:
                as_of.stylize("yellow")
            table.add_row(
                Text(name), kind, f"{meta.entries:,}", as_of, _date(meta.retrieved_at), about
            )
        console.print(table)
    for problem in problems:
        typer.echo(f"warning: {problem}", err=True)


def _lookup(store: IntelStore, value: str) -> tuple[str, list[Match]]:
    """Look ``value`` up as what it is: an IP address, a URL or a domain."""
    address = normalise_ip(value)
    if address is not None and "/" not in address:
        return "ip", store.lookup_ip(value)
    if "://" in value:
        return "url", store.lookup_url(value)
    return "domain", store.lookup_domain(value)


def _match_dict(match: Match) -> dict[str, str]:
    return {
        "list": match.meta.name,
        "entry": match.entry,
        "category": match.meta.category,
        "as_of": match.meta.as_of.isoformat(),
        "retrieved_at": match.meta.retrieved_at.isoformat(),
    }


@intel_app.command("lookup")
def lookup_command(
    values: Annotated[
        list[str], typer.Argument(metavar="VALUE...", help="IP addresses, domains or URLs.")
    ],
    directory: DirOption = None,
    output: FormatOption = OutputFormat.TABLE,
    env_file: EnvFileOption = Path(".env"),
) -> None:
    """Look values up in the stored lists, offline. A listing is evidence, not proof.

    Exit codes: 0 nothing listed, 3 at least one value listed, 2 invalid usage.
    """
    if len(values) > MAX_VALUES:
        raise typer.BadParameter(f"at most {MAX_VALUES} values per run", param_hint="VALUE")
    store = _store(directory, env_file)
    if not store.names():
        typer.echo("note: no lists stored; run 'prohori intel update' first", err=True)
    results = [(sanitize(value)[:300], *_lookup(store, value)) for value in values]
    for shown, kind, matches in results:
        if output is OutputFormat.JSON:
            listed = [_match_dict(m) for m in matches]
            typer.echo(json.dumps({"value": shown, "type": kind, "listed": listed}))
            continue
        if not matches:
            typer.echo(f"{shown} ({kind}): not listed")
        for m in matches:
            typer.echo(
                f"{shown} ({kind}): LISTED on {m.meta.name} ({sanitize(m.meta.category)}; "
                f"entry {m.entry}; data as of {m.meta.as_of:%Y-%m-%d})"
            )
    for problem in store.errors():
        typer.echo(f"warning: {problem}", err=True)
    if any(matches for _, _, matches in results):
        raise typer.Exit(ExitCode.ALERTS_FOUND)
