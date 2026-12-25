# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori pkg``: check package names and lockfiles before you install (steps 56a and 57b)."""

import json
from dataclasses import asdict, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated

import httpx
import typer

from prohori.cli.exit_codes import ExitCode
from prohori.cli.parse import OutputFormat
from prohori.parsers import sanitize
from prohori.supply import malicious, registry, remembered
from prohori.supply.findings import Finding
from prohori.supply.lockfiles import LockfileError, check_lockfile
from prohori.supply.names import REGISTRY_NAMES, Ecosystem, check_name, normalise, popular

pkg_app = typer.Typer(
    name="pkg",
    help="Check package names and lockfiles before you install anything.",
    add_completion=False,
    no_args_is_help=True,
)

FormatOption = Annotated[OutputFormat, typer.Option("--format", "-f", help="Output format.")]
InternalOption = Annotated[
    list[str] | None,
    typer.Option(
        "--internal", metavar="PREFIX", help="How your own private packages start (repeatable)."
    ),
]
#: At most this many quieter notes are listed per lockfile in the table.
MAX_NOTES = 20


@pkg_app.command("update")
def update_command(
    ecosystem: Annotated[
        list[Ecosystem] | None,
        typer.Option("--ecosystem", "-e", help="Only this registry (default: all four)."),
    ] = None,
) -> None:
    """Download the public list of malicious packages (OSV, about 290 MB, of which some 12 MB are
    kept). `pkg check`, `pkg lock` and the AI-agent guard then use it offline. Exit code 1 when a
    list could not be renewed; the earlier one is kept."""
    known = malicious.MaliciousList()
    failed = False
    with registry.make_client() as client:
        for wanted in ecosystem or list(Ecosystem):
            typer.echo(f"{REGISTRY_NAMES[wanted]}: downloading ...", err=True)
            try:
                count = malicious.update(known, client, wanted)
            except malicious.ListError as error:
                typer.echo(
                    f"{REGISTRY_NAMES[wanted]}: not renewed: {sanitize(str(error))}", err=True
                )
                failed = True
            else:
                typer.echo(f"{REGISTRY_NAMES[wanted]}: {count:,} reports of malicious packages")
    if failed:
        raise typer.Exit(ExitCode.UPDATE_FAILED)


@pkg_app.command("check")
def check_command(
    names: Annotated[list[str], typer.Argument(metavar="NAME...", help="Package names.")],
    ecosystem: Annotated[
        Ecosystem, typer.Option("--ecosystem", "-e", help="pypi, npm, crates (Rust) or go.")
    ] = Ecosystem.PYPI,
    online: Annotated[
        bool,
        typer.Option("--online", help="Also ask the public registry; sends it the names."),
    ] = False,
    internal: InternalOption = None,
    output: FormatOption = OutputFormat.TABLE,
) -> None:
    """Is this package name what it seems? Offline, the name is compared with popular ones: a
    letter off, look-alike characters. With --online the public registry is asked whether it
    exists, how old it is, who published the newest version and whether installing it runs code.
    Exit code 3 when something needs a closer look."""
    results: dict[str, list[Finding]] = {}
    notes: dict[str, str] = {}
    known = malicious.MaliciousList()
    client = registry.make_client() if online else None
    try:
        for name in names:
            found = malicious.check(known, name, ecosystem)
            found += check_name(name, ecosystem, internal or ())
            if client is not None and not any(f.kind == "invalid-name" for f in found):
                try:
                    info = _asked(name, ecosystem, client)
                    found += registry.judge(name, ecosystem, info, datetime.now(UTC))
                except registry.RegistryError as error:
                    notes[name] = f"the registry could not be asked: {error}"
            elif normalise(name, ecosystem) not in popular(ecosystem) and not found:
                notes[name] = (
                    "not one of the popular packages Prohori knows, and nothing is odd about the "
                    "name; --online asks the registry about it"
                )
            results[name] = found
    finally:
        if client is not None:
            client.close()
    if output is OutputFormat.JSON:
        rows = [
            {"name": n, "findings": [asdict(f) for f in fs], "note": notes.get(n, "")}
            for n, fs in results.items()
        ]
        typer.echo(json.dumps({"ecosystem": ecosystem.value, "packages": rows}, indent=2))
    else:
        for name, found in results.items():
            typer.echo(f"{sanitize(name)} ({REGISTRY_NAMES[ecosystem]})")
            for finding in found:
                typer.echo(f"  {finding.level.value:<6}  {sanitize(finding.reason)}")
            if name in notes:
                typer.echo(f"  note    {sanitize(notes[name])}")
            elif not found:
                typer.echo("  ok      nothing odd found")
    _mention_age(known, [ecosystem])
    if any(f.serious for found in results.values() for f in found):
        raise typer.Exit(ExitCode.ALERTS_FOUND)


def _asked(name: str, ecosystem: Ecosystem, client: httpx.Client) -> registry.PackageInfo:
    """The registry's answer of now, with the owners that are new since the last time."""
    info = registry.look_up(name, ecosystem, client)
    new = remembered.Remembered().new_owners(name, ecosystem, info.owners)
    return replace(info, new_owners=new)


@pkg_app.command("lock")
def lock_command(
    files: Annotated[
        list[Path],
        typer.Argument(
            metavar="FILE...", help="uv.lock, package-lock.json, Cargo.lock, go.sum, ..."
        ),
    ],
    internal: InternalOption = None,
    output: FormatOption = OutputFormat.TABLE,
) -> None:
    """Can this lockfile be trusted? Finds packages without a hash, unencrypted or unusual sources,
    packages that run code when installed, and names that imitate popular ones. Only reads the
    file, offline. Exit code 3 when something needs a closer look."""
    results: dict[str, list[Finding]] = {}
    for file in files:
        try:
            results[str(file)] = check_lockfile(file, internal or ())
        except LockfileError as error:
            typer.echo(f"error: {sanitize(str(error))}", err=True)
            raise typer.Exit(ExitCode.USAGE) from None
    if output is OutputFormat.JSON:
        typer.echo(json.dumps({k: [asdict(f) for f in v] for k, v in results.items()}, indent=2))
    else:
        for name, found in results.items():
            _show_lockfile(name, found)
    _mention_age(malicious.MaliciousList(), list(Ecosystem))
    if any(f.serious for found in results.values() for f in found):
        raise typer.Exit(ExitCode.ALERTS_FOUND)


def _mention_age(known: malicious.MaliciousList, ecosystems: list[Ecosystem]) -> None:
    now = datetime.now(UTC)
    notes = (malicious.age_note(known, e, now) for e in ecosystems)
    for note in dict.fromkeys(n for n in notes if n):
        typer.echo(f"note: {note}", err=True)


def _show_lockfile(name: str, found: list[Finding]) -> None:
    typer.echo(sanitize(name))
    serious = [f for f in found if f.serious]
    quiet = [f for f in found if not f.serious]
    for finding in serious:
        line = f"{finding.subject}: {finding.reason}"
        typer.echo(f"  {finding.level.value:<6}  {sanitize(line)}")
    if not serious:
        typer.echo("  ok      every package has a hash and comes from a known place")
    for finding in quiet[:MAX_NOTES]:
        typer.echo(f"  info    {sanitize(finding.subject)}: {sanitize(finding.reason)}")
    if len(quiet) > MAX_NOTES:
        typer.echo(f"  info    and {len(quiet) - MAX_NOTES} more notes (all in --format json)")
    if any(f.kind == "runs-code" for f in quiet):
        typer.echo(
            "  Packages that run code when installed can be kept from it: "
            "npm config set ignore-scripts true, or pip install --only-binary :all:"
        )
