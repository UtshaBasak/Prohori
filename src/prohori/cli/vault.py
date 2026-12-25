# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori vault``: the protected copies of your folders (step 64c)."""

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, NoReturn

import typer

from prohori.cli import service as service_cli
from prohori.cli.exit_codes import ExitCode
from prohori.cli.parse import ListFormatOption, OutputFormat
from prohori.endpoint.service.layout import DEFAULT_LAYOUT
from prohori.endpoint.vault import Vault, VaultError
from prohori.parsers import sanitize

vault_app = typer.Typer(
    name="vault",
    help="Protected older versions of your folders, made by the Prohori service.",
    add_completion=False,
    no_args_is_help=True,
)
#: Files one test reads back.
TESTED = 200
DirOption = Annotated[Path | None, typer.Option("--dir", help="The vault's folder.")]
NOT_ALLOWED = (
    "error: only administrators may open the vault, so that no program of yours can change it. "
    "Open a terminal with 'Run as administrator' and repeat the command."
)


def _vault(directory: Path | None) -> Vault:
    return Vault(directory or DEFAULT_LAYOUT.vault_dir, lambda: datetime.now(UTC))


def _stop(message: str, code: ExitCode = ExitCode.USAGE) -> NoReturn:
    typer.echo(sanitize(message), err=True)
    raise typer.Exit(code)


@vault_app.command("status")
def status_command(output: ListFormatOption = OutputFormat.TABLE) -> None:
    """When the service last copied your folders, and what it could not copy."""
    client = service_cli.connect_service()
    answer = client.send("vault") if client is not None else None
    if answer is None or not answer.ok:
        reason = answer.message if answer is not None else service_cli.NOT_RUNNING
        _stop(f"error: {reason}", ExitCode.SERVICE_DOWN)
    found = answer.result
    if output is OutputFormat.JSON:
        typer.echo(json.dumps(found, indent=2))
        return
    if not found.get("folders"):
        typer.echo("No folder is named under 'vault' in the policy, so nothing is copied.")
        return
    if found.get("error"):
        typer.echo(sanitize(f"The last run failed: {found['error']}"))
    elif found.get("id"):
        typer.echo(
            sanitize(f"Last run {found['id']}: {found['files']} files, {found['copied']} new")
        )
        for key, words in (
            ("too_large", "larger than the limit"),
            ("unreadable", "in use, or not on this PC"),
            ("no_room", "not copied: no room left"),
            ("missing", "folders of the policy not found"),
        ):
            if found.get(key):
                typer.echo(f"  {found[key]} {words}")
        if found.get("tested"):
            typer.echo(f"  {found['tested']} files were read back and are good")
        if found.get("damaged"):
            typer.echo(f"  {found['damaged']} files could not be read back: look at this drive")
        if found.get("mass_change"):
            typer.echo("  Most files changed or vanished since the run before. That run is kept.")
    else:
        typer.echo("Nothing was copied yet; the first run comes 10 minutes after the start.")


@vault_app.command("list")
def list_command(
    directory: DirOption = None, output: ListFormatOption = OutputFormat.TABLE
) -> None:
    """The runs that can be restored, the newest first (as administrator)."""
    try:
        runs = _vault(directory).runs()
    except PermissionError:
        _stop(NOT_ALLOWED)
    if output is OutputFormat.JSON:
        typer.echo(json.dumps({"runs": [r.summary() for r in runs]}, indent=2))
        return
    for run in runs:
        note = "  most files had changed" if run.mass_change else ""
        typer.echo(f"  {run.id}  {len(run.files)} files{note}")
    if not runs:
        typer.echo("The vault holds no run (or you may not open it).")


@vault_app.command("test")
def try_command(
    run_id: Annotated[
        str | None, typer.Argument(help="The run, as `vault list` shows it; default: the newest.")
    ] = None,
    directory: DirOption = None,
) -> None:
    """Try whether files could be restored: read some of a run back from the vault and compare them
    with what was copied (as administrator). Writes nothing. Exit code 3 when one is damaged."""
    vault = _vault(directory)
    try:
        chosen = run_id or next((run.id for run in vault.runs()), None)
        if chosen is None:
            _stop("The vault holds no run (or you may not open it).")
        good, damaged = vault.test(chosen, TESTED)
    except PermissionError:
        _stop(NOT_ALLOWED)
    except VaultError as error:
        _stop(f"error: {error}")
    typer.echo(f"{chosen}: {good} of {good + len(damaged)} files were read back and are good")
    for path in damaged[:20]:
        typer.echo(sanitize(f"  damaged: {path}"), err=True)
    if damaged:
        raise typer.Exit(ExitCode.ALERTS_FOUND)


@vault_app.command("restore")
def restore_command(
    run_id: Annotated[str, typer.Argument(help="The run, as `vault list` shows it.")],
    to: Annotated[Path, typer.Option("--to", help="A new folder for the files.")],
    under: Annotated[str, typer.Option("--under", help="Only this folder or file.")] = "",
    directory: DirOption = None,
) -> None:
    """Write the files of a run into a new folder (as administrator). Nothing is replaced."""
    try:
        written, failed = _vault(directory).restore(run_id, to, under)
    except PermissionError:
        _stop(NOT_ALLOWED)
    except VaultError as error:
        _stop(f"error: {error}")
    typer.echo(sanitize(f"{written} files written to {to}"))
    for path in failed[:20]:
        typer.echo(sanitize(f"  not written: {path}"), err=True)
    if failed:
        raise typer.Exit(ExitCode.USAGE)
