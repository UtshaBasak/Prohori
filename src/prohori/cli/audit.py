# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori audit``: check the tamper-evident audit log and show what is in it."""

import json
from pathlib import Path
from typing import Annotated, Any

import typer
from rich.console import Console
from rich.table import Table
from rich.text import Text

from prohori.cli.exit_codes import ExitCode
from prohori.cli.parse import OutputFormat
from prohori.endpoint.audit import (
    KINDS,
    KeyringKeyStore,
    KeyStoreError,
    key_id,
    log_files,
    verify,
)
from prohori.parsers import sanitize

audit_app = typer.Typer(
    name="audit",
    help="Check the tamper-evident audit log of the endpoint defenses and show its records.",
    no_args_is_help=True,
    add_completion=False,
)

DirOption = Annotated[
    Path,
    typer.Option(
        "--dir",
        envvar="PROHORI_AUDIT_DIR",
        help="The audit folder (default: PROHORI_AUDIT_DIR).",
        show_default=False,
    ),
]
FormatOption = Annotated[OutputFormat, typer.Option("--format", "-f", help="Output format.")]


def _folder(directory: Path) -> Path:
    if not directory.is_dir():
        raise typer.BadParameter(f"not a folder: {directory}", param_hint="--dir")
    return directory


@audit_app.command("verify")
def verify_command(
    directory: DirOption,
    copy_dir: Annotated[
        Path | None,
        typer.Option(
            "--copy",
            help="The folder with the checkpoint copy (a USB drive or a synced folder).",
            show_default=False,
        ),
    ] = None,
    use_key: Annotated[
        bool,
        typer.Option(
            "--key/--no-key",
            help="Check the signatures with the key in the credential store (needs the "
            "endpoint extra); --no-key checks the chain only.",
        ),
    ] = True,
    output: FormatOption = OutputFormat.TABLE,
) -> None:
    """Check that no record was changed, removed, moved or cut off.

    Exit code 0 when the log checks out (warnings are printed), 1 at the first broken link.
    """
    folder = _folder(directory)
    key = None
    notes: list[str] = []
    if use_key:
        try:
            key = KeyringKeyStore().get()  # read only: verify never creates a key
        except KeyStoreError as exc:
            notes.append(f"signatures not checked: {exc}")
        else:
            if key is None:
                notes.append("signatures not checked: no audit key in the credential store")
    report = verify(folder, key=key, copy_dir=copy_dir)
    report.warnings[:0] = notes
    if output is OutputFormat.JSON:
        data = report.as_dict()
        data["key_id"] = key_id(key) if key is not None else None
        typer.echo(json.dumps(data, indent=2))
    else:
        name = sanitize(str(folder))
        if report.ok:
            typer.echo(
                f"OK  {name}: {report.records:,} records (seq 1 to {report.last_seq:,}) in "
                f"{len(report.files)} file(s), {report.checkpoints} checkpoint(s), "
                f"{report.checkpoints_verified} signature(s) checked"
            )
        else:
            problem = report.problems[0]
            where = ", ".join(
                part
                for part in (
                    f"{sanitize(problem.file)} line {problem.line}" if problem.file else "",
                    f"last good record seq {problem.last_good}"
                    if problem.last_good is not None
                    else "",
                )
                if part
            )
            typer.echo(f"BROKEN  {name}: {sanitize(problem.message)}", err=True)
            if where:
                typer.echo(f"  at: {where}", err=True)
        for warning in report.warnings:
            typer.echo(f"warning: {sanitize(warning)}", err=True)
    if not report.ok:
        raise typer.Exit(ExitCode.AUDIT_BROKEN)


def _records(folder: Path) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for path in log_files(folder):
        for raw in path.read_bytes().split(b"\n"):
            if not raw:
                continue
            try:
                record = json.loads(raw)
            except ValueError:
                continue  # `verify` reports it
            if isinstance(record, dict) and isinstance(record.get("seq"), int):
                records.append(record)
    records.sort(key=lambda r: r["seq"])
    return records


@audit_app.command("show")
def show_command(
    directory: DirOption,
    kind: Annotated[
        list[str] | None,
        typer.Option("--kind", help="Only records of this kind (repeatable).", show_default=False),
    ] = None,
    last: Annotated[int, typer.Option("--last", min=1, help="Show the last N records.")] = 50,
    output: FormatOption = OutputFormat.TABLE,
) -> None:
    """Show the most recent records. Run `prohori audit verify` to know they can be trusted."""
    folder = _folder(directory)
    unknown = sorted(set(kind or ()) - KINDS)
    if unknown:
        allowed = ", ".join(sorted(KINDS))
        raise typer.BadParameter(f"unknown kind {unknown[0]!r}; use {allowed}", param_hint="--kind")
    records = [r for r in _records(folder) if not kind or r.get("kind") in kind][-last:]
    if output is OutputFormat.JSON:
        for record in records:
            typer.echo(json.dumps(record, sort_keys=True))
        return
    table = Table(title=f"Audit records ({len(records)} shown)")
    table.add_column("seq", justify="right", no_wrap=True)
    table.add_column("time (UTC)", no_wrap=True)
    table.add_column("kind", no_wrap=True)
    table.add_column("data", overflow="fold", ratio=1)
    for record in records:
        data = json.dumps(record.get("data"), sort_keys=True, ensure_ascii=False)
        table.add_row(
            Text(str(record["seq"])),
            Text(sanitize(str(record.get("time")))),
            Text(sanitize(str(record.get("kind")))),
            Text(sanitize(data)[:500]),
        )
    Console(highlight=False).print(table)
