# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori rules``: list, validate, test and import detection rules."""

import json
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table
from rich.text import Text

from prohori.cli.exit_codes import ExitCode
from prohori.cli.parse import OutputFormat
from prohori.cli.suppressions import detector_ids
from prohori.parsers import sanitize
from prohori.rules import RuleReport, builtin_rules_dir, load_rules
from prohori.rules.loader import LocatedError
from prohori.rules.sigma import import_rules
from prohori.rules.testing import run_rule_tests
from prohori.suppress import SuppressionFileError, load_suppressions

rules_app = typer.Typer(
    name="rules",
    help="List, validate, test and import (Sigma) detection rules.",
    no_args_is_help=True,
    add_completion=False,
)

PathsArgument = Annotated[
    list[Path] | None,
    typer.Argument(
        metavar="[PATH]...",
        help="Rule files or directories (searched recursively). Default: the built-in rules.",
        show_default=False,
    ),
]
FormatOption = Annotated[OutputFormat, typer.Option("--format", "-f", help="Output format.")]


def _load(paths: list[Path] | None) -> list[RuleReport]:
    targets = paths or [builtin_rules_dir()]
    missing = [str(p) for p in targets if not p.exists()]
    if missing:
        raise typer.BadParameter(f"not found: {', '.join(missing)}", param_hint="PATH")
    return load_rules(targets)


@rules_app.command("list")
def list_command(paths: PathsArgument = None, output: FormatOption = OutputFormat.TABLE) -> None:
    """List valid rules with their severity, status and ATT&CK tags.

    Invalid rules are not listed; their number is reported and the exit code is 1.
    """
    reports = _load(paths)
    valid = sorted(
        (r for r in reports if r.ok and r.rule is not None),
        key=lambda r: r.rule.id if r.rule is not None else "",
    )
    invalid = len(reports) - len(valid)
    if output is OutputFormat.JSON:
        rows = [
            {
                "id": r.rule.id,
                "title": r.rule.meta.title,
                "severity": r.rule.meta.severity.value,
                "status": r.rule.meta.status.value,
                "tags": r.rule.meta.tags,
                "stateful": r.rule.is_stateful,
                "file": str(r.file),
            }
            for r in valid
            if r.rule is not None
        ]
        typer.echo(json.dumps(rows, indent=2))
    else:
        console = Console(highlight=False)
        if valid:
            table = Table(title=f"Rules ({len(valid)})")
            for column in ("id", "severity", "status", "title", "ATT&CK"):
                table.add_column(column, overflow="fold")
            for report in valid:
                if report.rule is None:  # pragma: no cover - filtered above
                    continue
                meta = report.rule.meta
                table.add_row(
                    Text(meta.id),
                    Text(meta.severity.value),
                    Text(meta.status.value),
                    Text(meta.title),
                    Text(", ".join(meta.attack_tags)),
                )
            console.print(table)
        else:
            console.print("No valid rules found.")
    if invalid:
        typer.echo(
            f"{invalid} invalid rule file(s); run 'prohori rules validate' for details.", err=True
        )
        raise typer.Exit(ExitCode.INVALID_RULES)


@rules_app.command("validate")
def validate_command(
    paths: PathsArgument = None,
    output: FormatOption = OutputFormat.TABLE,
    suppressions: Annotated[
        Path | None,
        typer.Option(
            "--suppressions",
            help="Also validate this suppressions file, and warn about expired entries and rules "
            "it names that are not among the rules validated.",
            show_default=False,
        ),
    ] = None,
) -> None:
    """Validate rule files and report every problem with its file and line.

    Exit codes: 0 all valid, 1 at least one invalid rule, 2 invalid usage or an invalid
    suppressions file.
    """
    if suppressions is not None and not suppressions.is_file():
        raise typer.BadParameter(f"not found: {suppressions}", param_hint="--suppressions")
    reports = _load(paths)
    invalid = [r for r in reports if not r.ok]
    problems: list[LocatedError] = []
    warnings: list[str] = []
    if suppressions is not None:
        try:
            loaded = load_suppressions(suppressions)
        except SuppressionFileError as exc:
            problems = exc.errors
        else:
            rules = [r.rule for r in reports if r.rule is not None]
            warnings = loaded.warnings(detector_ids(rules))
    if output is OutputFormat.JSON:
        rows: list[dict[str, object]] = [
            {
                "file": str(r.file),
                "id": r.rule.id if r.rule is not None else None,
                "valid": r.ok,
                "errors": [
                    {"line": e.line, "path": e.path, "message": e.message} for e in r.errors
                ],
            }
            for r in reports
        ]
        if suppressions is not None:
            rows.append(
                {
                    "file": str(suppressions),
                    "kind": "suppressions",
                    "valid": not problems,
                    "errors": [
                        {"line": e.line, "path": e.path, "message": e.message} for e in problems
                    ],
                    "warnings": warnings,
                }
            )
        typer.echo(json.dumps(rows, indent=2))
    else:
        # Plain lines (no Rich): one error per line, never wrapped, safe to grep.
        # Rule files are untrusted: strip control characters before they reach the terminal.
        for report in reports:
            file = sanitize(str(report.file))
            typer.echo(f"{'OK' if report.ok else 'INVALID':<8} {file}")
            for error in report.errors:
                typer.echo(f"  {sanitize(error.format(file))}")
        summary = f"{len(reports) - len(invalid)} valid, {len(invalid)} invalid"
        typer.echo(summary if reports else "No rule files found.")
        if suppressions is not None:
            file = sanitize(str(suppressions))
            typer.echo(f"{'INVALID' if problems else 'OK':<8} {file} (suppressions)")
            for error in problems:
                typer.echo(f"  {sanitize(error.format(file))}")
            for warning in warnings:
                typer.echo(f"  warning: {sanitize(warning)}")
    if problems:
        raise typer.Exit(ExitCode.USAGE)
    if invalid:
        raise typer.Exit(ExitCode.INVALID_RULES)


@rules_app.command("test")
def run_tests_command(
    paths: PathsArgument = None, output: FormatOption = OutputFormat.TABLE
) -> None:
    """Run every rule against its positive and negative fixtures (<rule>.tests.yml).

    Exit codes: 0 all rules passed, 1 a rule failed or has no fixtures, 2 invalid usage.
    """
    targets = paths or [builtin_rules_dir()]
    missing = [str(p) for p in targets if not p.exists()]
    if missing:
        raise typer.BadParameter(f"not found: {', '.join(missing)}", param_hint="PATH")
    reports = run_rule_tests(targets)
    failed = [r for r in reports if not r.passed]
    if output is OutputFormat.JSON:
        rows = [
            {
                "rule_file": str(r.rule_file),
                "rule_id": r.rule_id,
                "test_file": str(r.test_file) if r.test_file else None,
                "passed": r.passed,
                "errors": r.errors,
                "cases": [
                    {"name": c.name, "passed": c.passed, "alerts": c.alerts, "message": c.message}
                    for c in r.cases
                ],
            }
            for r in reports
        ]
        typer.echo(json.dumps(rows, indent=2))
    else:
        for report in reports:
            label = report.rule_id or report.rule_file.name
            typer.echo(
                sanitize(f"{'PASS' if report.passed else 'FAIL':<5} {label}  ({report.rule_file})")
            )
            for error in report.errors:
                typer.echo(f"  ! {sanitize(error)}")
            for case in report.cases:
                status = "ok  " if case.passed else "FAIL"
                detail = f" - {case.message}" if case.message else ""
                typer.echo(sanitize(f"  {status} {case.name} ({case.alerts} alert(s)){detail}"))
        summary = f"{len(reports) - len(failed)} passed, {len(failed)} failed"
        typer.echo(summary if reports else "No rule files found.")
    if failed:
        raise typer.Exit(ExitCode.INVALID_RULES)


@rules_app.command("import-sigma")
def import_sigma_command(
    paths: Annotated[
        list[Path],
        typer.Argument(
            metavar="PATH...",
            help="Sigma rule files or directories (searched recursively).",
            show_default=False,
        ),
    ],
    out: Annotated[
        Path,
        typer.Option("--out", "-o", help="Directory for the converted rules.", show_default=False),
    ],
    force: Annotated[
        bool, typer.Option(help="Overwrite converted rules already in the output directory.")
    ] = False,
    output: FormatOption = OutputFormat.TABLE,
) -> None:
    """Convert Sigma rules to Prohori rules, for the subset Prohori can express.

    Every rule that is not converted is listed with the reason; nothing is translated loosely.
    Converted rules keep the Sigma rule's author and id and name the Detection Rule License
    1.1. Use them with --rules OUT on detect, incidents and triage.

    Exit codes: 0 at least one rule converted, 1 none converted, 2 invalid usage.
    """
    missing = [str(p) for p in paths if not p.exists()]
    if missing:
        raise typer.BadParameter(f"not found: {', '.join(missing)}", param_hint="PATH")
    if out.exists() and not out.is_dir():
        raise typer.BadParameter(f"not a directory: {out}", param_hint="--out")
    results = import_rules(paths, out, force=force)
    converted = [r for r in results if r.converted]
    if output is OutputFormat.JSON:
        typer.echo(json.dumps([r.as_dict() for r in results], indent=2))
    else:
        # Plain lines, safe to grep; Sigma files are untrusted, so control characters go.
        for result in results:
            if result.converted:
                typer.echo(sanitize(f"CONVERTED {result.source} -> {result.output}"))
            else:
                typer.echo(sanitize(f"SKIPPED   {result.source}: {result.reason}"))
            for note in result.notes if result.converted else ():
                typer.echo(sanitize(f"  note: {note}"))
        summary = f"{len(converted)} converted, {len(results) - len(converted)} skipped"
        typer.echo(summary if results else "No Sigma rule files found.")
    if not converted:
        raise typer.Exit(ExitCode.INVALID_RULES)
