# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori model scan``: is it safe to load this model file (step 56b)?"""

import json
import os
from dataclasses import asdict
from pathlib import Path
from typing import Annotated

import typer

from prohori.cli.exit_codes import ExitCode
from prohori.cli.parse import OutputFormat
from prohori.parsers import sanitize
from prohori.supply.findings import Finding, Level
from prohori.supply.models import ModelFileError, ModelReport, scan_model

model_app = typer.Typer(
    name="model",
    help="Check AI model files before you load them.",
    add_completion=False,
    no_args_is_help=True,
)
SUFFIX = ".unsafe"


@model_app.callback()
def _models() -> None:
    """Check AI model files before you load them."""


#: What model files are called; in a folder only these are read.
MODEL_NAMES = frozenset(
    [
        ".pkl",
        ".pickle",
        ".joblib",
        ".pt",
        ".pth",
        ".ckpt",
        ".bin",
        ".npy",
        ".npz",
        ".keras",
        ".h5",
        ".hdf5",
        ".safetensors",
        ".skops",
        ".onnx",
        ".gguf",
        ".pb",
        ".tflite",
    ]
)
MAX_FILES = 5000


def _model_files(paths: list[Path]) -> list[Path]:
    """The files named, and the model files below the folders named (links are not followed)."""
    found: list[Path] = []
    for path in paths:
        if not path.is_dir():
            found.append(path)
            continue
        inside = []
        for folder, folders, names in os.walk(path):
            folders.sort()
            inside += [
                Path(folder, n) for n in sorted(names) if Path(n).suffix.lower() in MODEL_NAMES
            ]
            if len(inside) > MAX_FILES:
                typer.echo(f"error: more than {MAX_FILES:,} model files in {path}", err=True)
                raise typer.Exit(ExitCode.USAGE)
        if not inside:
            typer.echo(f"No model files in {sanitize(str(path))}.", err=True)
        found += inside
    return found


@model_app.command("scan")
def scan_command(
    files: Annotated[
        list[Path],
        typer.Argument(metavar="FILE|FOLDER...", help="Model files, or folders to look for them."),
    ],
    sha256: Annotated[
        str | None,
        typer.Option("--sha256", help="The hash the publisher states; for a single file."),
    ] = None,
    quarantine: Annotated[
        bool,
        typer.Option(
            "--quarantine", help=f"Rename unsafe files to NAME{SUFFIX}, so that nothing loads them."
        ),
    ] = False,
    output: Annotated[
        OutputFormat, typer.Option("--format", "-f", help="Output format.")
    ] = OutputFormat.TABLE,
) -> None:
    """Can loading this model file run code? Reads pickle, joblib, PyTorch, NumPy, skops, Keras
    and safetensors files without loading them. Exit code 3 when a file needs a closer look."""
    if sha256 is not None and len(files) != 1:
        raise typer.BadParameter("needs exactly one file", param_hint="--sha256")
    reports = []
    for file in _model_files(files):
        try:
            report = scan_model(file)
        except ModelFileError as error:
            typer.echo(f"error: {sanitize(str(error))}", err=True)
            raise typer.Exit(ExitCode.USAGE) from None
        if sha256 is not None and sha256.strip().lower() != report.sha256:
            reason = "its SHA-256 is not the one you gave: it is another file, or was changed"
            wrong = Finding(Level.HIGH, "wrong-hash", reason, file.name)
            findings = (wrong, *report.findings)
            report = ModelReport(report.path, report.kind, report.sha256, findings)
        reports.append(report)
    if output is OutputFormat.JSON:
        typer.echo(json.dumps([{**asdict(r), "unsafe": r.unsafe} for r in reports], indent=2))
    else:
        for report in reports:
            _show(report)
    if quarantine:
        for report in reports:
            if report.unsafe:
                _set_aside(Path(report.path))
    if any(f.serious for r in reports for f in r.findings):
        raise typer.Exit(ExitCode.ALERTS_FOUND)


def _show(report: ModelReport) -> None:
    typer.echo(f"{sanitize(report.path)} ({report.kind})")
    for finding in report.findings:
        where = f"{finding.subject}: " if finding.subject else ""
        typer.echo(f"  {finding.level.value:<6}  {sanitize(where + finding.reason)}")
    if not any(f.serious for f in report.findings):
        typer.echo("  ok      as far as Prohori can read, loading it runs no code")
    typer.echo(f"  sha256  {report.sha256}")


def _set_aside(path: Path) -> None:
    target = path.with_name(path.name + SUFFIX)
    if target.exists():
        typer.echo(f"not renamed: {sanitize(target.name)} exists already", err=True)
        return
    try:
        path.rename(target)
    except OSError as error:
        typer.echo(f"not renamed: {sanitize(str(error))}", err=True)
        return
    typer.echo(f"renamed to {sanitize(target.name)}; rename it back if you trust it", err=True)
