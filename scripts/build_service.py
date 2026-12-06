# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Build the Prohori service as a PyInstaller one-folder app (Windows only).

The result, ``dist/prohori-service/`` with ``prohori-service.exe``, carries its own Python and
every library it needs, so the installed service never runs a per-user interpreter or a
development ``.venv``. CI builds it and attests where it came from; this script only builds. It
installs nothing and starts nothing.

    uv sync --extra endpoint --group build
    uv run python scripts/build_service.py
"""

import argparse
import importlib
import os
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ENTRY = ROOT / "packaging" / "prohori_service.py"
NAME = "prohori-service"

#: Imported only at run time (pywin32's time-zone support for the service framework) or found
#: by name, so PyInstaller's analysis would miss them.
HIDDEN_IMPORTS = ("win32timezone",)
#: Package data the service reads: the built-in rules, the recovery script and Prohori's Sysmon
#: configuration and the security checkup's PowerShell probe.
DATA_PACKAGES = (
    "prohori.rules",
    "prohori.endpoint.response",
    "prohori.endpoint.sensors",
    "prohori.endpoint.checkup",
)
#: Large optional parts of Prohori and its extras the service never uses.
EXCLUDES = (
    "tkinter",
    "matplotlib",
    "numpy",
    "pandas",
    "sklearn",
    "scipy",
    "torch",
    "lightgbm",
    "xgboost",
    "shap",
    "onnxruntime",
    "IPython",
    "pytest",
    "hypothesis",
)


def arguments(dist: Path, work: Path) -> list[str]:
    args = [
        str(ENTRY),
        "--name",
        NAME,
        "--onedir",
        "--console",
        "--noconfirm",
        "--clean",
        "--noupx",
        "--distpath",
        str(dist),
        "--workpath",
        str(work),
        "--specpath",
        str(work),
    ]
    for name in HIDDEN_IMPORTS:
        args += ["--hidden-import", name]
    for package in DATA_PACKAGES:
        args += ["--collect-data", package]
    for name in EXCLUDES:
        args += ["--exclude-module", name]
    return args


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--dist", type=Path, default=ROOT / "dist", help="output folder")
    parser.add_argument("--work", type=Path, default=ROOT / "build" / "pyinstaller")
    args = parser.parse_args(argv)
    if os.name != "nt":
        print("the service is built on Windows only", file=sys.stderr)
        return 1
    try:
        pyinstaller = importlib.import_module("PyInstaller.__main__")
    except ImportError:
        print("PyInstaller is missing: uv sync --extra endpoint --group build", file=sys.stderr)
        return 1
    shutil.rmtree(args.dist / NAME, ignore_errors=True)
    pyinstaller.run(arguments(args.dist, args.work))
    exe = args.dist / NAME / f"{NAME}.exe"
    if not exe.is_file():
        print(f"the build did not produce {exe}", file=sys.stderr)
        return 1
    print(exe)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
