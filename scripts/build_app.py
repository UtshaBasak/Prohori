# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Build Prohori as programs that need no Python: the app, ``prohori`` and ``prohori-shell``.

The result is one folder, ``dist/Prohori`` (on a Mac ``dist/Prohori.app``), for the system it is
built on. One folder and not one file: it starts faster, and fewer virus scanners take it for
something bad. This script only builds; it installs and starts nothing.

    uv sync --no-dev --group build --extra app --extra geoip --extra pipeline \\
        --extra evtx --extra pdf --extra team
    uv run --no-sync python scripts/build_app.py

On Windows run ``scripts/build_service.py`` first: its result goes along, and the app switches the
protection on with it.
"""

import argparse
import importlib
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NAME = "Prohori"
#: The programs of the folder: name, entry point, and whether it has a terminal.
PROGRAMS = (
    ("prohori-desktop", "prohori_desktop.py", False),
    ("prohori", "prohori_cli.py", True),
    ("prohori-shell", "prohori_shell.py", True),
)
#: Large parts the programs leave out: the learned models, the message queue, the language model
#: and tools for development.
EXCLUDES = (
    "tkinter",
    "matplotlib",
    "numpy",
    "pandas",
    "pyarrow",
    "sklearn",
    "scipy",
    "skops",
    "joblib",
    "google.genai",
    "confluent_kafka",
    "psycopg",
    "IPython",
    "pytest",
    "hypothesis",
    "mypy",
    "PyQt5",
    "PyQt6",
)
SPEC = """\
# made by scripts/build_app.py
from PyInstaller.utils.hooks import collect_data_files, collect_submodules
hidden = [m for m in collect_submodules('prohori') if not m.startswith('prohori.ml')]
data = collect_data_files('prohori')
made, programs = [], []
for name, entry, terminal in {programs!r}:
    one = Analysis([entry], hiddenimports=hidden + {more!r}, datas=data, excludes={excludes!r})
    made += [one.binaries, one.datas]
    programs.append(EXE(PYZ(one.pure), one.scripts, [], exclude_binaries=True, name=name,
                        console=terminal, upx=False, icon={icon!r}))
folder = COLLECT(*programs, *made, name={name!r}, upx=False)
if {mac!r}:
    BUNDLE(folder, name={name!r} + '.app', icon={icon!r},
           bundle_identifier='io.github.utshabasak.prohori',
           version={version!r}, info_plist={{'NSHighResolutionCapable': True}})
"""


def version() -> str:
    found: dict[str, str] = {}
    exec((ROOT / "src/prohori/version.py").read_text(encoding="utf-8"), found)  # noqa: S102 - ours
    return found["__version__"]


def specification(platform: str) -> str:
    programs = [(n, str(ROOT / "packaging" / e), t) for n, e, t in PROGRAMS]
    kind = "icns" if platform == "darwin" else "ico"
    more = {
        "win32": ["win32timezone"],
        "linux": [
            "webview.platforms.qt",
            "PySide6.QtWebEngineCore",
            "PySide6.QtWebEngineWidgets",
            "PySide6.QtWebChannel",
        ],
    }.get(platform, [])
    return SPEC.format(
        programs=programs,
        more=more,
        # Qt draws the window on Linux; the other systems have a web view of their own.
        excludes=[*EXCLUDES, *(() if platform == "linux" else ("PySide6",))],
        name=NAME,
        mac=platform == "darwin",
        version=version(),
        icon=str(ROOT / "packaging" / "icons" / f"prohori.{kind}"),
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--dist", type=Path, default=ROOT / "dist", help="output folder")
    parser.add_argument("--work", type=Path, default=ROOT / "build" / "app")
    args = parser.parse_args(argv)
    try:
        pyinstaller = importlib.import_module("PyInstaller.__main__")
    except ImportError:
        print("PyInstaller is missing: see the head of this script", file=sys.stderr)
        return 1
    result = args.dist / (f"{NAME}.app" if sys.platform == "darwin" else NAME)
    for old in (args.dist / NAME, result):
        shutil.rmtree(old, ignore_errors=True)
    args.work.mkdir(parents=True, exist_ok=True)
    spec = args.work / "prohori.spec"
    spec.write_text(specification(sys.platform), encoding="utf-8")
    places = ["--distpath", str(args.dist), "--workpath", str(args.work)]
    pyinstaller.run(["--noconfirm", "--clean", *places, str(spec)])
    if not result.is_dir():
        print(f"the build did not produce {result}", file=sys.stderr)
        return 1
    service = args.dist / "prohori-service"
    if service.is_dir():  # Windows: made by scripts/build_service.py, started by the app's button
        shutil.copytree(service, result / "service")
    size = sum(f.stat().st_size for f in result.rglob("*") if f.is_file() and not f.is_symlink())
    print(f"{result}: {size / 1e6:.0f} MB")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
