#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Before a release is made on GitHub: is every file there that the documents promise?

python scripts/release_files.py dist 2.0.0
"""

import argparse
import sys
from pathlib import Path

#: Every release has these; ``{version}`` stands for its number.
WANTED = (
    "prohori-{version}-py3-none-any.whl",
    "prohori-{version}.tar.gz",
    "prohori-{version}.intoto.jsonl",
    "prohori-{version}.cdx.json",
    "prohori-image-{version}-amd64.cdx.json",
    "prohori-service-windows-x64.zip",
    "prohori-setup-windows-x64.exe",
    "prohori-portable-windows-x64.zip",
    "prohori-macos-arm64.dmg",
    "prohori-macos-x64.dmg",
    "prohori-linux-x64.AppImage",
    "prohori-portable-linux-x64.tar.gz",
    "prohori-chrome.zip",
    "prohori-vscode.vsix",
)
#: One of these: the signed one, or as long as Mozilla has not signed it, the other.
FIREFOX = ("prohori-firefox.xpi", "prohori-firefox.zip")


def check(folder: Path, version: str) -> tuple[list[str], list[str]]:
    """What is missing, and what nobody asked for."""
    there = {p.name for p in folder.iterdir() if p.is_file() and p.stat().st_size > 0}
    wanted = {name.format(version=version) for name in WANTED}
    missing = sorted(wanted - there)
    if not there & set(FIREFOX):
        missing.append(" or ".join(FIREFOX))
    return missing, sorted(there - wanted - set(FIREFOX))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("folder", type=Path)
    parser.add_argument("version")
    args = parser.parse_args(argv)
    missing, more = check(args.folder, args.version)
    for name in missing:
        print(f"missing: {name}")
    for name in more:
        print(f"not expected: {name}")
    if (args.folder / "prohori-firefox.zip").is_file():
        print("prohori-firefox.zip is not signed by Mozilla: Firefox will not install it")
    print("every file is there" if not missing and not more else "do not release it like this")
    return 1 if missing or more else 0


if __name__ == "__main__":
    sys.exit(main())
