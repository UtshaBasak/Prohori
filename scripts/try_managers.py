# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Install and remove Prohori with winget, Scoop and Homebrew, from the files just built.

The files come from a server on this machine, since nothing is released yet. It changes the computer
it runs on, so it runs on GitHub's throw-away machines only.

    python scripts/try_managers.py 2.0.0 packed
"""

import argparse
import functools
import http.server
import json
import os
import platform
import shutil
import sys
import tempfile
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts.package_managers import write
from scripts.try_installer import APP, call, check, gone, machine_path

#: What winget ends with when it has only warnings about a manifest (0x8A150028).
VALID_WITH_WARNINGS = 0x8A150028


def serve(folder: Path) -> str:
    """Hand out the files of ``folder`` on this machine only; the address."""
    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(folder))
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return f"http://127.0.0.1:{server.server_port}"


def answers(cli: Path | str, version: str) -> None:
    said = call(cli, "--version")
    check(said.strip() == f"prohori {version}", said)


def fetch_by_itself() -> None:
    """Have winget download by itself. The Windows service it usually asks cannot reach a server on
    the same machine, and waits for it for ever."""
    own = Path(os.environ["LOCALAPPDATA"])
    places = [p / "LocalState" for p in own.glob("Packages/Microsoft.DesktopAppInstaller_*")]
    for place in [*places, own / "Microsoft" / "WinGet" / "Settings"]:
        place.mkdir(parents=True, exist_ok=True)
        text = json.dumps({"network": {"downloader": "wininet"}})
        (place / "settings.json").write_text(text, encoding="utf-8")


def what_it_waits_for() -> None:
    """The windows that are open, and the end of winget's own log."""
    show = "Get-Process | Where-Object MainWindowTitle | Format-Table Id, Name, MainWindowTitle"
    print(call("powershell", "-NoProfile", "-Command", show))
    print(call("tasklist", "/FO", "CSV", "/NH")[-3000:])
    own = Path(os.environ["LOCALAPPDATA"])
    logs = [
        *own.glob("Packages/Microsoft.DesktopAppInstaller_*/LocalState/DiagOutputDir/*.log"),
        *Path(tempfile.gettempdir()).glob("WinGet/defaultState/*.log"),
    ]
    for log in sorted(logs, key=lambda p: p.stat().st_mtime)[-2:]:
        print(f"== {log.name}\n{log.read_text(encoding='utf-8', errors='replace')[-5000:]}")


def with_winget(version: str, files: Path, made: Path) -> None:
    folder = made / "winget" / version
    fetch_by_itself()
    quiet = ("--disable-interactivity",)
    call("winget", "--version")
    # Its version on these machines does not know the header of this schema yet and warns of it.
    call("winget", "validate", "--manifest", folder, *quiet, codes=(0, VALID_WITH_WARNINGS))
    call("winget", "settings", "--enable", "LocalManifestFiles")
    agreed = ("--accept-package-agreements", "--accept-source-agreements")
    # Windows asks before it opens a file from an unknown server, in a window nobody sees here. From
    # winget's own source, which it trusts, it does not ask.
    os.environ["SEE_MASK_NOZONECHECKS"] = "1"
    try:
        call(
            "winget", "install", "--manifest", folder, "--silent", *agreed, *quiet, "--verbose-logs"
        )
    except SystemExit:
        what_it_waits_for()
        raise
    place = APP
    answers(place / "prohori.exe", version)
    check(str(place) in machine_path().split(";"), "winget gives the command prohori")
    call("winget", "uninstall", "--manifest", folder, "--silent", agreed[1], *quiet)
    gone(place)


def with_scoop(version: str, files: Path, made: Path) -> None:
    # Scoop is a set of PowerShell scripts; the workflow has installed it.
    root = Path(os.environ.get("SCOOP") or Path.home() / "scoop")
    scoop = root / "shims" / "scoop.cmd"
    call(scoop, "install", made / "bucket" / "prohori.json")
    answers(root / "shims" / "prohori.exe", version)
    menu = Path(os.environ["APPDATA"], "Microsoft/Windows/Start Menu/Programs/Scoop Apps")
    check((menu / "Prohori.lnk").is_file(), "the app is in the Start menu")
    call(scoop, "uninstall", "prohori")
    gone(root / "apps" / "prohori")


def with_homebrew(version: str, files: Path, made: Path) -> None:
    call("brew", "tap-new", "--no-git", "prohori/try")
    tap = Path(call("brew", "--repository", "prohori/try").strip())
    there = tap / "Casks" / "prohori.rb"
    there.parent.mkdir(exist_ok=True)
    name = "prohori/try/prohori"
    # First as it will be released: is it written as Homebrew wants it?
    (released,) = write(version, files, made / "released")
    shutil.copy(released, there)
    call("brew", "trust", "--cask", name)
    call("brew", "style", there)
    call("brew", "audit", "--cask", name)
    shutil.copy(made / "Casks" / "prohori.rb", there)
    call("brew", "install", "--cask", name)
    prefix = Path(call("brew", "--prefix").strip())
    answers(prefix / "bin" / "prohori", version)
    app = Path("/Applications/Prohori.app")
    check(app.is_dir(), "the app is in Applications")
    call("brew", "uninstall", "--cask", name)
    gone(app)
    call("brew", "untap", "prohori/try")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("version")
    parser.add_argument("packed", type=Path)
    args = parser.parse_args(argv)
    if os.environ.get("GITHUB_ACTIONS") != "true":
        print("this installs and removes programs; it runs on GitHub only", file=sys.stderr)
        return 2
    files = args.packed.absolute()
    made = Path(tempfile.mkdtemp())
    write(args.version, files, made, serve(files))
    if platform.system() == "Windows":
        with_winget(args.version, files, made)
        with_scoop(args.version, files, made)
    else:
        with_homebrew(args.version, files, made)
    print("installed and removed with the package managers")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
