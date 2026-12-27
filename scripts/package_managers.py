# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Write the files winget, Scoop and Homebrew need to install the app of one version.

    python scripts/package_managers.py 2.0.0 --files packed --out .

``--files`` holds the released files; their SHA-256 sums go into what is written. In the root of
this repository ``bucket/`` is a bucket of Scoop and ``Casks/`` a tap of Homebrew, so neither needs
a repository of its own. The files for winget go to ``winget/`` and from there, by the owner, to
microsoft/winget-pkgs.
"""

import argparse
import hashlib
import json
import re
from pathlib import Path

HOME = "https://github.com/UtshaBasak/Prohori"
RELEASES = f"{HOME}/releases/download"
IDENTIFIER = "UtshaBasak.Prohori"
SHORT = "Local security assistant that explains attacks and stops them"
LONG = (
    "Prohori watches your PC and your AI coding agents for attacks, explains in everyday words "
    "what happened, and stops what you let it stop. It works offline."
)
SETUP = "prohori-setup-windows-x64.exe"
PORTABLE = "prohori-portable-windows-x64.zip"
MACS = {"arm": "prohori-macos-arm64.dmg", "intel": "prohori-macos-x64.dmg"}
#: The AppId of packaging/windows.iss, as Windows lists the installed program.
PRODUCT = "{6E0B3C0F-6B0C-4C0E-9B57-0C7C3E1D9A42}_is1"
SCHEMA = "1.12.0"
VERSION = re.compile(r"\d+\.\d+\.\d+")


def digest(path: Path) -> str:
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def winget(version: str, base: str, setup: str) -> dict[str, str]:
    """The three files of winget, by name. ``setup``: the sum of the installer."""

    def one(kind: str, text: str) -> str:
        schema = f"https://aka.ms/winget-manifest.{kind}.{SCHEMA}.schema.json"
        return (
            f"# yaml-language-server: $schema={schema}\n\n"
            f"PackageIdentifier: {IDENTIFIER}\nPackageVersion: {version}\n{text}"
            f"ManifestType: {kind}\nManifestVersion: {SCHEMA}\n"
        )

    installer = f"""\
InstallerType: inno
Scope: machine
ElevationRequirement: elevatesSelf
UpgradeBehavior: install
InstallerSwitches:
  Custom: /TASKS=terminal
MinimumOSVersion: 10.0.17763.0
ProductCode: '{PRODUCT}'
Installers:
- Architecture: x64
  InstallerUrl: {base}/{SETUP}
  InstallerSha256: {setup.upper()}
"""
    locale = f"""\
PackageLocale: en-US
Publisher: Utsha Basak
PublisherUrl: https://github.com/UtshaBasak
PublisherSupportUrl: {HOME}/issues
PackageName: Prohori
PackageUrl: {HOME}
License: PolyForm Strict 1.0.0
LicenseUrl: {HOME}/blob/main/LICENSE
ShortDescription: {SHORT}
Description: {LONG}
Tags:
- security
- offline
- log-analysis
- ai-agents
ReleaseNotesUrl: {HOME}/releases/tag/v{version}
"""
    return {
        f"{IDENTIFIER}.yaml": one("version", "DefaultLocale: en-US\n"),
        f"{IDENTIFIER}.installer.yaml": one("installer", installer),
        f"{IDENTIFIER}.locale.en-US.yaml": one("defaultLocale", locale),
    }


def scoop(version: str, base: str, portable: str) -> str:
    data = {
        "version": version,
        "description": SHORT,
        "homepage": HOME,
        "license": {"identifier": "PolyForm-Strict-1.0.0", "url": f"{HOME}/blob/main/LICENSE"},
        "notes": "To have Prohori watch this PC, open it and click Turn on protection.",
        "architecture": {"64bit": {"url": f"{base}/{PORTABLE}", "hash": portable}},
        "extract_dir": "Prohori",
        "bin": "prohori.exe",
        "shortcuts": [["prohori-desktop.exe", "Prohori"]],
        "checkver": "github",
        "autoupdate": {"architecture": {"64bit": {"url": f"{RELEASES}/v$version/{PORTABLE}"}}},
    }
    return json.dumps(data, indent=4) + "\n"


def cask(version: str, base: str, sums: dict[str, str]) -> str:
    """Homebrew's file: the app, and ``prohori`` for the terminal out of the same download."""
    link = base.replace(version, "#{version}")
    return f'''\
cask "prohori" do
  arch arm: "arm64", intel: "x64"

  version "{version}"
  sha256 arm:   "{sums["arm"]}",
         intel: "{sums["intel"]}"

  url "{link}/prohori-macos-#{{arch}}.dmg"
  name "Prohori"
  desc "{SHORT}"
  homepage "{HOME}"

  livecheck do
    url :url
    strategy :github_latest
  end

  depends_on :macos

  app "Prohori.app"
  binary "#{{appdir}}/Prohori.app/Contents/MacOS/prohori"

  zap trash: "~/.config/prohori"

  caveats <<~EOS
    The Mac says that it cannot check the app, since Prohori has no paid certificate.
    Open System Settings, Privacy & Security, scroll down and click Open Anyway.
  EOS
end
'''


def write(version: str, files: Path, out: Path, base: str = "") -> list[Path]:
    """Write what the files in ``files`` allow: each system builds its own."""
    base = base or f"{RELEASES}/v{version}"
    texts: dict[Path, str] = {}
    if (files / SETUP).is_file():
        made = winget(version, base, digest(files / SETUP))
        texts |= {out / "winget" / version / name: text for name, text in made.items()}
    if (files / PORTABLE).is_file():
        texts[out / "bucket" / "prohori.json"] = scoop(version, base, digest(files / PORTABLE))
    macs = {kind: files / name for kind, name in MACS.items() if (files / name).is_file()}
    if macs:
        sums = {kind: digest(macs[kind]) if kind in macs else "0" * 64 for kind in MACS}
        texts[out / "Casks" / "prohori.rb"] = cask(version, base, sums)
    for path, text in texts.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
    return list(texts)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("version")
    parser.add_argument("--files", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    if not VERSION.fullmatch(args.version):
        parser.error(f"{args.version!r} is not a released version")
    missing = [n for n in (SETUP, PORTABLE, *MACS.values()) if not (args.files / n).is_file()]
    if missing:
        parser.error(f"missing in {args.files}: {', '.join(missing)}")
    for path in write(args.version, args.files, args.out):
        print(path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
