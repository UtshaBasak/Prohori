# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""What winget, Scoop and Homebrew are told. They install it for real in the workflow of the app."""

import hashlib
import json
import re
from pathlib import Path

import pytest
import yaml

from scripts import package_managers as managers
from scripts import try_managers

ROOT = Path(__file__).resolve().parents[2]
LINK = "https://github.com/UtshaBasak/Prohori/releases/download/v9.8.7"
ALL = (managers.SETUP, managers.PORTABLE, *managers.MACS.values())


@pytest.fixture
def files(tmp_path: Path) -> Path:
    folder = tmp_path / "packed"
    folder.mkdir()
    for name in ALL:
        (folder / name).write_bytes(name.encode())
    return folder


def _sum(name: str) -> str:
    return hashlib.sha256(name.encode()).hexdigest()


def test_everything_is_written_for_a_release(files: Path, tmp_path: Path) -> None:
    assert managers.main(["9.8.7", "--files", str(files), "--out", str(tmp_path)]) == 0
    folder = tmp_path / "winget" / "9.8.7"
    parts = [yaml.safe_load(p.read_text(encoding="utf-8")) for p in sorted(folder.iterdir())]
    assert {p["ManifestType"] for p in parts} == {"installer", "defaultLocale", "version"}
    assert {(p["PackageIdentifier"], p["PackageVersion"]) for p in parts} == {
        ("UtshaBasak.Prohori", "9.8.7")
    }
    (installer,) = next(p for p in parts if p["ManifestType"] == "installer")["Installers"]
    assert installer["InstallerUrl"] == f"{LINK}/{managers.SETUP}"
    assert installer["InstallerSha256"] == _sum(managers.SETUP).upper()
    scoop = json.loads((tmp_path / "bucket" / "prohori.json").read_text(encoding="utf-8"))
    assert scoop["architecture"]["64bit"] == {
        "url": f"{LINK}/{managers.PORTABLE}",
        "hash": _sum(managers.PORTABLE),
    }
    renewed = scoop["autoupdate"]["architecture"]["64bit"]["url"].replace("$version", "9.8.7")
    assert renewed == scoop["architecture"]["64bit"]["url"]
    cask = (tmp_path / "Casks" / "prohori.rb").read_text(encoding="utf-8")
    assert f'url "{LINK.replace("9.8.7", "#{version}")}/prohori-macos-#{{arch}}.dmg"' in cask
    assert all(_sum(name) in cask for name in managers.MACS.values())


@pytest.mark.parametrize("version", ["9.8", "v9.8.7", "9.8.7rc1", "9.8.7 "])
def test_only_a_released_version_with_all_its_files(
    files: Path, tmp_path: Path, version: str
) -> None:
    words = ["--files", str(files), "--out", str(tmp_path)]
    with pytest.raises(SystemExit):
        managers.main([version, *words])
    (files / managers.MACS["intel"]).unlink()
    with pytest.raises(SystemExit):
        managers.main(["9.8.7", *words])
    assert not (tmp_path / "Casks").exists()


def test_one_system_writes_its_own_part(files: Path, tmp_path: Path) -> None:
    for name in ALL:
        if name != managers.MACS["arm"]:
            (files / name).unlink()
    (made,) = managers.write("9.8.7", files, tmp_path, "http://127.0.0.1:5")
    assert "0" * 64 in made.read_text(encoding="utf-8")


def test_the_names_are_those_that_are_built() -> None:
    installer = (ROOT / "packaging" / "windows.iss").read_text(encoding="utf-8")
    assert f"OutputBaseFilename={managers.SETUP.removesuffix('.exe')}\n" in installer
    assert f"AppId={{{managers.PRODUCT.removesuffix('_is1')}\n" in installer
    pack = (ROOT / "packaging" / "pack.sh").read_text(encoding="utf-8")
    systems = (ROOT / ".github" / "workflows" / "app.yml").read_text(encoding="utf-8")
    assert "prohori-portable-$name.zip" in pack
    assert "prohori-$name.dmg" in pack
    assert {"windows-x64", "macos-arm64", "macos-x64"} <= set(
        re.findall(r"name: ([\w-]+), os:", systems)
    )


def test_nothing_is_installed_here(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    assert try_managers.main(["9.8.7", str(tmp_path)]) == 2


def test_the_app_is_put_where_only_administrators_may_change_it() -> None:
    """The app starts the service that lies beside it as administrator (ADR-0210)."""
    installer = (ROOT / "packaging" / "windows.iss").read_text(encoding="utf-8")
    # The administrators' group owns every file, and the rights come from Program Files again.
    assert "Icacls('/setowner *S-1-5-32-544') and Icacls('/reset')" in installer
    assert "\nPrivilegesRequired=admin\n" in installer
    assert "\nDefaultDirName={autopf}\\Prohori App\n" in installer  # not the service's own folder
    assert "\nDisableDirPage=yes\n" in installer
    assert "HKCU, Settings" not in installer
    assert (
        "Scope: machine\n" in managers.winget("9.8.7", "", "")["UtshaBasak.Prohori.installer.yaml"]
    )
