# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Whose folders with documents there are on a Linux PC (step 91b).

A desktop calls them by names in the user's language and notes the names in
``~/.config/user-dirs.dirs``; ``Dokumente`` instead of ``Documents``, for example.
"""

import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

from prohori.endpoint.lookback.places_linux import accounts

DESKTOP, DOCUMENTS, PICTURES = "DESKTOP", "DOCUMENTS", "PICTURES"
#: What the folders are called when nothing is noted, in the order they are used.
FOLDERS = {
    DESKTOP: "Desktop",
    DOCUMENTS: "Documents",
    PICTURES: "Pictures",
    "MUSIC": "Music",
    "VIDEOS": "Videos",
    "DOWNLOAD": "Downloads",
    "TEMPLATES": "Templates",
    "PUBLICSHARE": "Public",
}
#: The ones that get decoys.
WITH_DECOYS = (DESKTOP, DOCUMENTS, PICTURES)
MAX_NOTES = 64 * 1024
_NOTE = re.compile(r'(?m)^\s*XDG_(\w+)_DIR\s*=\s*"(\$HOME(?:/[^"\n]*)?|/[^"\n]*)"')


@dataclass(frozen=True)
class Home:
    path: Path
    #: By their names in :data:`FOLDERS`; only those that are there.
    folders: dict[str, Path] = field(default_factory=dict)

    @property
    def with_decoys(self) -> list[Path]:
        return [self.folders[name] for name in WITH_DECOYS if name in self.folders]


def home_of(path: Path) -> Home:
    """The folders of the user whose home is ``path``."""
    noted: dict[str, Path] = {}
    file = path / ".config" / "user-dirs.dirs"
    try:
        text = file.read_text(encoding="utf-8") if file.stat().st_size <= MAX_NOTES else ""
    except (OSError, UnicodeDecodeError):
        text = ""
    for name, value in _NOTE.findall(text):
        noted[name] = Path(value.replace("$HOME", str(path), 1))
    folders = {}
    for name, usual in FOLDERS.items():
        folder = noted.get(name, path / usual)
        # A folder that is switched off is noted as the home itself.
        if folder != path and path in folder.parents and folder.is_dir():
            folders[name] = folder
    return Home(path, folders)


def homes(passwd: Path = Path("/etc/passwd")) -> Iterator[Home]:
    """The homes of everybody who can sign in."""
    try:
        known = accounts(passwd.read_text(encoding="utf-8", errors="replace"))
    except OSError:
        return
    for account in known:
        home = Path(account.home)
        if account.person and account.has_shell and account.number and home.is_dir():
            yield home_of(home)
