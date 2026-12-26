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
from prohori.endpoint.plainly import read_plain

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
_NOTE = re.compile(r'(?m)^[ \t]*XDG_(\w+)_DIR[ \t]*=[ \t]*"(\$HOME(?:/[^"\n]*)?|/[^"\n]*)"')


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
    try:
        # Root reads it, and the user may have put anything there: a pipe, a device, a link.
        data = read_plain(str(path / ".config" / "user-dirs.dirs"), MAX_NOTES)
    except OSError:
        data = b""
    for name, value in _NOTE.findall(data.decode("utf-8", "replace")):
        if ".." not in value.split("/"):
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
