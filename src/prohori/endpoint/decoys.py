# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Decoy files that nobody has a reason to touch (step 64b, ADR-0122).

A few small hidden files lie among the user's own. A program that encrypts everything it finds
rewrites or deletes them too, and Sysmon tells who did it (PRH-RANSOM-002). Their names carry
:data:`MARKER`, which is all the rule and Sysmon's configuration need to know: the service keeps no
list and writes nothing into users' folders.

They are placed and removed by the user's own command. Both go through a name without the marker
(renaming is not logged), so that placing and removing them raises no alert. A decoy's content
follows from its name, so a changed one can be told, and nothing else is ever removed.
"""

import contextlib
import ctypes
import hashlib
import os
import secrets
import sys
from collections.abc import Iterable
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

MARKER = "prohori-decoy"
#: Programs go through a folder by name from either end, so one is first and one is last.
NAMES = (f"!{MARKER}.docx", f"zz-{MARKER}.jpg")
SIZE = 24 * 1024
FOLDERS = ("Desktop", "Personal", "My Pictures")
_HIDDEN = 0x02
_NOTE = (
    "This file was placed by Prohori to notice ransomware. It holds nothing of yours. Do not open, "
    "change or delete it; remove it with: prohori decoys remove\r\n"
)


class State(StrEnum):
    INTACT = "intact"
    CHANGED = "changed"
    MISSING = "missing"


@dataclass(frozen=True)
class Decoy:
    path: Path
    state: State


def content(name: str) -> bytes:
    """What a decoy of this name holds: a note, then filler."""
    seed = hashlib.sha256(name.encode()).digest()
    body = _NOTE.encode()
    return (body + seed * (SIZE // len(seed) + 1))[:SIZE]


def user_folders() -> list[Path]:
    """The user's Desktop, Documents and Pictures, wherever Windows keeps them (OneDrive too)."""
    if sys.platform == "win32":
        import winreg

        key = r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders"
        found: list[Path] = []
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key) as handle:
            for name in FOLDERS:
                with contextlib.suppress(OSError):
                    value, _kind = winreg.QueryValueEx(handle, name)
                    found.append(Path(os.path.expandvars(str(value))))
        return found
    else:
        return [Path.home() / name for name in ("Desktop", "Documents", "Pictures")]


def state(path: Path) -> State:
    try:
        found = path.read_bytes() if path.stat().st_size == SIZE else b""
    except FileNotFoundError:
        return State.MISSING
    except OSError:
        return State.CHANGED
    return State.INTACT if found == content(path.name) else State.CHANGED


def look(folders: Iterable[Path]) -> list[Decoy]:
    """The decoys of these folders, also those that are missing."""
    return [
        Decoy(folder / name, state(folder / name))
        for folder in folders
        if folder.is_dir()
        for name in NAMES
    ]


def place(folder: Path) -> list[Path]:
    """Put the decoys that are missing into ``folder``; returns the new ones. A file that has the
    name already is left alone. ``OSError`` when Windows does not let this program write there."""
    made: list[Path] = []
    for name in NAMES:
        target = folder / name
        if target.exists():
            continue
        draft = folder / f".{secrets.token_hex(6)}.tmp"
        try:
            with draft.open("xb") as handle:
                handle.write(content(name))
            _hide(draft)
            draft.rename(target)
        finally:
            draft.unlink(missing_ok=True)
        made.append(target)
    return made


def remove(folder: Path) -> tuple[list[Path], list[Path]]:
    """Take the untouched decoys out of ``folder``: the removed ones, and the changed ones, which
    stay, because they may be evidence or somebody's file."""
    removed: list[Path] = []
    kept: list[Path] = []
    for name in NAMES:
        path = folder / name
        found = state(path)
        if found is State.CHANGED:
            kept.append(path)
        elif found is State.INTACT:
            draft = folder / f".{secrets.token_hex(6)}.tmp"
            path.rename(draft)
            draft.unlink()
            removed.append(path)
    return removed, kept


def _hide(path: Path) -> None:
    if sys.platform == "win32":
        ctypes.windll.kernel32.SetFileAttributesW(str(path), _HIDDEN)
