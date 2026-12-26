# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Decoy files that nobody has a reason to touch (step 64b, ADR-0122; step 83a, ADR-0160).

A few small hidden files lie among the user's own. A program that encrypts everything it finds
rewrites or deletes them too, and Windows tells who did it (PRH-RANSOM-002).

- **Three in each folder.** One that sorts first and one that sorts last carry :data:`MARKER` in
  their names, which Sysmon's configuration knows. The third sorts before them and has an ordinary
  name picked from a list, so that a program that knows the marker is noticed as well.
- **False passwords and keys** (:data:`LURES`) lie where thieves look. Reading one is an alert
  (PRH-SPY-005).
- **Windows' own file auditing** (:func:`watch_fix`) tells every change in place and every reading,
  which Sysmon does not. The service finds the decoys by their names and content; there is no list
  a program could read.

They are placed and removed by the user's own command, never by the service. A decoy's content
follows from its name, so a changed one can be told, and nothing else is ever removed.
"""

import base64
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

from prohori.endpoint import moving
from prohori.endpoint.checkup import fixes as checkup
from prohori.endpoint.checkup.fixes import Fix, Setting
from prohori.endpoint.credentials import FILE_SYSTEM_GUID
from prohori.endpoint.plainly import read_plain

MARKER = "prohori-decoy"
#: Programs go through a folder by name from either end, so one is first and one is last.
NAMES = (f"!{MARKER}.docx", f"zz-{MARKER}.jpg")
#: The third one, as somebody might call a file that is to stay on top.
FIRST = tuple(
    f"!{number} {words}.{kind}"
    for number in ("01", "1")
    for words, kind in (
        ("Accounts", "xlsx"),
        ("Address list", "docx"),
        ("Bank letters", "docx"),
        ("Certificates", "pdf"),
        ("Contracts", "pdf"),
        ("Family photos", "jpg"),
        ("Insurance", "pdf"),
        ("Invoices", "xlsx"),
        ("Tax papers", "xlsx"),
        ("Work notes", "docx"),
    )
)
#: False passwords and keys: where they lie below the user's profile, and the folder that has to be
#: there already. Nothing on the PC reads files of these names.
LURES = (
    (r"Documents\Passwords old.txt", ""),
    (r".ssh\id_rsa_old", ".ssh"),
    (r".aws\credentials.old", ".aws"),
)
FIX_ID = "decoy-watch"
HIDDEN_NAMES = ".hidden"
SIZE = 24 * 1024
FOLDERS = ("Desktop", "Personal", "My Pictures")
#: Hidden, and left out by Windows' search.
_ATTRIBUTES = 0x02 | 0x2000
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


def lure_content(name: str) -> bytes:
    """False passwords and keys that open nothing; the same for the same name."""
    seed = hashlib.sha256(b"prohori lure " + name.encode()).digest()
    word = base64.b64encode(seed).decode("ascii")
    if name.startswith("id_rsa"):
        parts = (hashlib.sha512(seed + bytes([n])).digest() for n in range(18))
        body = base64.b64encode(b"".join(parts))
        rows = [body[n : n + 70].decode("ascii") for n in range(0, len(body), 70)]
        kind = " ".join(("OPENSSH", "PRIVATE", "KEY"))
        return "\n".join((f"-----BEGIN {kind}-----", *rows, f"-----END {kind}-----", "")).encode()
    if name.startswith("credentials"):
        key = "AKIA" + "".join(c for c in word.upper() if c.isalnum())[:16]
        return (
            f"[default]\naws_access_key_id = {key}\naws_secret_access_key = {(word * 2)[:40]}\n"
        ).encode()
    return (f"mail    {word[:12]}\r\nbank    {word[12:24]}\r\nrouter  {word[24:34]}\r\n").encode()


def lures(home: Path, documents: Path | None = None) -> list[Path]:
    """Where the false passwords belong on this PC. ``documents``: where Documents really is."""
    found = []
    for place, needs in LURES:
        folder, _, name = place.rpartition("\\")
        base = documents if folder == "Documents" and documents is not None else home / folder
        if (home / needs).is_dir() and base.is_dir():
            found.append(base / name)
    return found


def lure_state(path: Path) -> State:
    """By name and size only: opening it would be an alert."""
    try:
        size = path.stat().st_size
    except OSError:
        return State.MISSING
    return State.INTACT if size == len(lure_content(path.name)) else State.CHANGED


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
        from prohori.endpoint.homes import home_of

        return home_of(Path.home()).with_decoys


def user_documents() -> Path | None:
    """Where the user's Documents really are."""
    if sys.platform == "win32":
        return next((f for f in user_folders() if f.name.casefold() == "documents"), None)
    else:
        from prohori.endpoint.homes import DOCUMENTS, home_of

        return home_of(Path.home()).folders.get(DOCUMENTS)


def state(path: Path) -> State:
    try:
        found = read_plain(str(path), SIZE + 1)  # as the service: no link, no pipe, no more
    except FileNotFoundError:
        return State.MISSING
    except OSError:
        return State.CHANGED
    return State.INTACT if found == content(path.name) else State.CHANGED


def disturbed(path: Path) -> bool:
    """Whether a file named like a decoy was one: it is changed or gone, while another of its folder
    still is as :func:`place` wrote it. A name alone says nothing; anybody can put such a file into
    an archive or a repository, and whoever unpacks it has done nothing."""
    if state(path) is State.INTACT:
        return False
    return any(
        state(path.with_name(name)) is State.INTACT
        for name in (*NAMES, *FIRST)
        if name != path.name
    )


def look(folders: Iterable[Path]) -> list[Decoy]:
    """The decoys of these folders, also those that are missing."""
    found = []
    for folder in folders:
        if folder.is_dir():
            first = front(folder)
            there = State.MISSING if first is None else State.INTACT
            found.append(Decoy(first or folder / FIRST[0], there))
            found += [Decoy(folder / name, state(folder / name)) for name in NAMES]
    return found


def front(folder: Path) -> Path | None:
    """The decoy that sorts first. A file of the user's own with such a name is not one."""
    paths = (folder / name for name in FIRST)
    return next((path for path in paths if state(path) is State.INTACT), None)


def place(folder: Path) -> list[Path]:
    """Put the decoys that are missing into ``folder``; returns the new ones. A file that has the
    name already is left alone. ``OSError`` when Windows does not let this program write there."""
    made: list[Path] = []
    free = [name for name in FIRST if not (folder / name).exists()]
    more = [] if front(folder) is not None or not free else [secrets.choice(free)]
    names = [*more, *NAMES]
    for name in names:
        target = folder / name
        if target.exists():
            continue
        _write(target, content(name))
        made.append(target)
    _leave_out(folder, add=[path.name for path in made])
    return made


def place_lures(paths: Iterable[Path]) -> list[Path]:
    """Write the false passwords and keys that are missing."""
    made = [path for path in paths if not path.exists()]
    for path in made:
        _write(path, lure_content(path.name))
    return made


def _write(target: Path, data: bytes) -> None:
    draft = target.with_name(f".{secrets.token_hex(6)}.tmp")
    try:
        with draft.open("xb") as handle:
            handle.write(data)
        _hide(draft)
        moving.rename(draft, target)
    finally:
        draft.unlink(missing_ok=True)


def _take_away(path: Path) -> None:
    """Under another name first: the service knows it, so that this is no alarm (on Linux)."""
    draft = path.with_name(f".{secrets.token_hex(6)}.tmp")
    moving.rename(path, draft)
    draft.unlink()


def remove(folder: Path) -> tuple[list[Path], list[Path]]:
    """Take the untouched decoys out of ``folder``: the removed ones, and the changed ones, which
    stay, because they may be evidence or somebody's file."""
    removed: list[Path] = []
    kept: list[Path] = []
    for path in (front(folder), *(folder / name for name in NAMES)):
        if path is None:
            continue
        found = state(path)
        if found is State.CHANGED:
            kept.append(path)
        elif found is State.INTACT:
            _take_away(path)
            removed.append(path)
    _leave_out(folder, take=[path.name for path in removed])
    return removed, kept


def remove_lures(paths: Iterable[Path]) -> tuple[list[Path], list[Path]]:
    """Take the false passwords away; one of another size stays, like a changed decoy."""
    removed: list[Path] = []
    kept: list[Path] = []
    for path in paths:
        found = lure_state(path)
        if found is State.INTACT:
            _take_away(path)
            removed.append(path)
        elif found is State.CHANGED:
            kept.append(path)
    return removed, kept


# ---------------------------------------------------------------------- what the service looks for


class Kind(StrEnum):
    DECOY = "decoy"
    LURE = "lure"


def find(home: Path, folders: Iterable[Path], documents: Path | None = None) -> dict[str, Kind]:
    """Every decoy and lure of one user, by path in lower case."""
    chosen = list(folders)
    found = {
        str(decoy.path).casefold(): Kind.DECOY
        for decoy in look(chosen)
        if decoy.state is not State.MISSING
    }
    if documents is None:
        documents = next((f for f in chosen if f.name.casefold() == "documents"), None)
    for path in lures(home, documents):
        if lure_state(path) is not State.MISSING:
            found[str(path).casefold()] = Kind.LURE
    return found


def watch_fix() -> Fix:
    """Have Windows record who changes or reads them: one more undoable fix of the service."""
    return Fix(
        FIX_ID,
        "Have Windows record which programs change your decoy files or open the false passwords.",
        (
            Setting(checkup.Kind.AUDIT, FILE_SYSTEM_GUID, None, "Audit File System"),
            Setting(checkup.Kind.DECOYS, "%PROFILE%", True, "Audit marks on the decoy files"),
        ),
        recheck=False,
    )


def _leave_out(folder: Path, *, add: Iterable[str] = (), take: Iterable[str] = ()) -> None:
    """Linux' file managers do not show the names that the file ``.hidden`` of a folder lists. The
    lines of the user stay."""
    if os.name != "posix":
        return
    notes = folder / HIDDEN_NAMES
    with contextlib.suppress(OSError, UnicodeDecodeError):  # then they are only seen
        before = notes.read_text(encoding="utf-8").splitlines() if notes.exists() else []
        gone = {*add, *take}
        after = [*(line for line in before if line not in gone), *add]
        if after == before:
            return
        if after:
            notes.write_text("\n".join(after) + "\n", encoding="utf-8")
        else:
            notes.unlink()


def _hide(path: Path) -> None:
    if sys.platform == "win32":
        ctypes.windll.kernel32.SetFileAttributesW(str(path), _ATTRIBUTES)
