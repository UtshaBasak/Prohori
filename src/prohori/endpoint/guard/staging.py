# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Deletes that can be taken back: the staging folder, and when a delete goes there.

``prohori guard rm`` moves what an agent deletes into a staging folder instead of deleting it;
``prohori guard restore ID`` moves it back. A move is only ever a rename on the same drive:
nothing is copied, so staging is instant, takes no extra space, never follows a link or junction
into what it points to, and a file comes back byte for byte. What cannot be renamed (another
drive without a staging folder, a file in use) is not staged and not deleted, and the command
says so.

- Staging root: ``~/.prohori/guard/staging`` in the user's home folder, one folder per staging
  with a ``manifest.json``.
- A path on another drive goes to ``.prohori-staging`` at the top of that drive, so a large
  folder never lands on the system drive; the manifest stays in the staging root.
- The manifest is written before the first move and after each one, so a staging cut short can
  still be restored.

The hook decides when a delete is rewritten to ``prohori guard rm`` (:func:`plan`): only a
single, fully read delete command (``rm``, ``Remove-Item``, ``rd``, ``del``) whose every target
resolves, with wildcards expanded within limits.
"""

# Paths stay strings on purpose: os.path.abspath does not follow links (Path.resolve does),
# and every move is a plain rename (:mod:`moving`).
# ruff: noqa: PTH100, PTH112, PTH114, PTH116, PTH120, PTH207

import glob
import json
import os
import re
import secrets
import shutil
import time
from collections.abc import Collection, Iterator
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from prohori.endpoint import moving
from prohori.endpoint.guard.classify import classify, takes_part
from prohori.endpoint.guard.model import PathKind
from prohori.endpoint.guard.paths import (
    STAGING_FOLDER,
    Environment,
    has_wildcard,
    native_path,
    real_folder,
    redirected,
    unescape,
)
from prohori.endpoint.guard.shell import Shell, parse
from prohori.endpoint.pwsh import quoted

FORMAT = "prohori.guard-staging/1"
#: Folders tools rebuild on their own; their files do not count towards bulk deletes.
REBUILDABLE = frozenset(
    {
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".tox",
        ".nox",
        "htmlcov",
        "dist",
        "build",
        "target",
        ".next",
        ".nuxt",
        ".parcel-cache",
        ".gradle",
        ".turbo",
        ".hypothesis",
        ".cache",
    }
)
#: Wildcards are expanded into at most this many paths, and the rewritten command stays under
#: this many characters (Windows allows 32,767 for a whole command line).
MAX_EXPANDED = 500
MAX_COMMAND_CHARS = 24_000
#: Counting stops after this long or this many folders, and the delete counts as bulk, so a
#: deep tree cannot make the hook time out.
MAX_COUNT_SECONDS = 1.0
MAX_COUNT_FOLDERS = 20_000
#: Programs whose deletes are rewritten.
_DELETERS = frozenset({"rm", "remove-item", "rd", "rmdir", "del", "erase", "unlink"})


class StagingError(Exception):
    """A staging cannot be read or changed; the message says why."""


def default_root() -> Path:
    """The guard's state in this user's home folder: ``~/.prohori/guard``.

    Not under ``AppData``: Python from the Microsoft Store writes there into its own package
    folder instead, where the agent's shells and the guard's protected areas would not find it.
    """
    return Path.home() / ".prohori" / "guard"


# ---------------------------------------------------------------- counting


def count_files(pattern: str, limit: int) -> int:
    """Files under ``pattern`` (a path or wildcard), stopping once more than ``limit`` are seen.

    Links and junctions are counted as one file and never followed; rebuildable folders are
    skipped.
    """
    total = 0
    for path in _matches(pattern):
        total += _count(Path(path), limit - total)
        if total > limit:
            break
    return total


def _matches(pattern: str) -> list[str]:
    if any(c in pattern for c in "*?["):
        return glob.glob(pattern)[: MAX_EXPANDED + 1]
    return [pattern]


def _count(path: Path, budget: int) -> int:
    if path.name in REBUILDABLE:
        return 0
    try:
        if path.is_symlink() or _is_junction(path) or not path.is_dir():
            return 1 if path.exists() or path.is_symlink() else 0
    except OSError:
        return 0
    total = 0
    deadline = time.monotonic() + MAX_COUNT_SECONDS
    for folders, (_root, dirs, files) in enumerate(os.walk(path, followlinks=False), start=1):
        dirs[:] = [d for d in dirs if d not in REBUILDABLE]
        total += len(files)
        if total > budget:
            break
        if folders > MAX_COUNT_FOLDERS or time.monotonic() > deadline:
            return budget + 1  # too large to count quickly: treat it as a bulk delete
    return total


def _is_junction(path: Path) -> bool:
    isjunction = getattr(os.path, "isjunction", None)  # Python 3.12+
    return bool(isjunction(path)) if isjunction else False


# ---------------------------------------------------------------- the rewrite plan


@dataclass(frozen=True)
class Plan:
    """What ``prohori guard rm`` will move instead of the agent's delete."""

    paths: tuple[str, ...]
    recursive: bool


def plan(text: str, shell: Shell, env: Environment) -> Plan | None:
    """The staging for a delete command line, or ``None`` when it is not a plain delete.

    A plain delete is one command (no pipes, redirections, ``cd`` or other commands), from a
    deleting program, with nothing else the guard objects to, whose targets all resolve. Wildcards
    are expanded the way bash and PowerShell would (no hidden names for ``*``) within limits.
    """
    commands = parse(text, shell)
    if len(commands) != 1:
        return None
    command = commands[0]
    if command.opaque or command.writes or command.piped_from:
        return None
    result = classify(commands)
    if result.findings or not result.paths:
        return None
    if any(op.kind is not PathKind.DELETE for op in result.paths):
        return None
    if command.name not in _DELETERS and command.name != "ri":
        return None
    if takes_part(command):
        return None  # staging its targets would move more than it deletes
    paths: list[str] = []
    for op in result.paths:
        resolved = env.pattern(op.pattern or op.target)
        if resolved is None:
            return None
        if has_wildcard(resolved) and shell is Shell.CMD:
            return None  # del *.tmp: cmd matches short names too
        expanded = _expand(resolved, shell)
        if expanded is None:
            return None
        paths.extend(_native(p, env) for p in expanded)
    unique = tuple(dict.fromkeys(paths))
    if (
        not unique
        or len(unique) > MAX_EXPANDED
        or sum(len(p) + 3 for p in unique) > MAX_COMMAND_CHARS
    ):
        return None
    return Plan(unique, any(op.recursive for op in result.paths))


def _native(path: str, env: Environment) -> str:
    """The resolved (lower-case) path with the letter case it has on disk, where it exists. A link
    or junction stays itself: it is what gets deleted, not what it points to."""
    return native_path(path) if env.windows else path


def _expand(pattern: str, shell: Shell) -> list[str] | None:
    """A pattern's matches: bash leaves out names starting with a dot, PowerShell does not. Without
    a match bash takes the pattern as the name."""
    name = unescape(pattern)
    if not has_wildcard(pattern):
        return [name]
    hidden = shell is Shell.POWERSHELL
    found = sorted(glob.glob(pattern, include_hidden=hidden))[: MAX_EXPANDED + 1]
    if not found and shell is Shell.BASH and os.path.lexists(name):
        return [name]
    return found or None


def command_for(plan_: Plan, shell: Shell, python: str, session: str) -> str:
    """The command line that runs ``prohori guard rm`` for ``plan_`` in ``shell``.

    Every word is quoted. PowerShell gets ``& 'python' ...`` with ``''`` for a quote; bash
    (Git Bash on Windows) gets forward slashes, which Git Bash passes to Windows programs
    unchanged, and ``'\\''`` for a quote. Missing paths are skipped (``-f``), as ``rm -rf``
    and ``Remove-Item -Force`` would.
    """
    words = [python, "-P", "-m", "prohori", "guard", "rm", "--literal", "-f"]
    if plan_.recursive:
        words.append("-r")
    words += ["--session", session, *plan_.paths]
    if shell is Shell.POWERSHELL:
        return "& " + " ".join(map(quoted, words))
    return " ".join("'" + w.replace("\\", "/").replace("'", "'\\''") + "'" for w in words)


# ---------------------------------------------------------------- the store


@dataclass
class Item:
    original: str
    stored: str
    kind: str  # "file" or "folder"
    files: int = 0
    bytes: int = 0
    state: str = "pending"  # pending, staged, failed, restored, purged
    error: str = ""
    #: The folder it was in, links followed: a restore must reach the same one.
    parent: str = ""


@dataclass
class Staging:
    id: str
    created: str
    session: str
    cwd: str
    items: list[Item] = field(default_factory=list)

    @property
    def state(self) -> str:
        states = {i.state for i in self.items}
        if not states:
            return "nothing staged"
        if states <= {"restored"}:
            return "restored"
        if states <= {"purged", "restored", "failed"} and "purged" in states:
            return "purged"
        if "staged" in states:
            return "staged" if states <= {"staged"} else "partly staged"
        return "nothing staged"

    @property
    def files(self) -> int:
        return sum(i.files for i in self.items if i.state == "staged")

    @property
    def bytes(self) -> int:
        return sum(i.bytes for i in self.items if i.state == "staged")


class Store:
    """Stagings under one root; every change is written to the manifest at once."""

    def __init__(self, root: Path | None = None) -> None:
        self.root = (root or default_root()) / "staging"

    # reading

    def _manifest(self, staging_id: str) -> Path:
        if not re.fullmatch(r"[0-9]{8}T[0-9]{6}Z-[0-9a-f]{6}", staging_id):
            msg = f"{staging_id!r} is not a staging id (prohori guard staged lists them)"
            raise StagingError(msg)
        return self.root / staging_id / "manifest.json"

    def get(self, staging_id: str) -> Staging:
        file = self._manifest(staging_id)
        try:
            data = json.loads(file.read_text(encoding="utf-8"))
        except FileNotFoundError:
            msg = f"no staging {staging_id}"
            raise StagingError(msg) from None
        except (OSError, ValueError) as exc:
            msg = f"the manifest of {staging_id} cannot be read ({exc})"
            raise StagingError(msg) from None
        return _from_dict(data)

    def stagings(self) -> list[Staging]:
        found: list[Staging] = []
        if not self.root.is_dir():
            return found
        for folder in sorted(self.root.iterdir()):
            try:
                found.append(self.get(folder.name))
            except StagingError:
                continue
        return found

    # changing

    def _save(self, staging: Staging) -> None:
        file = self._manifest(staging.id)
        file.parent.mkdir(parents=True, exist_ok=True)
        data = {"format": FORMAT, **asdict(staging)}
        temp = file.with_suffix(".tmp")
        temp.write_text(json.dumps(data, indent=2), encoding="utf-8")
        moving.replace(temp, file)

    def stage(
        self,
        paths: list[str],
        *,
        recursive: bool,
        session: str = "",
        now: datetime | None = None,
        missing_ok: bool = False,
    ) -> Staging:
        """Move ``paths`` into a new staging. Items that cannot be moved are marked failed."""
        moment = now or datetime.now(UTC)
        staging = Staging(
            id=f"{moment:%Y%m%dT%H%M%SZ}-{secrets.token_hex(3)}",
            created=moment.isoformat(),
            session=session,
            cwd=str(Path.cwd()),
        )
        for index, raw in enumerate(paths):
            original = os.path.abspath(raw)
            item = Item(original, "", "folder" if os.path.isdir(original) else "file")
            problem = self._refusal(original, recursive, missing_ok)
            if problem is None:
                item.stored = str(self._slot(original, staging.id, index))
                item.parent = real_folder(original)
            else:
                item.state, item.error = "failed", problem
            staging.items.append(item)
        staging.items = [i for i in staging.items if not (missing_ok and i.error == "missing")]
        if not staging.items:
            return staging  # nothing to record
        self._save(staging)
        for item in staging.items:
            if item.state != "pending":
                continue
            item.files, item.bytes = _size(Path(item.original))
            try:
                Path(item.stored).parent.mkdir(parents=True, exist_ok=True)
                moving.rename(item.original, item.stored)
            except OSError as exc:
                item.state = "failed"
                item.error = f"cannot be moved, so it was left in place ({exc.strerror or exc})"
            else:
                item.state = "staged"
            self._save(staging)
        return staging

    def _refusal(self, path: str, recursive: bool, missing_ok: bool) -> str | None:
        if not os.path.lexists(path):
            return "missing" if missing_ok else "does not exist"
        if os.path.isdir(path) and not os.path.islink(path) and not recursive:
            return "is a folder (stage it with -r)"
        parent = os.path.dirname(path)
        if not parent or parent == path:
            return "is the top of a drive"
        root = os.path.abspath(self.root.parent)
        if _within(path, root) or _within(root, path):
            return "holds or is inside Prohori's own folder"
        if STAGING_FOLDER in Path(path).parts:
            return "is in a staging folder"
        return None

    def _slot(self, original: str, staging_id: str, index: int) -> Path:
        """Where an item goes: the staging root, or the staging folder on its own drive."""
        name = f"{index:03d}-{Path(original).name or 'item'}"
        if _same_drive(original, self.root):
            return self.root / staging_id / "items" / name
        return _drive_top(original) / STAGING_FOLDER / staging_id / name

    def restore(self, staging_id: str, only: Collection[str] | None = None) -> Staging:
        """Move every staged item (or those whose original path is in ``only``) back to where it
        was, unless something is there now."""
        staging = self.get(staging_id)
        for item in staging.items:
            if item.state != "staged" or (only is not None and item.original not in only):
                continue
            if os.path.lexists(item.original):
                item.error = "something else is at the original path now; left in staging"
                continue
            if redirected(item.original, item.parent):
                item.error = "a folder on the way is now a link to another place; left in staging"
                continue
            try:
                Path(item.original).parent.mkdir(parents=True, exist_ok=True)
                moving.rename(item.stored, item.original)
            except OSError as exc:
                item.error = f"cannot be moved back ({exc.strerror or exc})"
            else:
                item.state, item.error = "restored", ""
            self._save(staging)
        self._save(staging)
        return staging

    def purge(self, staging_id: str) -> Staging:
        """Delete a staging's items for good (``prohori guard purge``, after asking the user)."""
        staging = self.get(staging_id)
        for item in staging.items:
            if item.state != "staged":
                continue
            stored = Path(item.stored)
            try:
                if stored.is_dir() and not stored.is_symlink() and not _is_junction(stored):
                    shutil.rmtree(stored)
                else:
                    stored.unlink()
            except OSError as exc:
                item.error = f"cannot be deleted ({exc.strerror or exc})"
            else:
                item.state = "purged"
            self._save(staging)
        return staging


def _from_dict(data: dict[str, Any]) -> Staging:
    if data.get("format") != FORMAT:
        msg = f"unknown manifest format {data.get('format')!r}"
        raise StagingError(msg)
    items = [Item(**item) for item in data.get("items", [])]
    return Staging(
        id=str(data["id"]),
        created=str(data["created"]),
        session=str(data.get("session", "")),
        cwd=str(data.get("cwd", "")),
        items=items,
    )


def _within(path: str, folder: str) -> bool:
    a, b = os.path.normcase(path), os.path.normcase(folder.rstrip("\\/"))
    return a == b or a.startswith(b + os.sep)


def _size(path: Path) -> tuple[int, int]:
    """Files and bytes, without following links."""
    try:
        if path.is_symlink() or _is_junction(path) or not path.is_dir():
            return 1, path.lstat().st_size
    except OSError:
        return 0, 0
    files = size = 0
    for root, _dirs, names in os.walk(path, followlinks=False):
        for name in names:
            files += 1
            try:
                size += (Path(root) / name).lstat().st_size
            except OSError:
                continue
    return files, size


def _same_drive(path: str, root: Path) -> bool:
    probe = root
    while not probe.exists() and probe.parent != probe:
        probe = probe.parent
    try:
        return os.stat(path, follow_symlinks=False).st_dev == os.stat(probe).st_dev
    except OSError:
        return False


def _drive_top(path: str) -> Path:
    """The top of the drive or mount ``path`` is on."""
    drive, _rest = os.path.splitdrive(os.path.abspath(path))
    if drive:
        return Path(drive + os.sep)
    current = Path(os.path.abspath(path))
    while not os.path.lexists(current) and current.parent != current:
        current = current.parent  # start from the nearest part that exists
    device = os.stat(current, follow_symlinks=False).st_dev
    while current.parent != current and os.stat(current.parent).st_dev == device:
        current = current.parent
    return current


def iter_items(stagings: list[Staging]) -> Iterator[tuple[Staging, Item]]:
    for staging in stagings:
        for item in staging.items:
            yield staging, item
