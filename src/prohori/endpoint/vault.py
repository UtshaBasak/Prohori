# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The vault: older versions of chosen folders where the user's programs cannot reach them
(step 64c, ADR-0123).

The service copies changed files of the folders named in the policy every few hours into a folder
that only SYSTEM and administrators may open, so a program that encrypts the user's files cannot
encrypt or delete the copies. Each run is a list of the files and their SHA-256; the contents are
kept once each, under their hash.

- **A run after an attack must not push out the good copies.** When most of the files known before
  are gone or different, the run is marked, and the newest run before it is never removed.
- **Bounded:** a size for the whole vault, a size for each file, days to keep, and free space on
  the drive that is never used up. What was not copied is counted.
- **Links are not followed,** neither for files nor for folders.
- **Restoring writes into a new folder** and replaces nothing.
"""

import contextlib
import hashlib
import itertools
import json
import os
import re
import secrets
import shutil
import stat
import time
from collections.abc import Callable, Iterable, Iterator
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from prohori.endpoint.plainly import blocks

FORMAT = "prohori.vault/1"
#: From this many known files on, a run that lost more than half of them is marked.
MASS_FILES = 50
MAX_FILES = 200_000
#: Free space on the vault's drive that a run never uses.
KEEP_FREE = 5 * 1024**3
#: Names the files of a run that could not be brought back.
LEFT_OUT = "NOT BROUGHT BACK.txt"
#: How long what was handed out may lie there.
HANDED_SECONDS = 6 * 3600
_RUN_ID = re.compile(r"[0-9]{8}T[0-9]{6}Z-[0-9a-f]{6}")
_SHA = re.compile(r"[0-9a-f]{64}")
#: Folders that tools rebuild; copying them would fill the vault.
SKIPPED = frozenset({"node_modules", "__pycache__", ".venv", "venv", ".git", ".tox", ".mypy_cache"})


@dataclass(frozen=True)
class Settings:
    folders: tuple[str, ...] = ()
    every: timedelta = timedelta(hours=6)
    keep_days: int = 14
    max_bytes: int = 5 * 1024**3
    max_file_bytes: int = 100 * 1024**2


@dataclass
class Run:
    """One look at the folders: what they held."""

    id: str
    time: str
    #: Path -> [sha256, size, modification time in nanoseconds].
    files: dict[str, tuple[str, int, int]] = field(default_factory=dict)
    #: Most of the files known before were gone or different.
    mass_change: bool = False
    copied: int = 0
    too_large: int = 0
    unreadable: int = 0
    no_room: int = 0
    #: Folders of the policy that do not exist or are links.
    missing: list[str] = field(default_factory=list)

    def summary(self) -> dict[str, Any]:
        """Numbers only: file names do not go into the audit log."""
        data = asdict(self)
        data["files"] = len(self.files)
        data["missing"] = len(self.missing)
        return data


class VaultError(Exception):
    """The vault cannot do what was asked."""


def _linked(info: os.stat_result) -> bool:
    reparse = getattr(info, "st_file_attributes", 0) & getattr(
        stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400
    )
    # OneDrive marks its files with reparse points of its own; only real links are left out.
    tag = getattr(info, "st_reparse_tag", 0)
    return stat.S_ISLNK(info.st_mode) or bool(reparse and tag in {0xA000000C, 0xA0000003})


def _online_only(info: os.stat_result) -> bool:
    """A OneDrive file that is not on this PC; reading it would download it."""
    return bool(getattr(info, "st_file_attributes", 0) & (0x00400000 | 0x00001000))


class Vault:
    def __init__(
        self,
        root: Path,
        clock: Callable[[], datetime],
        free: Callable[[], int] | None = None,
    ) -> None:
        self.root = root
        self.clock = clock
        self._free = free or (lambda: shutil.disk_usage(root).free)

    # ------------------------------------------------------------------ what there is

    @property
    def _runs(self) -> Path:
        return self.root / "runs"

    @property
    def handed(self) -> Path:
        """Where the files of a run lie for the one who asked for them, to be read and no more."""
        return self.root / "handed"

    def ids(self) -> list[str]:
        """The names of the runs, the newest first. They tell when, and nothing of the files."""
        names = (p.stem for p in self._runs.glob("*.json"))
        return sorted((n for n in names if _RUN_ID.fullmatch(n)), reverse=True)

    def _blob(self, sha: str) -> Path:
        if not _SHA.fullmatch(sha):
            msg = "the vault's list is damaged"
            raise VaultError(msg)
        return self.root / "blobs" / sha[:2] / sha

    def runs(self) -> list[Run]:
        """Every readable run, the newest first."""
        found = []
        if self._runs.is_dir():
            for path in sorted(self._runs.glob("*.json"), reverse=True):
                with contextlib.suppress(VaultError):
                    found.append(self.get(path.stem))
        return found

    def get(self, run_id: str) -> Run:
        if not _RUN_ID.fullmatch(run_id):
            msg = f"{run_id!r} is not the id of a run"
            raise VaultError(msg)
        try:
            data = json.loads((self._runs / f"{run_id}.json").read_text(encoding="utf-8"))
            if data.pop("format") != FORMAT:
                raise ValueError("format")
            data["files"] = {
                str(p): (str(e[0]), int(e[1]), int(e[2])) for p, e in data["files"].items()
            }
            return Run(**data)
        except PermissionError:
            raise
        except FileNotFoundError:
            msg = f"there is no run {run_id}"
            raise VaultError(msg) from None
        except (OSError, ValueError, KeyError, TypeError, AttributeError, IndexError):
            msg = f"the list of run {run_id} cannot be read"
            raise VaultError(msg) from None

    def size(self) -> int:
        return sum(p.stat().st_size for p in (self.root / "blobs").glob("*/*") if p.is_file())

    # ------------------------------------------------------------------ copying

    def back_up(self, settings: Settings) -> Run:
        now = self.clock()
        before = self.runs()
        known = before[0].files if before else {}
        run = Run(f"{now:%Y%m%dT%H%M%SZ}-{secrets.token_hex(3)}", now.isoformat())
        room = min(settings.max_bytes - self.size(), self._free() - KEEP_FREE)
        for path, info in self._walk(settings.folders, run):
            if len(run.files) >= MAX_FILES:
                run.no_room += 1
                continue
            if info.st_size > settings.max_file_bytes:
                run.too_large += 1
                continue
            old = known.get(path)
            if old is not None and old[1:] == (info.st_size, info.st_mtime_ns):
                run.files[path] = old
                continue
            if info.st_size > room:
                run.no_room += 1
                if old is not None:
                    run.files[path] = old  # the older version is still there
                continue
            try:
                sha, new = self._keep(path, min(settings.max_file_bytes, room))
            except OSError:
                run.unreadable += 1  # open elsewhere, or gone meanwhile
                if old is not None:
                    run.files[path] = old
                continue
            run.files[path] = (sha, info.st_size, info.st_mtime_ns)
            run.copied += 1
            room -= info.st_size if new else 0
        lost = sum(1 for p, entry in known.items() if run.files.get(p, ("",))[0] != entry[0])
        run.mass_change = len(known) >= MASS_FILES and lost * 2 > len(known)
        self._save(run)
        self.prune(settings.keep_days)
        return run

    def _walk(self, folders: Iterable[str], run: Run) -> Iterator[tuple[str, os.stat_result]]:
        for folder in folders:
            try:
                info = os.lstat(folder)
            except OSError:
                run.missing.append(folder)
                continue
            if _linked(info) or not stat.S_ISDIR(info.st_mode):
                run.missing.append(folder)
                continue
            yield from self._walk_folder(folder, run)

    def _walk_folder(self, folder: str, run: Run) -> Iterator[tuple[str, os.stat_result]]:
        waiting = [folder]
        while waiting:
            try:
                with os.scandir(waiting.pop()) as entries:
                    listed = sorted(entries, key=lambda e: e.name)
            except OSError:
                run.unreadable += 1
                continue
            for entry in listed:
                try:
                    info = os.lstat(entry.path)
                except OSError:
                    continue
                if _linked(info):
                    continue
                if stat.S_ISDIR(info.st_mode):
                    if entry.name.lower() not in SKIPPED:
                        waiting.append(entry.path)
                elif stat.S_ISREG(info.st_mode):
                    if _online_only(info):
                        run.unreadable += 1
                    else:
                        yield entry.path, info

    def _keep(self, path: str, limit: int) -> tuple[str, bool]:
        """Copy a file into the vault; its hash, and whether the content is new there. It may have
        grown since the look, or been swapped for something else."""
        draft = self.root / f"draft-{secrets.token_hex(8)}"
        self.root.mkdir(parents=True, exist_ok=True)
        digest = hashlib.sha256()
        try:
            with draft.open("xb") as target:
                for block in blocks(path, limit):
                    digest.update(block)
                    target.write(block)
            sha = digest.hexdigest()
            blob = self._blob(sha)
            if blob.exists():
                return sha, False
            blob.parent.mkdir(parents=True, exist_ok=True)
            draft.replace(blob)
            return sha, True
        finally:
            draft.unlink(missing_ok=True)

    def _save(self, run: Run) -> None:
        self._runs.mkdir(parents=True, exist_ok=True)
        draft = self._runs / f"{run.id}.draft"
        draft.write_text(json.dumps({"format": FORMAT, **asdict(run)}), encoding="utf-8")
        draft.replace(self._runs / f"{run.id}.json")

    # ------------------------------------------------------------------ making room

    def prune(self, keep_days: int) -> None:
        """Remove runs older than ``keep_days``, and contents no run names. The newest run always
        stays, and so do each mass change and the run before it."""
        runs = self.runs()
        keep = {runs[0].id} if runs else set()
        for newer, older in itertools.pairwise(runs):
            if newer.mass_change:
                keep |= {older.id, newer.id}  # without the mark, nobody would know why
        oldest = self.clock() - timedelta(days=keep_days)
        gone = [r.id for r in runs if r.id not in keep and datetime.fromisoformat(r.time) < oldest]
        for run_id in gone:
            (self._runs / f"{run_id}.json").unlink(missing_ok=True)
        listed = len(list(self._runs.glob("*.json")))
        left = self.runs()
        if len(left) != listed:
            return  # an unreadable list may name contents: nothing is thrown away
        named = {entry[0] for run in left for entry in run.files.values()}
        for blob in (self.root / "blobs").glob("*/*"):
            if blob.name not in named:
                blob.unlink(missing_ok=True)

    def test(self, run_id: str, count: int = 20) -> tuple[int, list[str]]:
        """Whether files of a run could be restored: some are read from the vault and compared with
        what was copied. Returns how many were good, and the paths of the damaged ones."""
        files = list(self.get(run_id).files.items())
        chosen = secrets.SystemRandom().sample(files, min(count, len(files)))
        damaged = [path for path, (sha, size, _) in chosen if not self._good(sha, size)]
        return len(chosen) - len(damaged), damaged

    def _good(self, sha: str, size: int) -> bool:
        digest, length = hashlib.sha256(), 0
        try:
            with self._blob(sha).open("rb") as file:
                while block := file.read(1 << 20):
                    digest.update(block)
                    length += len(block)
        except OSError:
            return False
        return digest.hexdigest() == sha and length == size

    # ------------------------------------------------------------------ putting back

    def hand_out(self, run_id: str, secure: Callable[[Path], None]) -> int:
        """Lay the files of a run out in :attr:`handed`, after ``secure`` gave that folder its
        rights. Nobody but an administrator can change anything there, so nothing can lead a file
        elsewhere while it is written. What could not be read is named in a file beside them."""
        run = self.get(run_id)
        self.take_back()
        if self._free() - sum(size for _sha, size, _time in run.files.values()) < KEEP_FREE:
            msg = "there is not enough room on this drive"
            raise VaultError(msg)
        self.handed.mkdir()
        secure(self.handed)
        written, failed = self.restore(run_id, self.handed / run_id)
        if failed:
            text = "\n".join(("These files could not be brought back:", *failed, ""))
            (self.handed / run_id / LEFT_OUT).write_text(text, encoding="utf-8")
        return written

    def take_back(self, older_than: float = 0) -> None:
        """Delete what was handed out, once it is ``older_than`` seconds."""
        try:
            age = time.time() - self.handed.stat().st_mtime
        except FileNotFoundError:
            return
        if age >= older_than or not older_than:
            shutil.rmtree(self.handed)

    def restore(self, run_id: str, to: Path, under: str = "") -> tuple[int, list[str]]:
        """Write the files of a run (or those below ``under``) into the new folder ``to``, each
        below its drive letter. Returns how many, and the ones that could not be written."""
        run = self.get(run_id)
        if to.exists() and any(to.iterdir()):
            msg = f"{to} is not empty; name a new folder"
            raise VaultError(msg)
        start = os.path.normcase(os.path.normpath(under)) if under else ""
        written, failed = 0, []
        for path, (sha, _size, modified) in run.files.items():
            key = os.path.normcase(path)
            if start and key != start and not key.startswith(start + os.sep):
                continue
            drive, rest = os.path.splitdrive(path)
            parts = [p for p in (drive.rstrip(":").strip("\\/"), *re.split(r"[\\/]", rest)) if p]
            target = to.joinpath(*parts)
            if ".." in parts or not target.resolve().is_relative_to(to.resolve()):
                failed.append(path)
                continue
            try:
                target.parent.mkdir(parents=True, exist_ok=True)
                data = self._blob(sha)
                shutil.copyfile(data, target)
                if hashlib.sha256(target.read_bytes()).hexdigest() != sha:
                    target.unlink()
                    raise OSError("the copy is damaged")
                os.utime(target, ns=(modified, modified))
            except OSError:
                failed.append(path)
                continue
            written += 1
        return written, failed
