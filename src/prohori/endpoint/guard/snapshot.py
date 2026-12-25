# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Snapshots before agent changes, and rollback.

Before a changing tool call runs, the hook copies what it is about to change into a snapshot:

- **files and folders** written or deleted (a folder with everything in it, within limits);
- **registry keys** (with their subkeys) and **environment variables** (user and machine);
- a **git repository's** refs, ``HEAD`` and index (see :mod:`~prohori.endpoint.guard.gitstate`).

``prohori guard rollback ID`` puts them back. A rollback first takes a snapshot of everything it
is about to overwrite, so a rollback can itself be rolled back, and it refuses (unless forced) a
file that matches neither the copy nor what the agent was recorded writing, since then someone
changed it afterwards.

Layout: ``~/.prohori/guard/snapshots/<id>/manifest.json`` with a ``blobs`` folder of copies
named by their SHA-256, and ``diff-N.patch`` files for file tools whose result is known
(``Write`` and ``Edit`` calls carry it). Snapshots are removed after ``keep_days`` and, oldest
first, when the store grows past its size limit.
"""

# Paths stay strings: nothing here may follow a link, and os.lstat / os.walk do not.
# ruff: noqa: PTH103, PTH107, PTH118, PTH119, PTH120, PTH123

import difflib
import hashlib
import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from prohori.endpoint import moving
from prohori.endpoint.guard import gitstate, staging
from prohori.endpoint.guard.paths import native_path, real_folder, redirected
from prohori.endpoint.guard.registry import (
    ENVIRONMENT_KEYS,
    Registry,
    Value,
    announce_environment_change,
    decode,
    encode,
)
from prohori.endpoint.guard.settings import DEFAULT_SETTINGS, GuardSettings
from prohori.endpoint.guard.touches import Touch, TouchKind

FORMAT = "prohori.guard-snapshot/1"
#: A folder with more files than this is not copied (the guard asks first).
MAX_FOLDER_FILES = 200
MAX_REGISTRY_KEYS = 500
MAX_REGISTRY_VALUES = 5000
#: Diffs are only made for text files up to this size.
MAX_DIFF_INPUT_BYTES = 1024 * 1024
#: The store is pruned at most this often by the hook.
PRUNE_EVERY = timedelta(hours=1)
_ID = re.compile(r"[0-9]{8}T[0-9]{6}Z-[0-9a-f]{6}")
_CHUNK = 1024 * 1024


#: The content a file tool leaves, from the content before (``None``: missing); ``None`` when
#: it is not known exactly.
AfterContent = Callable[[bytes | None], bytes | None]


class SnapshotError(Exception):
    """A snapshot cannot be read or used; the message says why."""


@dataclass(frozen=True)
class Limits:
    file_bytes: int
    action_bytes: int

    @classmethod
    def of(cls, settings: GuardSettings) -> "Limits":
        return cls(settings.snapshot_file_bytes, settings.snapshot_action_bytes)


DEFAULT_LIMITS = Limits.of(DEFAULT_SETTINGS)


@dataclass
class Item:
    kind: str
    target: str
    kept: bool = True
    #: Why it was not kept, in plain words.
    reason: str = ""
    #: Not kept although it should be (too large, unreadable): the guard asks first.
    asks: bool = False
    data: dict[str, Any] = field(default_factory=dict)


@dataclass
class Snapshot:
    id: str
    created: str
    session: str = ""
    tool: str = ""
    cwd: str = ""
    #: What the action was: the command line, or the file tool and its file.
    summary: str = ""
    #: ``agent`` (before an agent's action) or ``rollback`` (before a rollback).
    origin: str = "agent"
    items: list[Item] = field(default_factory=list)
    #: What the action changes that could not be named before it ran.
    unknown: list[str] = field(default_factory=list)
    bytes: int = 0
    rollbacks: list[dict[str, Any]] = field(default_factory=list)

    @property
    def not_kept(self) -> list[Item]:
        return [i for i in self.items if not i.kept]

    @property
    def asks(self) -> list[Item]:
        return [i for i in self.items if i.asks]


@dataclass(frozen=True)
class Outcome:
    target: str
    kind: str
    #: restored, unchanged, conflict, failed, skipped
    result: str
    detail: str = ""


@dataclass(frozen=True)
class Rollback:
    snapshot: Snapshot
    #: The snapshot taken of what the rollback overwrote (``None`` when it changed nothing).
    undo_id: str | None
    outcomes: list[Outcome]


@dataclass(frozen=True)
class Status:
    """How one item compares now: ``as before`` (nothing changed, or rolled back), ``as recorded``
    (exactly what the agent was recorded writing), ``changed``, ``not kept``, ``damaged`` (the
    copy no longer matches its hash)."""

    target: str
    kind: str
    state: str
    lines: tuple[str, ...] = ()


# ---------------------------------------------------------------- helpers


def new_id(now: datetime) -> str:
    return f"{now.strftime('%Y%m%dT%H%M%SZ')}-{secrets.token_hex(3)}"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while chunk := handle.read(_CHUNK):
            digest.update(chunk)
    return digest.hexdigest()


def _is_link(info: os.stat_result) -> bool:
    reparse = getattr(info, "st_file_attributes", 0) & getattr(
        stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400
    )
    return stat.S_ISLNK(info.st_mode) or bool(reparse)


def unified_diff(before: bytes | None, after: bytes | None, name: str) -> str | None:
    """A unified diff of two versions of a text file, or ``None`` when either is binary or too
    large. A missing version is empty."""
    texts: list[list[str]] = []
    for data in (before, after):
        if data is None:
            texts.append([])
            continue
        if len(data) > MAX_DIFF_INPUT_BYTES or b"\0" in data:
            return None
        try:
            texts.append(data.decode("utf-8").splitlines(keepends=True))
        except UnicodeDecodeError:
            return None
    lines = difflib.unified_diff(texts[0], texts[1], f"a/{name}", f"b/{name}")
    return "".join(line if line.endswith("\n") else line + "\n" for line in lines)


def diff_counts(diff: str) -> tuple[int, int]:
    added = removed = 0
    for line in diff.splitlines():
        if line.startswith("+") and not line.startswith("+++"):
            added += 1
        elif line.startswith("-") and not line.startswith("---"):
            removed += 1
    return added, removed


# ---------------------------------------------------------------- the store


class SnapshotStore:
    """Snapshots under ``root/snapshots``; ``registry`` is ``None`` where there is none."""

    def __init__(
        self,
        root: Path | None = None,
        registry: Registry | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self.root = (root or staging.default_root()) / "snapshots"
        self.registry = registry
        self.clock = clock or (lambda: datetime.now(UTC))

    # reading

    def folder(self, snapshot_id: str) -> Path:
        if not _ID.fullmatch(snapshot_id):
            msg = f"{snapshot_id!r} is not a snapshot id (prohori guard snapshots lists them)"
            raise SnapshotError(msg)
        return self.root / snapshot_id

    def get(self, snapshot_id: str) -> Snapshot:
        file = self.folder(snapshot_id) / "manifest.json"
        try:
            data = json.loads(file.read_text(encoding="utf-8"))
        except FileNotFoundError:
            raise SnapshotError(f"no snapshot {snapshot_id}") from None
        except (OSError, ValueError) as exc:
            msg = f"the manifest of {snapshot_id} cannot be read ({exc})"
            raise SnapshotError(msg) from None
        if not isinstance(data, dict) or data.get("format") != FORMAT:
            raise SnapshotError(f"the manifest of {snapshot_id} is not a Prohori snapshot")
        return _from_dict(data)

    def snapshots(self) -> list[Snapshot]:
        found: list[Snapshot] = []
        if not self.root.is_dir():
            return found
        for folder in sorted(self.root.iterdir()):
            if not _ID.fullmatch(folder.name):
                continue
            try:
                found.append(self.get(folder.name))
            except SnapshotError:
                continue
        return found

    def _save(self, snapshot: Snapshot) -> None:
        file = self.folder(snapshot.id) / "manifest.json"
        file.parent.mkdir(parents=True, exist_ok=True)
        data = {"format": FORMAT, **asdict(snapshot)}
        temp = file.with_suffix(".tmp")
        temp.write_text(json.dumps(data, indent=2), encoding="utf-8")
        moving.replace(temp, file)

    # taking

    def take(
        self,
        touches: Iterable[Touch],
        *,
        session: str = "",
        tool: str = "",
        cwd: str = "",
        summary: str = "",
        unknown: Iterable[str] = (),
        after: Mapping[str, AfterContent] | None = None,
        limits: Limits = DEFAULT_LIMITS,
        origin: str = "agent",
    ) -> Snapshot:
        """Copy what ``touches`` name. ``after`` maps a file (as named in its touch) to a
        function giving the content the action will leave there from the content now (``None``:
        missing), or ``None`` where that is not known (``Write`` and ``Edit`` know it)."""
        now = self.clock()
        snapshot = Snapshot(
            new_id(now),
            now.isoformat(),
            session=session,
            tool=tool,
            cwd=cwd,
            summary=summary,
            origin=origin,
            unknown=list(unknown),
        )
        taker = _Taker(self, snapshot, limits, after or {})
        unique = {(t.kind, t.target): t for t in touches}
        for touch in unique.values():
            snapshot.items.append(taker.take(touch))
        self._save(snapshot)
        return snapshot

    # after the action

    def seal(self, snapshot_id: str) -> dict[str, str]:
        """Record what the action left in each kept item (``left`` in its data), right after it
        ran, so that a later change by someone else can be told from the action's own. Returns
        ``unchanged``, ``missing`` or ``changed`` per target; items that cannot be read now, or
        hold too much to compare, are left out."""
        snapshot = self.get(snapshot_id)
        found: dict[str, str] = {}
        for item in snapshot.items:
            if not item.kept:
                continue
            try:
                left = self.state_now(item)
                before = self.state_before(snapshot, item)
            except (OSError, gitstate.GitStateError, SnapshotError):
                continue
            if left is None:
                continue
            item.data["left"] = left
            if left.startswith("folder:"):
                listed = _folder_files(item.target)
                if listed is not None and _folder_state(*listed) == left:
                    item.data["left_files"], item.data["left_folders"] = listed
            words = "missing" if left == MISSING else "changed"
            found[item.target] = "unchanged" if left == before else words
        self._save(snapshot)
        return found

    def state_now(self, item: Item) -> str | None:
        """A short text that is equal for equal states of an item: a hash of its content, or
        :data:`MISSING`; ``None`` for a folder too large to compare."""
        if item.kind == TouchKind.FILE:
            return _file_state(item.target)
        if item.kind == TouchKind.REGISTRY:
            tree = _read_tree(self._need_registry(), item.target)
            return MISSING if tree is None else _digest(tree)
        if item.kind == TouchKind.ENVIRONMENT:
            value = _find_value(self._need_registry(), item.data["key"], item.data["name"])
            return (
                MISSING if value is None else _digest([value.kind, encode(value.kind, value.data)])
            )
        repo = gitstate.Repository(item.data["top"], item.data["git_dir"], item.data["common_dir"])
        state = gitstate.read_state(repo)
        return _git_state(state.head, state.refs, _read_current(repo.index))

    def state_before(self, snapshot: Snapshot, item: Item) -> str:
        """The same text for the state the snapshot kept."""
        data = item.data
        if item.kind == TouchKind.FILE:
            if data["type"] == "missing":
                return MISSING
            if data["type"] == "file":
                return f"file:{data['sha256']}"
            files = {e["path"]: e["sha256"] for e in data["entries"]}
            return _folder_state(files, data["folders"])
        if item.kind == TouchKind.REGISTRY:
            return _digest(data["keys"]) if data["existed"] else MISSING
        if item.kind == TouchKind.ENVIRONMENT:
            return _digest([data["type"], data["data"]]) if data["existed"] else MISSING
        sha = data.get("index_sha256")
        return _git_state(data["head"], data["refs"], self._blob(snapshot, sha) if sha else None)

    # comparing

    def status(self, snapshot_id: str) -> list[Status]:
        snapshot = self.get(snapshot_id)
        return [self._status(snapshot, item) for item in snapshot.items]

    def _status(self, snapshot: Snapshot, item: Item) -> Status:
        if not item.kept:
            return Status(item.target, item.kind, "not kept", (item.reason,))
        try:
            if item.kind == TouchKind.FILE:
                return self._file_status(snapshot, item)
            if item.kind == TouchKind.REGISTRY:
                return self._registry_status(item)
            if item.kind == TouchKind.ENVIRONMENT:
                return self._environment_status(item)
            return _git_status(item)
        except (OSError, gitstate.GitStateError, SnapshotError) as exc:
            return Status(item.target, item.kind, "cannot compare", (str(exc),))

    def _blob(self, snapshot: Snapshot, sha: str) -> bytes:
        data = (self.folder(snapshot.id) / "blobs" / sha).read_bytes()
        if sha256_bytes(data) != sha:
            raise SnapshotError(f"the copy {sha[:12]} is damaged (its hash does not match)")
        return data

    def _file_status(self, snapshot: Snapshot, item: Item) -> Status:
        data, path = item.data, item.target
        if data["type"] == "folder":
            return self._folder_status(snapshot, item)
        current = _read_current(path)
        before = data.get("sha256")
        now_sha = sha256_bytes(current) if current is not None else None
        if now_sha == before:
            return Status(path, item.kind, "as before")
        state = "as recorded" if now_sha == data.get("after_sha256") else "changed"
        old = self._blob(snapshot, before) if before else None
        diff = unified_diff(old, current, os.path.basename(path))
        lines = tuple(diff.splitlines()) if diff else ("(binary or large file: no diff)",)
        return Status(path, item.kind, state, lines)

    def _folder_status(self, snapshot: Snapshot, item: Item) -> Status:
        changed: list[str] = []
        for entry in item.data["entries"]:
            path = os.path.join(item.target, entry["path"])
            current = _read_current(path)
            if current is None:
                changed.append(f"missing: {entry['path']}")
            elif sha256_bytes(current) != entry["sha256"]:
                changed.append(f"changed: {entry['path']}")
        return Status(item.target, item.kind, "changed" if changed else "as before", tuple(changed))

    def _registry_status(self, item: Item) -> Status:
        registry = self._need_registry()
        current = _read_tree(registry, item.target)
        wanted = item.data["keys"] if item.data["existed"] else None
        lines = _tree_differences(wanted, current)
        return Status(item.target, item.kind, "changed" if lines else "as before", tuple(lines))

    def _environment_status(self, item: Item) -> Status:
        registry = self._need_registry()
        data = item.data
        current = _find_value(registry, data["key"], data["name"])
        wanted = (data["type"], data["data"]) if data["existed"] else None
        now = (current.kind, encode(current.kind, current.data)) if current else None
        if now == wanted:
            return Status(item.target, item.kind, "as before")
        return Status(item.target, item.kind, "changed", (f"was {_shown(wanted)}",))

    def _need_registry(self) -> Registry:
        if self.registry is None:
            raise SnapshotError("there is no registry on this system")
        return self.registry

    # rolling back

    def rollback(self, snapshot_id: str, *, force: bool = False) -> Rollback:
        """Put back everything the snapshot kept; see the module docstring."""
        snapshot = self.get(snapshot_id)
        kept = [i for i in snapshot.items if i.kept]
        conflicts = {} if force else self._conflicts(snapshot, kept)
        todo = [i for i in kept if i.target not in conflicts]
        undo = None
        if todo:
            try:
                undo = self.take(
                    [Touch(TouchKind(i.kind), i.target) for i in todo],
                    session=snapshot.session,
                    tool="prohori guard rollback",
                    summary=f"before rollback of {snapshot.id}",
                    limits=Limits(2**62, 2**62),
                    origin="rollback",
                )
            except OSError as exc:
                msg = f"cannot keep a copy of what the rollback would overwrite ({exc})"
                raise SnapshotError(msg) from exc
        kinds = {i.target: i.kind for i in kept}
        outcomes = [Outcome(t, kinds[t], "conflict", d) for t, d in conflicts.items()]
        if undo is not None and not force:
            uncovered = {i.target: i.reason for i in undo.items if not i.kept}
            outcomes += [
                Outcome(
                    t,
                    "file",
                    "skipped",
                    f"what is there now cannot be kept first ({r}); --force puts it back anyway",
                )
                for t, r in uncovered.items()
            ]
            todo = [i for i in todo if i.target not in uncovered]
        for item in todo:
            outcomes.append(self.restore_item(snapshot, item))
        snapshot.rollbacks.append(
            {
                "time": self.clock().isoformat(),
                "undo": undo.id if undo else None,
                "outcomes": [asdict(o) for o in outcomes],
            }
        )
        self._save(snapshot)
        if undo is not None:
            self.seal(undo.id)  # so that undoing this rollback also spares later edits
        if any(o.kind == TouchKind.ENVIRONMENT and o.result == "restored" for o in outcomes):
            announce_environment_change()
        return Rollback(snapshot, undo.id if undo else None, outcomes)

    def _conflicts(self, snapshot: Snapshot, items: list[Item]) -> dict[str, str]:
        found: dict[str, str] = {}
        for item in items:
            known = {item.data.get("left")} - {None}
            if item.data.get("after_sha256"):
                known.add(f"file:{item.data['after_sha256']}")
            if not known:
                continue  # what the action left is not known
            try:
                now = self.state_now(item)
                before = self.state_before(snapshot, item)
            except (OSError, gitstate.GitStateError, SnapshotError):
                continue  # putting it back fails too, and says why
            if now != before and now not in known:
                found[item.target] = (
                    "changed since the agent's action; --force puts the copy back anyway "
                    "(what is there now is kept in the rollback's own snapshot)"
                )
        return found

    @staticmethod
    def write_file(target: str, source: str, parent: str = "") -> None:
        """Put the content of the file ``source`` at ``target``, atomically. ``parent`` is the
        folder it was in (:func:`~prohori.endpoint.guard.paths.real_folder`)."""
        _same_place(target, parent)
        with open(source, "rb") as handle:
            _write(target, handle.read(), stat.S_IMODE(os.fstat(handle.fileno()).st_mode))

    def restore_item(self, snapshot: Snapshot, item: Item) -> Outcome:
        try:
            if item.kind == TouchKind.FILE:
                result, detail = self._restore_file(snapshot, item)
            elif item.kind == TouchKind.REGISTRY:
                result, detail = self._restore_registry(item)
            elif item.kind == TouchKind.ENVIRONMENT:
                result, detail = self._restore_environment(item)
            else:
                result, detail = self._restore_git(snapshot, item)
        except (
            OSError,
            subprocess.SubprocessError,
            gitstate.GitStateError,
            SnapshotError,
        ) as exc:
            return Outcome(item.target, item.kind, "failed", str(exc))
        return Outcome(item.target, item.kind, result, detail)

    def _restore_file(self, snapshot: Snapshot, item: Item) -> tuple[str, str]:
        data, path = item.data, item.target
        kind, recorded = data["type"], data.get("parent", "")
        if kind == "missing":
            return _remove_new(path, recorded)
        if kind == "file":
            current = _read_current(path)
            if current is not None and sha256_bytes(current) == data["sha256"]:
                return "unchanged", ""
            _same_place(path, recorded)
            _write(path, self._blob(snapshot, data["sha256"]), data.get("mode"))
            return "restored", ""
        restored = 0
        names = [*data.get("folders", []), *(e["path"] for e in data["entries"])]
        for target in (path, *(os.path.join(path, name) for name in names)):
            inside = os.path.relpath(os.path.dirname(target), os.path.dirname(path))
            _same_place(
                target, os.path.normpath(os.path.join(recorded, inside)) if recorded else ""
            )
        for folder in data.get("folders", []):
            os.makedirs(os.path.join(path, folder), exist_ok=True)
        os.makedirs(path, exist_ok=True)
        for entry in data["entries"]:
            target = os.path.join(path, entry["path"])
            current = _read_current(target)
            if current is not None and sha256_bytes(current) == entry["sha256"]:
                continue
            _write(target, self._blob(snapshot, entry["sha256"]), entry.get("mode"))
            restored += 1
        if not restored:
            return "unchanged", ""
        return "restored", f"{restored} file(s) put back; files added since were left"

    def _restore_registry(self, item: Item) -> tuple[str, str]:
        registry = self._need_registry()
        current = _read_tree(registry, item.target)
        wanted = item.data["keys"] if item.data["existed"] else None
        if not _tree_differences(wanted, current):
            return "unchanged", ""
        if wanted is None:
            _delete_tree(registry, item.target)
            return "restored", "the key was removed (the agent created it)"
        _write_tree(registry, item.target, wanted, current or {})
        return "restored", ""

    def _restore_environment(self, item: Item) -> tuple[str, str]:
        registry = self._need_registry()
        data = item.data
        current = _find_value(registry, data["key"], data["name"])
        current_name = data["name"]
        if current is not None:
            current_name = _value_name(registry, data["key"], current_name) or current_name
        if not data["existed"]:
            if current is None:
                return "unchanged", ""
            registry.delete_value(data["key"], current_name)
            return "restored", "removed (the agent created it)"
        value = Value(int(data["type"]), decode(int(data["type"]), data["data"]))
        if current is not None and (current.kind, current.data) == (value.kind, value.data):
            return "unchanged", ""
        registry.set_value(data["key"], current_name, value)
        return "restored", "programs started from now on see the old value"

    def _restore_git(self, snapshot: Snapshot, item: Item) -> tuple[str, str]:
        data = item.data
        repo = gitstate.Repository(data["top"], data["git_dir"], data["common_dir"])
        wanted = gitstate.RefState(data["head"], dict(data["refs"]))
        changed = gitstate.restore_state(repo, wanted)
        index_sha = data.get("index_sha256")
        if index_sha:
            current = _read_current(repo.index)
            if current is None or sha256_bytes(current) != index_sha:
                blob = self.folder(snapshot.id) / "blobs" / index_sha
                self._blob(snapshot, index_sha)  # checks the hash
                gitstate.restore_index(repo, str(blob))
                changed.append("the index (staged changes) put back")
        elif "index_not_kept" not in data and os.path.lexists(repo.index):
            gitstate.remove_index(repo)
            changed.append("the index removed (there was none)")
        if not changed:
            return "unchanged", ""
        return "restored", "; ".join(changed)

    # pruning

    def prune(self, keep_days: int, total_bytes: int, *, keep: Iterable[str] = ()) -> list[str]:
        """Remove snapshots older than ``keep_days``, then the oldest until the store is within
        ``total_bytes``; ``keep`` names snapshots that stay. Returns the removed ids."""
        cutoff = self.clock() - timedelta(days=keep_days)
        snapshots = self.snapshots()
        held = set(keep)
        removed: list[str] = []
        total = sum(s.bytes for s in snapshots)
        for snapshot in snapshots:  # oldest first: ids start with the time
            if snapshot.id in held:
                continue
            old = datetime.fromisoformat(snapshot.created) < cutoff
            if old or total > total_bytes:
                shutil.rmtree(self.folder(snapshot.id), ignore_errors=True)
                total -= snapshot.bytes
                removed.append(snapshot.id)
        return removed

    def prune_now_and_then(
        self, settings: GuardSettings, keep: Iterable[str] = (), *, added: int = 0
    ) -> None:
        """Prune at most once per :data:`PRUNE_EVERY` (the hook calls this), or at once after a
        snapshot of ``added`` bytes that is large next to the store's limit."""
        stamp = self.root / ".pruned"
        large = added * 20 > settings.snapshot_total_bytes
        try:
            recent = time.time() - stamp.stat().st_mtime < PRUNE_EVERY.total_seconds()
        except FileNotFoundError:
            recent = False  # never pruned
        if recent and not large:
            return
        self.root.mkdir(parents=True, exist_ok=True)
        stamp.touch()
        self.prune(settings.snapshot_keep_days, settings.snapshot_total_bytes, keep=keep)


# ---------------------------------------------------------------- states to compare


#: The state of something that is not there.
MISSING = "missing"


def _digest(value: object) -> str:
    return sha256_bytes(json.dumps(value, sort_keys=True).encode("utf-8"))


def _file_state(path: str) -> str | None:
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return MISSING
    if _is_link(info):
        return "link"
    if stat.S_ISREG(info.st_mode):
        return f"file:{sha256_file(path)}"
    if not stat.S_ISDIR(info.st_mode):
        return "other"
    listed = _folder_files(path)
    return None if listed is None else _folder_state(*listed)


def _folder_files(path: str) -> tuple[dict[str, str], list[str]] | None:
    """The plain files in a folder with their hashes, and its folders, by relative path; ``None``
    when it holds too many files."""
    files: dict[str, str] = {}
    folders: list[str] = []
    for folder, dirs, names in os.walk(path):
        relative = os.path.relpath(folder, path)
        for name in list(dirs):
            if _is_link(os.lstat(os.path.join(folder, name))):
                dirs.remove(name)  # links are left alone, as when the copy was made
            else:
                folders.append(os.path.normpath(os.path.join(relative, name)))
        for name in names:
            file = os.path.join(folder, name)
            info = os.lstat(file)
            if _is_link(info) or not stat.S_ISREG(info.st_mode):
                continue
            if len(files) >= MAX_FOLDER_FILES:
                return None
            files[os.path.relpath(file, path)] = sha256_file(file)
    return files, folders


def _folder_state(files: Mapping[str, str], folders: Iterable[str]) -> str:
    return f"folder:{_digest([dict(files), sorted(folders)])}"


def _git_state(head: str, refs: Mapping[str, str], index: bytes | None) -> str:
    """A repository's own refs, ``HEAD`` and what is staged. Remote-tracking refs are left out (an
    editor's background fetch moves them), and so are the file times git keeps in the index."""
    own = {name: value for name, value in refs.items() if not name.startswith("refs/remotes/")}
    staged = None if index is None else gitstate.index_entries(index)
    return _digest([head, own, staged])


# ---------------------------------------------------------------- taking, item by item


class _Taker:
    def __init__(
        self,
        store: SnapshotStore,
        snapshot: Snapshot,
        limits: Limits,
        after: Mapping[str, AfterContent],
    ) -> None:
        self.store = store
        self.snapshot = snapshot
        self.limits = limits
        self.after = after
        self.blobs = store.folder(snapshot.id) / "blobs"
        self.diffs = 0

    def take(self, touch: Touch) -> Item:
        try:
            if touch.kind is TouchKind.FILE:
                return self._file(touch)
            if touch.kind is TouchKind.REGISTRY:
                return self._registry(touch)
            if touch.kind is TouchKind.ENVIRONMENT:
                return self._environment(touch)
            return self._git(touch)
        except gitstate.GitStateError as exc:
            reason = str(exc) if exc.unsupported else f"could not be read ({exc})"
            asks = not exc.unsupported
            return Item(touch.kind.value, touch.target, kept=False, reason=reason, asks=asks)
        except OSError as exc:
            reason = f"could not be read ({exc.strerror or exc})"
            return Item(touch.kind.value, touch.target, kept=False, reason=reason, asks=True)

    def _room(self, size: int) -> str | None:
        """Why ``size`` more bytes cannot be kept, or ``None``."""
        if size > self.limits.file_bytes:
            return f"it is larger than the snapshot limit ({_mb(self.limits.file_bytes)})"
        if self.snapshot.bytes + size > self.limits.action_bytes:
            return f"the copies would take more than {_mb(self.limits.action_bytes)}"
        return None

    def _copy(self, path: str, size: int) -> str:
        """Copy a file into the blobs; its SHA-256."""
        self.blobs.mkdir(mode=0o700, parents=True, exist_ok=True)
        digest = hashlib.sha256()
        temp = self.blobs / f".copy-{secrets.token_hex(4)}"
        with open(path, "rb") as source, open(temp, "xb", opener=_for_its_owner) as target:
            while chunk := source.read(_CHUNK):
                digest.update(chunk)
                target.write(chunk)
        sha = digest.hexdigest()
        final = self.blobs / sha
        if final.exists():
            temp.unlink()
        else:
            moving.replace(temp, final)
            self.snapshot.bytes += size
        return sha

    def _keep_bytes(self, data: bytes) -> str:
        self.blobs.mkdir(mode=0o700, parents=True, exist_ok=True)
        sha = sha256_bytes(data)
        final = self.blobs / sha
        if not final.exists():
            with open(final, "xb", opener=_for_its_owner) as target:
                target.write(data)
            self.snapshot.bytes += len(data)
        return sha

    def _file(self, touch: Touch) -> Item:
        path = native_path(touch.target)
        item = Item(TouchKind.FILE.value, path)
        parent = real_folder(path)
        try:
            info = os.lstat(path)
        except FileNotFoundError:
            item.data = {"type": "missing", "parent": parent}
            self._after(item, touch, None)
            return item
        if _is_link(info):
            return _not_kept(item, "it is a link; the link itself is left as it is", asks=False)
        if stat.S_ISDIR(info.st_mode):
            item = self._folder(item)
            if item.kept:
                item.data["parent"] = parent
            return item
        if not stat.S_ISREG(info.st_mode):
            return _not_kept(item, "it is not a plain file (a device or pipe)", asks=False)
        problem = self._room(info.st_size)
        if problem:
            return _not_kept(item, problem)
        sha = self._copy(path, info.st_size)
        item.data = {"type": "file", "sha256": sha, "size": info.st_size, "parent": parent}
        item.data["mode"] = stat.S_IMODE(info.st_mode)
        self._after(item, touch, sha)
        return item

    def _after(self, item: Item, touch: Touch, before_sha: str | None) -> None:
        if touch.target not in self.after:
            return
        before = None
        if before_sha is not None:
            before = (self.blobs / before_sha).read_bytes()
        after = self.after[touch.target](before)
        if after is None:
            return
        item.data["after_sha256"] = sha256_bytes(after)
        diff = unified_diff(before, after, os.path.basename(item.target))
        if diff is None:
            return
        self.diffs += 1
        name = f"diff-{self.diffs}.patch"
        folder = self.store.folder(self.snapshot.id)
        folder.mkdir(parents=True, exist_ok=True)
        (folder / name).write_bytes(diff.encode("utf-8"))
        added, removed = diff_counts(diff)
        item.data.update(
            {
                "diff": name,
                "diff_sha256": sha256_bytes(diff.encode("utf-8")),
                "added": added,
                "removed": removed,
            }
        )

    def _folder(self, item: Item) -> Item:
        if os.path.basename(item.target).lower() in staging.REBUILDABLE:
            return _not_kept(item, "tools rebuild this folder", asks=False)
        entries: list[dict[str, Any]] = []
        folders: list[str] = []
        links = 0
        pending: list[tuple[str, int, int]] = []
        total = 0
        for folder, dirs, files in os.walk(item.target):
            relative = os.path.relpath(folder, item.target)
            for name in list(dirs):
                if _is_link(os.lstat(os.path.join(folder, name))):
                    dirs.remove(name)
                    links += 1
                else:
                    folders.append(os.path.normpath(os.path.join(relative, name)))
            for name in files:
                path = os.path.join(folder, name)
                info = os.lstat(path)
                if _is_link(info) or not stat.S_ISREG(info.st_mode):
                    links += 1  # links, devices and pipes are left as they are
                    continue
                if info.st_size > self.limits.file_bytes:
                    return _not_kept(item, f"{name} is larger than the snapshot limit")
                pending.append((path, info.st_size, stat.S_IMODE(info.st_mode)))
                total += info.st_size
                if len(pending) > MAX_FOLDER_FILES:
                    return _not_kept(item, f"it holds more than {MAX_FOLDER_FILES} files")
        if self.snapshot.bytes + total > self.limits.action_bytes:
            reason = f"the copies would take more than {_mb(self.limits.action_bytes)}"
            return _not_kept(item, reason)
        for path, size, mode in pending:
            sha = self._copy(path, size)
            name = os.path.relpath(path, item.target)
            entries.append({"path": name, "sha256": sha, "size": size, "mode": mode})
        item.data = {"type": "folder", "entries": entries, "folders": folders, "links": links}
        return item

    def _registry(self, touch: Touch) -> Item:
        item = Item(TouchKind.REGISTRY.value, touch.target)
        if self.store.registry is None:
            return _not_kept(item, "there is no registry on this system", asks=False)
        tree = _read_tree(self.store.registry, touch.target)
        if tree is None:
            item.data = {"existed": False, "keys": {}}
            return item
        values = sum(len(v) for v in tree.values())
        if len(tree) > MAX_REGISTRY_KEYS or values > MAX_REGISTRY_VALUES:
            return _not_kept(item, f"the key holds more than {MAX_REGISTRY_KEYS} subkeys")
        item.data = {"existed": True, "keys": tree}
        return item

    def _environment(self, touch: Touch) -> Item:
        item = Item(TouchKind.ENVIRONMENT.value, touch.target)
        if self.store.registry is None:
            return _not_kept(item, "there is no registry on this system", asks=False)
        scope, _, name = touch.target.partition(":")
        key = ENVIRONMENT_KEYS[scope]
        value = _find_value(self.store.registry, key, name)
        item.data = {
            "scope": scope,
            "name": name,
            "key": key,
            "existed": value is not None,
            "type": value.kind if value else None,
            "data": encode(value.kind, value.data) if value else None,
        }
        return item

    def _git(self, touch: Touch) -> Item:
        item = Item(TouchKind.GIT.value, touch.target)
        repo = gitstate.find_repository(native_path(touch.target))
        if repo is None:
            return _not_kept(item, "not in a git repository", asks=False)
        item.target = repo.top
        state = gitstate.read_state(repo)
        item.data = {
            "top": repo.top,
            "git_dir": repo.git_dir,
            "common_dir": repo.common_dir,
            "head": state.head,
            "refs": state.refs,
        }
        try:
            size = os.lstat(repo.index).st_size
        except FileNotFoundError:
            return item
        problem = self._room(size)
        if problem:
            item.data["index_not_kept"] = problem
            return item
        item.data["index_sha256"] = self._copy(repo.index, size)
        return item


def _for_its_owner(path: str, flags: int) -> int:
    """A copy of a file only its owner may read must be no more open than the file."""
    return os.open(path, flags, 0o600)


def _not_kept(item: Item, reason: str, *, asks: bool = True) -> Item:
    item.kept, item.reason, item.asks = False, reason, asks
    item.data = {}
    return item


def _mb(size: int) -> str:
    return f"{size / (1024 * 1024):.0f} MB"


def _read_current(path: str) -> bytes | None:
    """The file's bytes now, ``None`` if it is missing; a folder or link is an error."""
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(info.st_mode) or _is_link(info):
        raise SnapshotError(f"{path} is no longer a plain file")
    with open(path, "rb") as handle:
        return handle.read()


def _same_place(path: str, recorded: str) -> None:
    """Refuse to write or remove through a folder that has become a link or junction since."""
    if redirected(path, recorded):
        msg = f"a folder on the way to {path} is now a link to another place; it is left as it is"
        raise SnapshotError(msg)


def _write(path: str, data: bytes, mode: int | None = None) -> None:
    """Write ``data`` to ``path`` atomically, creating its folder; ``mode`` is the file's on
    Linux and macOS."""
    folder = os.path.dirname(path)
    os.makedirs(folder, exist_ok=True)
    temp = os.path.join(folder, f".{os.path.basename(path)}.prohori-{secrets.token_hex(3)}")
    opener = None if mode is None else _for_its_owner  # never more open than the file
    with open(temp, "xb", opener=opener) as handle:
        handle.write(data)
    if mode is not None and os.name != "nt":
        os.chmod(temp, mode)  # noqa: PTH101 - a string, as here
    moving.replace(temp, path)


def _remove_new(path: str, recorded: str) -> tuple[str, str]:
    """Remove a file the agent created; a folder is left (it may hold other work)."""
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return "unchanged", ""
    if stat.S_ISDIR(info.st_mode) and not _is_link(info):
        return "skipped", "a folder was created there; it is left as it is"
    _same_place(path, recorded)
    os.remove(path)
    return "restored", "removed (it did not exist before)"


def _from_dict(data: dict[str, Any]) -> Snapshot:
    items = [Item(**i) for i in data.get("items", [])]
    fields = {k: v for k, v in data.items() if k not in ("format", "items")}
    return Snapshot(items=items, **fields)


# ---------------------------------------------------------------- registry trees

#: A key tree: subkey path relative to the top (``""`` for the top) to its values, each
#: ``{"type": REG_*, "data": JSON}``.
Tree = dict[str, dict[str, dict[str, Any]]]


def _read_tree(registry: Registry, key: str) -> Tree | None:
    if registry.values(key) is None:
        return None
    tree: Tree = {}
    pending = [""]
    while pending:
        relative = pending.pop()
        full = key + ("\\" + relative if relative else "")
        values = registry.values(full) or {}
        tree[relative] = {
            name: {"type": v.kind, "data": encode(v.kind, v.data)} for name, v in values.items()
        }
        if len(tree) > MAX_REGISTRY_KEYS:
            break
        for sub in registry.subkeys(full):
            pending.append(f"{relative}\\{sub}" if relative else sub)
    return tree


def _tree_differences(wanted: Tree | None, current: Tree | None) -> list[str]:
    if wanted is None and current is None:
        return []
    if wanted is None:
        return ["the key was created after the snapshot"]
    if current is None:
        return ["the key was deleted"]
    lines: list[str] = []
    wanted_keys = {k.lower(): k for k in wanted}
    current_keys = {k.lower(): k for k in current}
    for lowered, name in sorted(wanted_keys.items()):
        if lowered not in current_keys:
            lines.append(f"missing subkey: {name or '(the key itself)'}")
            continue
        old, new = wanted[name], current[current_keys[lowered]]
        old_values = {n.lower(): (n, v) for n, v in old.items()}
        new_values = {n.lower(): (n, v) for n, v in new.items()}
        for value_key, (value_name, value) in sorted(old_values.items()):
            shown = f"{name}\\{value_name}" if name else value_name or "(default)"
            if value_key not in new_values:
                lines.append(f"missing value: {shown}")
            elif new_values[value_key][1] != value:
                lines.append(f"changed value: {shown}")
        lines.extend(
            f"new value: {(name + chr(92)) if name else ''}{n}"
            for k, (n, _v) in sorted(new_values.items())
            if k not in old_values
        )
    lines.extend(
        f"new subkey: {name}"
        for lowered, name in sorted(current_keys.items())
        if lowered not in wanted_keys
    )
    return lines


def _delete_tree(registry: Registry, key: str) -> None:
    for sub in registry.subkeys(key):
        _delete_tree(registry, f"{key}\\{sub}")
    registry.delete_key(key)


def _write_tree(registry: Registry, key: str, wanted: Tree, current: Tree) -> None:
    current_lower = {k.lower(): k for k in current}
    for relative in sorted(wanted, key=lambda k: k.count("\\") if k else -1):
        full = key + ("\\" + relative if relative else "")
        registry.create_key(full)
        now = current.get(current_lower.get(relative.lower(), ""), {})
        now_lower = {n.lower(): n for n in now}
        for name, value in wanted[relative].items():
            if now.get(now_lower.get(name.lower(), "\0")) != value:
                kind = int(value["type"])
                registry.set_value(full, name, Value(kind, decode(kind, value["data"])))
        wanted_lower = {n.lower() for n in wanted[relative]}
        for name in now:
            if name.lower() not in wanted_lower:
                registry.delete_value(full, name)
    wanted_lower = {k.lower() for k in wanted}
    for relative in sorted(current, key=lambda k: -k.count("\\")):
        if relative and relative.lower() not in wanted_lower:
            parent = relative.rsplit("\\", 1)[0] if "\\" in relative else ""
            if parent.lower() in wanted_lower:
                _delete_tree(registry, f"{key}\\{relative}")


def _find_value(registry: Registry, key: str, name: str) -> Value | None:
    values = registry.values(key) or {}
    return next((v for n, v in values.items() if n.lower() == name.lower()), None)


def _value_name(registry: Registry, key: str, name: str) -> str | None:
    values = registry.values(key) or {}
    return next((n for n in values if n.lower() == name.lower()), None)


def _shown(value: tuple[Any, Any] | None) -> str:
    if value is None:
        return "not set"
    text = str(value[1])
    return text if len(text) <= 200 else text[:200] + "..."


def _git_status(item: Item) -> Status:
    data = item.data
    repo = gitstate.Repository(data["top"], data["git_dir"], data["common_dir"])
    current = gitstate.read_state(repo)
    lines: list[str] = []
    if current.head != data["head"]:
        lines.append(f"HEAD: {data['head']} -> {current.head}")
    for ref in sorted(set(data["refs"]) | set(current.refs)):
        old, new = data["refs"].get(ref), current.refs.get(ref)
        if old != new:
            lines.append(f"{ref}: {old or '(none)'} -> {new or '(removed)'}")
    index_sha = data.get("index_sha256")
    if index_sha:
        now = _read_current(repo.index)
        if now is None or sha256_bytes(now) != index_sha:
            lines.append("the index (staged changes) differs")
    return Status(item.target, item.kind, "changed" if lines else "as before", tuple(lines))
