# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Undoing a whole agent session (step 54b, ``prohori agents rollback SESSION``).

:func:`plan` works out what would be put back and changes nothing. For every file, registry key,
environment variable and git repository the session's snapshots hold, it follows the history: the
state before each action must be the one the action before it left, and the state now the one the
last action left. Where the history has a gap, someone or something else changed the target, and
it is left alone: a session's rollback never overwrites work it cannot account for. A target
whose last state is not known (a command with no hook after it) is left alone too, unless it is
gone, when putting it back overwrites nothing.

:func:`apply` first moves staged deletes back, then takes one snapshot of everything it is about
to change (so the rollback can be undone), checks each target once more and puts it back.
"""

# Paths stay strings: nothing here may follow a link, and os.lstat / os.walk do not.
# ruff: noqa: PTH118

import contextlib
import os
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field, replace
from datetime import datetime
from pathlib import Path, PurePath
from typing import Any

from prohori.endpoint.guard import gitstate, sessions, staging
from prohori.endpoint.guard.paths import redirected
from prohori.endpoint.guard.registry import announce_environment_change
from prohori.endpoint.guard.snapshot import (
    MISSING,
    Item,
    Limits,
    Outcome,
    Snapshot,
    SnapshotError,
    SnapshotStore,
)
from prohori.endpoint.guard.touches import Touch, TouchKind

CHANGED = "changed by something other than the session's recorded actions"
UNKNOWN = "what the agent's command left was not recorded, so later changes cannot be told apart"
PRUNED = "the copy from the start of the session is no longer kept"
PURGED = "it was staged and then deleted for good"
OCCUPIED = "something is at that path now"
STASHED = "work was stashed since the session began; `git stash list` shows it"
#: git commands that rewrite the files of the work tree, which snapshots do not hold.
_REWRITES = frozenset(
    [
        "am",
        "checkout",
        "cherry-pick",
        "clean",
        "merge",
        "pull",
        "rebase",
        "reset",
        "restore",
        "revert",
        "stash",
        "switch",
    ]
)
_UNLIMITED = Limits(2**62, 2**62)


class UndoError(Exception):
    """The session cannot be rolled back (any further); the message says why, and ``done`` what
    was already put back."""

    def __init__(self, message: str, done: Iterable[Outcome] = ()) -> None:
        super().__init__(message)
        self.done = list(done)


@dataclass(frozen=True)
class Link:
    """One action on one target: the state before it (``None``: not kept) and after it (``None``:
    not known; otherwise every state it can have left)."""

    at: float
    before: str | None
    after: frozenset[str] | None
    #: The copy of the state before, and the snapshot that holds it.
    item: Item | None = None
    snapshot: Snapshot | None = None
    #: Or the staged file that holds it.
    stored: str | None = None
    lost: str = PRUNED


@dataclass(frozen=True)
class Op:
    """One target to put back, from a snapshot's copy or a staged file."""

    kind: str
    target: str
    now: str
    goal: str
    item: Item
    snapshot: Snapshot | None = None
    stored: str | None = None
    at: float = 0.0

    @property
    def words(self) -> str:
        if self.kind == TouchKind.GIT:
            return "put back branches, HEAD and staged changes; the files on disk stay as they are"
        return "remove (the session created it)" if self.goal == MISSING else "put back"


@dataclass(frozen=True)
class Move:
    """One staged delete to move back."""

    staging: str
    target: str
    at: float


@dataclass(frozen=True)
class Left:
    """Something the rollback leaves as it is, and why."""

    kind: str
    target: str
    why: str


@dataclass
class Plan:
    session: str
    moves: list[Move] = field(default_factory=list)
    ops: list[Op] = field(default_factory=list)
    #: Targets left alone because their history has a gap or their copy is gone.
    left: list[Left] = field(default_factory=list)
    #: What no copy can undo, in plain words.
    by_hand: list[str] = field(default_factory=list)
    #: Folders to make again, and folders the session made that are empty once it is undone.
    folders: list[str] = field(default_factory=list)
    made: list[str] = field(default_factory=list)
    already: int = 0
    #: For those folders, the folder each was in, links followed, when it was copied.
    parents: dict[str, str] = field(default_factory=dict)

    @property
    def empty(self) -> bool:
        return self.count == 0

    @property
    def count(self) -> int:
        return len(self.moves) + len(self.ops) + len(self.bare) + len(self.made)

    @property
    def bare(self) -> list[str]:
        """The folders to make again that nothing put back is in."""
        filled = [x.target for x in self.ops] + [x.target for x in self.moves]
        return [f for f in self.folders if not any(_inside(t, f) is not None for t in filled)]


@dataclass
class Result:
    outcomes: list[Outcome] = field(default_factory=list)
    #: The snapshot of what was there before the rollback.
    undo: Snapshot | None = None

    @property
    def complete(self) -> bool:
        return all(o.result in ("restored", "unchanged") for o in self.outcomes)


# ---------------------------------------------------------------- the plan


def plan(
    session: sessions.Session,
    snapshots: SnapshotStore,
    stagings: Iterable[staging.Staging],
) -> Plan:
    """What rolling ``session`` back would do. Reads only."""
    if not session.one_session:
        msg = "the agent gave no session id, so its actions cannot be told from other sessions'"
        raise UndoError(msg)
    return _Planner(session, snapshots, list(stagings)).plan()


def _key(kind: str, target: str) -> tuple[str, str]:
    folded = os.path.normcase(target) if kind in (TouchKind.FILE, TouchKind.GIT) else target.lower()
    return kind, folded


def _inside(path: str, folder: str) -> str | None:
    """``path`` relative to ``folder`` (empty for the folder itself), or ``None``."""
    a, b = os.path.normcase(path), os.path.normcase(folder.rstrip("\\/"))
    if a == b:
        return ""
    return path[len(b) + 1 :] if a.startswith(b + os.sep) else None


@dataclass(frozen=True)
class _Staged:
    move: Move
    item: staging.Item


class _Planner:
    def __init__(
        self, session: sessions.Session, store: SnapshotStore, stagings: list[staging.Staging]
    ) -> None:
        self.session = session
        self.store = store
        self.kept = {s.id: s for s in store.snapshots()}
        self.stagings = {s.id: s for s in stagings}
        self.result = Plan(session.id)
        self.links: dict[tuple[str, str], list[Link]] = {}
        self.names: dict[tuple[str, str], str] = {}
        #: Folders deleted (with the files that were in them) and folders made, with the time.
        self.deleted: list[tuple[str, float, list[str]]] = []
        self.made: list[tuple[str, float]] = []
        #: Files and folders with no copy: what is known of files in them is not the start either.
        self.lost: list[str] = []
        #: Staged deletes that go back, the earliest first.
        self.back: list[_Staged] = []

    def plan(self) -> Plan:
        for step in self.session.steps:
            if step.outcome == sessions.REFUSED:
                continue  # it did not run, though its copy was taken
            if step.snapshot in self.kept:
                self._snapshot(self.kept[step.snapshot], step)
            elif step.snapshot is not None:
                self._pruned(step)
            self._by_hand(step)
        self._staged()
        for key in sorted(self.links):
            self._target(key)
        self.result.ops.sort(key=lambda o: o.at, reverse=True)
        self._folders()
        self.result.moves = [s.move for s in reversed(self.back)]
        self._commands()
        return self.result

    def _add(self, kind: str, target: str, link: Link) -> None:
        key = _key(kind, target)
        self.names.setdefault(key, target)
        links = self.links.setdefault(key, [])
        if link.snapshot is not None and any(x.snapshot is link.snapshot for x in links):
            return  # one command named the target twice (a folder and a file in it)
        links.append(link)

    # collecting

    def _snapshot(self, snapshot: Snapshot, step: sessions.Step) -> None:
        at = datetime.fromisoformat(snapshot.created).timestamp()
        for text in snapshot.unknown:
            self.result.by_hand.append(f"`{_short(step.what)}` also changed: {text}")
        for item in snapshot.items:
            if not item.kept:
                lost = f"no copy was kept ({item.reason})"
                self._add(item.kind, item.target, Link(at, None, None, lost=lost))
                if item.kind == TouchKind.FILE:
                    self.lost.append(item.target)
                continue
            data = item.data
            if "index_not_kept" in data:
                lost = f"its index was not copied ({data['index_not_kept']})"
                self._add(item.kind, item.target, Link(at, None, None, lost=lost))
                continue
            left = data.get("left")
            if item.kind == TouchKind.FILE and (
                data["type"] == "folder" or str(left).startswith("folder:")
            ):
                self._folder(snapshot, item, at)
                continue
            try:
                before = self.store.state_before(snapshot, item)
            except (OSError, SnapshotError) as exc:
                self._add(item.kind, item.target, Link(at, None, None, lost=str(exc)))
                continue
            after = None if left is None else frozenset({left})
            if left is None and data.get("after_sha256"):
                # A file tool's result is known from its input, if the call went ahead.
                after = frozenset({before, f"file:{data['after_sha256']}"})
            self._add(item.kind, item.target, Link(at, before, after, item, snapshot))

    def _folder(self, snapshot: Snapshot, item: Item, at: float) -> None:
        """A folder is followed file by file, so a file of yours in it does not matter."""
        data = item.data
        left = data.get("left")
        before = {e["path"]: e["sha256"] for e in data.get("entries", [])}
        modes = {e["path"]: e.get("mode") for e in data.get("entries", [])}
        if recorded := data.get("parent"):
            names = ("", *data.get("folders", ()), *data.get("left_folders", ()))
            for name in names:
                folder = os.path.normpath(os.path.join(item.target, name))
                below = PurePath(folder).relative_to(PurePath(item.target).parent).parent
                # The first record counts: a later one may have been taken through a link.
                self.result.parents.setdefault(folder, str(PurePath(recorded, below)))
        after: Mapping[str, str] | None = data.get("left_files")
        if left == MISSING:
            after = {}
        elif data["type"] == "folder" and left == self.store.state_before(snapshot, item):
            after = before
        if data["type"] == "folder" and left == MISSING:
            for folder in (item.target, *(os.path.join(item.target, f) for f in data["folders"])):
                paths = [os.path.join(item.target, name) for name in before]
                self.deleted.append((folder, at, [p for p in paths if _inside(p, folder)]))
        if data["type"] == "missing":
            inner = [os.path.join(item.target, f) for f in data.get("left_folders", ())]
            self.made += [(folder, at) for folder in (item.target, *inner)]
            if after is None:  # too many files to have listed
                self._add(item.kind, item.target, Link(at, MISSING, None, item, snapshot))
                return
        for name in sorted({*before, *(after or {})}):
            old = before.get(name)
            path = os.path.join(item.target, name)
            content: dict[str, Any] = {"type": MISSING}
            if old:
                content = {"type": "file", "sha256": old, "mode": modes.get(name)}
            if recorded := data.get("parent"):
                inside = PurePath(item.target).name, PurePath(name).parent
                content["parent"] = str(PurePath(recorded, *inside))
            copy = Item(item.kind, path, data=content)
            states = None
            if after is not None:
                states = frozenset({f"file:{after[name]}" if name in after else MISSING})
            state = f"file:{old}" if old else MISSING
            self._add(item.kind, path, Link(at, state, states, copy, snapshot))

    def _pruned(self, step: sessions.Step) -> None:
        for item in step.items:
            kind, target = str(item.get("kind")), str(item.get("target"))
            if step.left.get(target) != "unchanged":
                self._add(kind, target, Link(step.at, None, None))
                if kind == TouchKind.FILE:
                    self.lost.append(target)

    def _folders(self) -> None:
        """Which deleted folders to make again (those there before the session), and which folders
        the session made can go (those with nothing of anyone else's in them)."""
        new: list[str] = []
        for folder, at, files in sorted(self.deleted, key=lambda d: len(d[0]), reverse=True):
            made = any(t < at and _inside(folder, m) is not None for m, t in self.made)
            # A folder whose content all came with the session is taken to have come with it too.
            firsts = [min(self.links[_key(TouchKind.FILE, f)], key=lambda x: x.at) for f in files]
            fresh = [x.before == MISSING for x in firsts]
            fresh += [f in new for f, when, _ in self.deleted if when == at and _inside(f, folder)]
            if made or (fresh and all(fresh)):
                new.append(folder)
        self.result.folders = [
            f
            for f in dict.fromkeys(f for f, _, _ in self.deleted)
            if not os.path.lexists(f) and not any(_inside(f, n) is not None for n in new)
        ]
        going = {os.path.normcase(o.target) for o in self.result.ops if o.goal == MISSING}
        for folder in sorted({m for m, _ in self.made}, key=len, reverse=True):
            if any(_inside(folder, f) is not None for f, _, _ in self.deleted if f not in new):
                continue  # it was there before the session: deleted, then made again
            try:
                inside = {os.path.normcase(e.path) for e in os.scandir(folder)}
            except OSError:
                continue  # gone, or not a folder any more
            if inside <= going:
                self.result.made.append(folder)
                going.add(os.path.normcase(folder))

    def _staged(self) -> None:
        """Staged deletes: moved back when nothing is at the path, else a part of its history."""
        found = []
        for step in self.session.steps:
            source = self.stagings.get(step.staging or "")
            if source is None:
                continue
            at = datetime.fromisoformat(source.created).timestamp()
            found += [_Staged(Move(source.id, i.original, at), i) for i in source.items]
        found.sort(key=lambda s: s.move.at)
        for staged in found:
            item, move = staged.item, staged.move
            if item.state == "purged":
                link = Link(move.at, None, frozenset({MISSING}), lost=PURGED)
                self._add(TouchKind.FILE, item.original, link)
            if item.state != "staged":
                continue  # restored already, or never moved
            if any(_inside(item.original, s.item.original) is not None for s in self.back):
                # The same path (or one in it) was staged before: that one is the state to go
                # back to, and this one stays in staging.
                self.result.by_hand.append(
                    f"{item.original}: a later copy stays staged (prohori guard restore "
                    f"{move.staging} after moving the other away)"
                )
            elif not os.path.lexists(item.original):
                self.back.append(staged)
            elif item.kind == "folder":
                kept = f"the staged folder is kept (prohori guard restore {move.staging})"
                why = f"{OCCUPIED}; {kept}"
                self.result.left.append(Left("folder", item.original, why))
            else:
                link = Link(
                    move.at,
                    self._file_state(item.stored),
                    frozenset({MISSING}),
                    stored=item.stored,
                    item=Item(TouchKind.FILE.value, item.original, data={"parent": item.parent}),
                )
                self._add(TouchKind.FILE, item.original, link)

    # judging

    def _file_state(self, path: str) -> str | None:
        return self.store.state_now(Item(TouchKind.FILE.value, path))

    def _now(self, key: tuple[str, str], links: list[Link]) -> tuple[str | None, list[Link]]:
        """The target's state (once staged deletes are back), and the actions that led to it."""
        kind, target = key[0], self.names[key]
        if kind == TouchKind.FILE:
            # The innermost staged path is the one that holds the file.
            for staged in sorted(self.back, key=lambda s: -len(s.item.original)):
                inside = _inside(target, staged.item.original)
                if inside is not None:
                    stored = os.path.join(staged.item.stored, inside) if inside else ""
                    state = self._file_state(stored or staged.item.stored)
                    return state, [x for x in links if x.at < staged.move.at]
            return self._file_state(target), links
        item = next((x.item for x in links if x.item is not None), None)
        return (None if item is None else self.store.state_now(item)), links

    def _target(self, key: tuple[str, str]) -> None:
        kind, target = key[0], self.names[key]
        links = sorted(self.links[key], key=lambda x: x.at)
        try:
            now, links = self._now(key, links)
        except (OSError, gitstate.GitStateError, SnapshotError) as exc:
            self.result.left.append(Left(kind, target, f"it cannot be read now ({exc})"))
            return
        if not links:
            return  # moving the staged delete back is all there is to do
        first = links[0]
        if first.before is not None and now == first.before:
            self.result.already += 1
            return
        why = first.lost if first.before is None else _gap(links, now)
        if kind == TouchKind.FILE and any(_inside(target, folder) for folder in self.lost):
            why = why or PRUNED
        if not why and kind == TouchKind.GIT:
            why = self._stashed(first)
        if why or now is None or first.before is None:
            self.result.left.append(Left(kind, target, why or UNKNOWN))
            return
        item = first.item or Item(kind, target)
        self.result.ops.append(
            Op(kind, target, now, first.before, item, first.snapshot, first.stored, first.at)
        )

    def _stashed(self, first: Link) -> str:
        """A stash may hold work of yours from before the session, taken out of the files: its ref
        is not removed."""
        assert first.item is not None  # noqa: S101 - git links always come from a snapshot
        data = first.item.data
        repo = gitstate.Repository(data["top"], data["git_dir"], data["common_dir"])
        now = gitstate.read_state(repo).refs.get("refs/stash")
        return STASHED if now != data["refs"].get("refs/stash") else ""

    # what stays to be done by hand

    def _by_hand(self, step: sessions.Step) -> None:
        if step.outcome == sessions.ROLLED_BACK:
            return
        doubt = "" if step.done else "if it ran, "
        if step.outcome == sessions.ASKED:
            doubt = "if you allowed it, "
        if "outbound" in step.checks:
            self.result.by_hand.append(
                f"{doubt}`{_short(step.what)}` sent something out; undo it where it went"
            )
        if step.is_command and _rewrites(step.what):
            self.result.by_hand.append(
                f"{doubt}`{_short(step.what)}` may have rewritten files git tracks; compare "
                "them with `git status` and `git diff`"
            )

    def _commands(self) -> None:
        count = sum(
            s.is_command and s.outcome != sessions.REFUSED and not s.snapshot
            for s in self.session.steps
        )
        if count:
            self.result.by_hand.append(
                f"{count} other command(s) ran or may have run; what their programs changed is not "
                f"known (prohori agents session {self.session.id})"
            )
        self.result.by_hand = list(dict.fromkeys(self.result.by_hand))


def _gap(links: list[Link], now: str | None) -> str:
    """Why the history of a target cannot be followed to its state now (empty: it can)."""
    for index, link in enumerate(links):
        seen = links[index + 1].before if index + 1 < len(links) else now
        if index + 1 < len(links) and seen is None:
            continue  # that state was not kept: nothing to compare with
        if link.after is None:
            # Nothing changed, or it is gone and putting it back overwrites nothing.
            if seen not in (link.before, MISSING):
                return UNKNOWN
        elif seen not in link.after:
            return CHANGED
    return ""


def _rewrites(command: str) -> bool:
    for part in re.split(r"[|;&\n]", command):
        words = part.split()
        if "git" in words and _REWRITES.intersection(words[words.index("git") + 1 :]):
            return True
    return False


def _short(text: str) -> str:
    text = " ".join(text.split())
    return text if len(text) <= 80 else text[:77] + "..."


# ---------------------------------------------------------------- doing it


def apply(todo: Plan, snapshots: SnapshotStore, store: staging.Store) -> Result:
    """Carry a plan out. Raises :class:`UndoError` when what is there cannot be kept first (only
    staged deletes have been moved back then)."""
    result = Result()
    for move in todo.moves:
        result.outcomes.append(_move_back(move, store))
    for folder in todo.folders:
        if redirected(folder, todo.parents.get(folder, "")):
            result.outcomes.append(Outcome(folder, "folder", "failed", LINKED))
            continue
        try:
            os.makedirs(folder, exist_ok=True)  # noqa: PTH103
        except OSError as exc:
            result.outcomes.append(Outcome(folder, "folder", "failed", str(exc)))
    if not todo.ops:
        _remove_made(todo, result)
        return result
    try:
        undo = snapshots.take(
            [Touch(TouchKind(o.kind), o.target) for o in todo.ops],
            session=todo.session,
            tool=sessions.ROLLBACK_TOOL,
            summary=f"before rollback of session {todo.session}",
            limits=_UNLIMITED,
            origin="rollback",
        )
    except OSError as exc:
        msg = f"cannot keep a copy of what the rollback would overwrite ({exc})"
        raise UndoError(msg, result.outcomes) from exc
    result.undo = undo
    kept = {_key(i.kind, i.target) for i in undo.items if i.kept}
    # Keys can hold one another, so all are checked before the first is written.
    ready = [(op, _still(op, snapshots)) for op in todo.ops]
    for op, same in ready:
        if _key(op.kind, op.target) not in kept:
            outcome = Outcome(op.target, op.kind, "skipped", "what is there cannot be kept first")
        elif not same or (op.kind == TouchKind.FILE and not _still(op, snapshots)):
            outcome = Outcome(op.target, op.kind, "conflict", "changed a moment ago; left as it is")
        else:
            outcome = _put_back(op, snapshots)
            if outcome.result in ("restored", "unchanged") and not _still(op, snapshots, op.goal):
                outcome = replace(outcome, result="failed", detail="it does not read as before")
        result.outcomes.append(outcome)
    _remove_made(todo, result)
    if any(o.kind == TouchKind.ENVIRONMENT and o.result == "restored" for o in result.outcomes):
        announce_environment_change()
    with contextlib.suppress(OSError, SnapshotError):  # unsealed, it still puts things back
        snapshots.seal(undo.id)
        result.undo = snapshots.get(undo.id)
    return result


LINKED = "it or a folder on the way is now a link to another place; left as it is"


def _is_a_link(folder: str) -> bool:
    isjunction = getattr(os.path, "isjunction", None)  # Python 3.12+
    return Path(folder).is_symlink() or bool(isjunction and isjunction(folder))


def _remove_made(todo: Plan, result: Result) -> None:
    for folder in todo.made:  # the innermost first
        if _is_a_link(folder) or redirected(folder, todo.parents.get(folder, "")):
            result.outcomes.append(Outcome(folder, "folder", "conflict", LINKED))
            continue
        try:
            os.rmdir(folder)  # noqa: PTH106 - only ever removes an empty folder
        except OSError as exc:
            result.outcomes.append(Outcome(folder, "folder", "conflict", exc.strerror or str(exc)))
        else:
            result.outcomes.append(Outcome(folder, "folder", "restored", "removed"))


def _move_back(move: Move, store: staging.Store) -> Outcome:
    try:
        done = store.restore(move.staging, only=[move.target])
    except (staging.StagingError, OSError) as exc:
        return Outcome(move.target, "staged", "failed", str(exc))
    item = next(i for i in done.items if i.original == move.target)
    if item.state == "restored":
        return Outcome(move.target, "staged", "restored")
    return Outcome(move.target, "staged", "failed", item.error)


def _still(op: Op, snapshots: SnapshotStore, wanted: str = "") -> bool:
    """Whether the target is as the plan found it (or as ``wanted``)."""
    item = replace(op.item, target=op.target)
    try:
        return snapshots.state_now(item) == (wanted or op.now)
    except (OSError, gitstate.GitStateError, SnapshotError):
        return False


def _put_back(op: Op, snapshots: SnapshotStore) -> Outcome:
    if op.stored is not None:
        try:
            snapshots.write_file(op.target, op.stored, op.item.data.get("parent", ""))
        except (OSError, SnapshotError) as exc:
            return Outcome(op.target, op.kind, "failed", str(exc))
        return Outcome(op.target, op.kind, "restored", "from its staged copy")
    if op.snapshot is None:
        return Outcome(op.target, op.kind, "failed", PRUNED)
    item = op.item
    if op.kind == TouchKind.GIT:
        # Remote-tracking refs say where the remote is, not what the session did.
        data = item.data
        repo = gitstate.Repository(data["top"], data["git_dir"], data["common_dir"])
        try:
            now = gitstate.read_state(repo).refs
        except gitstate.GitStateError as exc:
            return Outcome(op.target, op.kind, "failed", str(exc))
        remotes = {n: v for n, v in now.items() if n.startswith("refs/remotes/")}
        own = {n: v for n, v in data["refs"].items() if not n.startswith("refs/remotes/")}
        item = replace(item, data={**data, "refs": {**own, **remotes}})
    return snapshots.restore_item(op.snapshot, item)
