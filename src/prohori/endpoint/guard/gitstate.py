# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""A git repository's refs and index, read from its files and put back with git.

The hook runs before every tool call, so reading a repository's state starts no git process:
``HEAD``, ``packed-refs`` and the loose refs under ``refs/`` are plain files. Putting a state
back (``prohori guard rollback``) runs ``git update-ref`` and ``git symbolic-ref``, which take
git's own locks, and copies the index back.

Commits themselves are not copied: a ref is set back to a commit that is still in the
repository. Commits nothing points to stay until git removes them (two weeks by default;
``git gc --prune=now`` is asked about), and a rollback first checks that each one is there.
Repositories that keep refs in the newer ``reftable`` format are not snapshotted.
"""

# Paths stay strings; nothing here follows links on purpose.
# ruff: noqa: PTH100, PTH110, PTH112, PTH113, PTH118, PTH120, PTH123

import hashlib
import os
import shutil
import struct
import subprocess
from dataclasses import dataclass, field

from prohori.endpoint import moving
from prohori.endpoint.onpath import on_path

#: More loose refs than this are not read one by one (the snapshot is not kept).
MAX_LOOSE_REFS = 5000
GIT_TIMEOUT_SECONDS = 30


class GitStateError(Exception):
    """A repository's state cannot be read or put back. ``unsupported`` marks a repository the
    snapshots do not cover at all (not a failure to ask about)."""

    def __init__(self, message: str, *, unsupported: bool = False) -> None:
        super().__init__(message)
        self.unsupported = unsupported


@dataclass(frozen=True)
class Repository:
    top: str
    #: This worktree's git folder (``.git``, or ``.git/worktrees/NAME`` for a linked worktree).
    git_dir: str
    #: The folder shared by all worktrees, which holds ``refs`` and ``packed-refs``.
    common_dir: str

    @property
    def index(self) -> str:
        return os.path.join(self.git_dir, "index")


@dataclass
class RefState:
    #: ``HEAD`` as written: ``ref: refs/heads/main`` or a commit id.
    head: str
    #: Every ref (``refs/heads/main``) to its commit id, or to ``ref: ...`` for a symbolic ref.
    refs: dict[str, str] = field(default_factory=dict)


def find_repository(start: str) -> Repository | None:
    """The repository that ``start`` (a folder) is in, or ``None``."""
    folder = os.path.abspath(start)
    while True:
        dot_git = os.path.join(folder, ".git")
        if os.path.isdir(dot_git):
            return _repository(folder, dot_git)
        if os.path.isfile(dot_git):
            git_dir = _gitdir_file(dot_git)
            return _repository(folder, git_dir) if git_dir else None
        parent = os.path.dirname(folder)
        if parent == folder:
            return None
        folder = parent


def _gitdir_file(path: str) -> str | None:
    try:
        with open(path, encoding="utf-8") as handle:
            line = handle.readline().strip()
    except OSError:
        return None
    if not line.startswith("gitdir:"):
        return None
    target = line.removeprefix("gitdir:").strip()
    return os.path.normpath(os.path.join(os.path.dirname(path), target))


def _repository(top: str, git_dir: str) -> Repository:
    try:
        with open(os.path.join(git_dir, "commondir"), encoding="utf-8") as handle:
            common = os.path.normpath(os.path.join(git_dir, handle.read().strip()))
    except OSError:
        common = git_dir  # not a linked worktree: everything is in its own git folder
    return Repository(top, git_dir, common)


def read_state(repo: Repository) -> RefState:
    """The repository's ``HEAD`` and refs, from its files."""
    if os.path.isdir(os.path.join(repo.common_dir, "reftable")):
        msg = "the repository keeps its refs in the reftable format"
        raise GitStateError(msg, unsupported=True)
    try:
        with open(os.path.join(repo.git_dir, "HEAD"), encoding="utf-8") as handle:
            head = handle.read().strip()
    except OSError as exc:
        raise GitStateError(f"cannot read HEAD ({exc.strerror or exc})") from exc
    refs = _packed(repo.common_dir)
    refs.update(_loose(repo.common_dir))
    return RefState(head, refs)


def _packed(common: str) -> dict[str, str]:
    refs: dict[str, str] = {}
    try:
        with open(os.path.join(common, "packed-refs"), encoding="utf-8") as handle:
            for line in handle:
                if line.startswith(("#", "^")):
                    continue
                sha, _, name = line.strip().partition(" ")
                if name:
                    refs[name] = sha
    except FileNotFoundError:
        return refs  # every ref is loose
    except OSError as exc:
        raise GitStateError(f"cannot read packed-refs ({exc.strerror or exc})") from exc
    return refs


def _loose(common: str) -> dict[str, str]:
    refs: dict[str, str] = {}
    base = os.path.join(common, "refs")
    for folder, _dirs, files in os.walk(base):
        for name in files:
            if name.endswith(".lock"):
                continue
            path = os.path.join(folder, name)
            ref = os.path.relpath(path, common).replace(os.sep, "/")
            try:
                with open(path, encoding="utf-8") as handle:
                    refs[ref] = handle.read().strip()
            except OSError as exc:
                raise GitStateError(f"cannot read {ref} ({exc.strerror or exc})") from exc
            if len(refs) > MAX_LOOSE_REFS:
                msg = f"the repository has more than {MAX_LOOSE_REFS} loose refs"
                raise GitStateError(msg, unsupported=True)
    return refs


def index_entries(data: bytes) -> str:
    """A hash of what the index stages: each entry's mode, content id, flags and path. The index
    also holds file times and sizes, which ``git status`` refreshes, so the file itself differs
    without anything being staged. A format not read here (version 4, SHA-256 repositories, a
    split index) gives the hash of the whole file: then any difference counts."""
    whole = hashlib.sha256(data).hexdigest()
    if len(data) < 32 or data[:4] != b"DIRC":
        return whole
    version, count = struct.unpack(">II", data[4:12])
    if version not in (2, 3):
        return whole
    digest = hashlib.sha256()
    position, end = 12, len(data) - 20  # the last 20 bytes are the file's checksum
    for _ in range(count):
        start = position
        if start + 62 > end:
            return whole
        (flags,) = struct.unpack(">H", data[start + 60 : start + 62])
        name_at = start + (64 if version == 3 and flags & 0x4000 else 62)
        name_end = data.find(b"\0", name_at, end)
        length = flags & 0x0FFF
        if name_end < 0 or (length < 0x0FFF and name_end - name_at != length):
            return whole
        digest.update(data[start + 24 : start + 28])  # the mode
        digest.update(data[start + 40 : name_end + 1])  # the content id, flags and path
        position = start + (name_end - start + 8) // 8 * 8  # padded with 1 to 8 NULs
    if data[position : position + 4] == b"link":
        return whole
    return digest.hexdigest()


# ---------------------------------------------------------------- putting a state back


def _git(repo: Repository, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 - fixed program, argument list
        [_which_git(), "-C", repo.top, *args],
        capture_output=True,
        text=True,
        timeout=GIT_TIMEOUT_SECONDS,
        check=False,
    )


def missing_commits(repo: Repository, ids: set[str]) -> set[str]:
    """The commit ids that are no longer in the repository."""
    wanted = sorted(i for i in ids if i and not i.startswith("ref:"))
    if not wanted:
        return set()
    result = subprocess.run(  # noqa: S603 - fixed program, argument list
        [_which_git(), "-C", repo.top, "cat-file", "--batch-check"],
        input="".join(f"{i}\n" for i in wanted),
        capture_output=True,
        text=True,
        timeout=GIT_TIMEOUT_SECONDS,
        check=False,
    )
    return {line.split()[0] for line in result.stdout.splitlines() if line.endswith(" missing")}


def _which_git() -> str:
    git = on_path("git")
    if git is None:
        raise GitStateError("git is not installed or not on PATH")
    return git


def restore_state(repo: Repository, wanted: RefState) -> list[str]:
    """Set every ref and ``HEAD`` back to ``wanted``; what was changed, in plain words."""
    current = read_state(repo)
    missing = missing_commits(repo, {*wanted.refs.values(), wanted.head})
    if missing:
        listed = ", ".join(sorted(m[:12] for m in missing))
        raise GitStateError(f"commits are no longer in the repository: {listed}")
    changed: list[str] = []
    for ref, value in sorted(wanted.refs.items()):
        if current.refs.get(ref) == value:
            continue
        if value.startswith("ref:"):
            _checked(_git(repo, "symbolic-ref", ref, value.removeprefix("ref:").strip()))
        else:
            _checked(_git(repo, "update-ref", ref, value))
        changed.append(f"{ref} set back to {_short(value)}")
    for ref in sorted(set(current.refs) - set(wanted.refs)):
        if current.refs[ref].startswith("ref:"):
            _checked(_git(repo, "symbolic-ref", "--delete", ref))
        else:
            _checked(_git(repo, "update-ref", "-d", ref))
        changed.append(f"{ref} removed (made after the snapshot)")
    if current.head != wanted.head:
        if wanted.head.startswith("ref:"):
            _checked(_git(repo, "symbolic-ref", "HEAD", wanted.head.removeprefix("ref:").strip()))
        else:
            _checked(_git(repo, "update-ref", "--no-deref", "HEAD", wanted.head))
        changed.append(f"HEAD set back to {_short(wanted.head)}")
    return changed


def _checked(result: subprocess.CompletedProcess[str]) -> None:
    if result.returncode != 0:
        raise GitStateError(result.stderr.strip() or f"git exited with {result.returncode}")


def _short(value: str) -> str:
    return value.removeprefix("ref:").strip() if value.startswith("ref:") else value[:12]


def remove_index(repo: Repository) -> None:
    """Take the index away where there was none (refused while git holds the index lock)."""
    if os.path.exists(repo.index + ".lock"):
        raise GitStateError("git is using the index (index.lock exists); try again")
    os.remove(repo.index)  # noqa: PTH107


def restore_index(repo: Repository, source: str) -> None:
    """Put a copy of the index back (refused while git holds the index lock)."""
    if os.path.exists(repo.index + ".lock"):
        raise GitStateError("git is using the index (index.lock exists); try again")
    temporary = repo.index + ".prohori"
    shutil.copyfile(source, temporary)
    moving.replace(temporary, repo.index)
