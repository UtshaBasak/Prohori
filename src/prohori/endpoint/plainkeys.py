# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Keys that lie in ordinary files (step 69b, ADR-0131). Read-only.

A key in a text file is there for every program that runs as you. This looks through a folder with
the scanner of the AI-agent guard (:mod:`prohori.endpoint.guard.dlp`) and tells the files, the kind
of key and what makes it worse: a file that Git keeps, whose content everybody gets who gets the
repository. **The key itself is never returned, shown or stored.**

Links are not followed, and folders that tools rebuild are left out.
"""

import os
import re
import stat
import subprocess
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

from prohori.endpoint.guard import dlp

MAX_FILES = 50_000
#: Longer files are data, not settings.
MAX_BYTES = dlp.MAX_SCAN_BYTES
MAX_FOUND = 500
SKIPPED = frozenset(
    {
        "node_modules",
        "__pycache__",
        ".venv",
        "venv",
        ".git",
        ".tox",
        ".mypy_cache",
        ".ruff_cache",
        ".pytest_cache",
        ".hypothesis",
        "site-packages",
    }
)
#: Files that cannot hold a key in plain text, or are looked at elsewhere.
_NOT_TEXT = frozenset(
    {
        ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".zip", ".gz", ".7z", ".rar",
        ".exe", ".dll", ".pyc", ".whl", ".mp3", ".mp4", ".mov", ".mkv", ".docx", ".xlsx", ".pptx",
        ".ttf", ".woff", ".woff2", ".parquet", ".db", ".sqlite", ".evtx",
    }
)  # fmt: skip
#: Files of settings, where a value next to the word "password" is one. In source code it is mostly
#: the name of a function: on this project the loose kinds gave some 40 false finds and no true one.
_SETTINGS = frozenset({".env", ".ini", ".cfg", ".conf", ".properties", ".json", ".toml", ".npmrc"})
_LOOSE = frozenset({"generic-secret", "url-password"})
#: What people and programs make as a key: long, with letters and digits, and no code around it.
_RANDOM = re.compile(r"(?=[^\d]*\d)(?=[^A-Za-z]*[A-Za-z])[A-Za-z0-9+/_=~!@#$%^&*-]{12,}")


@dataclass(frozen=True)
class Found:
    path: Path
    #: What kinds of key, in plain words.
    kinds: tuple[str, ...]
    #: Whether Git keeps the file; ``None`` when that could not be told.
    in_git: bool | None = None


@dataclass
class Search:
    found: list[Found] = field(default_factory=list)
    looked_at: int = 0
    #: There were more files or keys than the limits: not everything is told.
    cut: bool = False


def _files(folder: Path) -> Iterator[Path]:
    waiting = [folder]
    while waiting:
        try:
            with os.scandir(waiting.pop()) as entries:
                listed = sorted(entries, key=lambda e: e.name)
        except OSError:
            continue
        for entry in listed:
            try:
                info = entry.stat(follow_symlinks=False)
            except OSError:
                continue
            if stat.S_ISLNK(info.st_mode) or getattr(info, "st_reparse_tag", None):
                continue
            if stat.S_ISDIR(info.st_mode):
                if entry.name.lower() not in SKIPPED:
                    waiting.append(Path(entry.path))
            elif stat.S_ISREG(info.st_mode) and 0 < info.st_size <= MAX_BYTES:
                path = Path(entry.path)
                if path.suffix.lower() not in _NOT_TEXT:
                    yield path


def _kinds(path: Path) -> tuple[str, ...]:
    """The kinds of key in a file: those with a shape of their own, and in settings also values
    that stand beside a word such as "password" and look random."""
    found = dlp.scan_file(str(path), dlp.READ_KINDS)
    name = path.name.lower()
    if path.suffix.lower() in _SETTINGS or name.startswith(".env"):
        text = path.read_bytes().decode("utf-8", "replace")
        found += [
            hit
            for hit in dlp.find_secrets(text, _LOOSE)
            if hit.kind != "generic-secret" or _RANDOM.fullmatch(text[hit.start : hit.end])
        ]
    return tuple(sorted({hit.words for hit in found}))


def search(folder: Path) -> Search:
    """The files below ``folder`` that hold a key in plain text."""
    result = Search()
    hits: list[tuple[Path, tuple[str, ...]]] = []
    for path in _files(folder):
        if result.looked_at >= MAX_FILES or len(hits) >= MAX_FOUND:
            result.cut = True
            break
        result.looked_at += 1
        kinds = _kinds(path)
        if kinds:
            hits.append((path, kinds))
    tracked: dict[Path, set[str] | None] = {}
    for path, kinds in hits:
        if path.parent not in tracked:
            tracked[path.parent] = _in_git(path.parent)
        names = tracked[path.parent]
        result.found.append(Found(path, kinds, None if names is None else path.name in names))
    return result


def _in_git(folder: Path) -> set[str] | None:
    """The files directly in ``folder`` that Git keeps; ``None`` outside a repository."""
    try:
        done = subprocess.run(
            ["git", "-c", "core.fsmonitor=false", "ls-files", "-z", "--", "."],  # noqa: S607
            cwd=folder,
            capture_output=True,
            timeout=20,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if done.returncode != 0:
        return None
    names = done.stdout.decode("utf-8", "replace").split("\0")
    return {name for name in names if name and "/" not in name}
