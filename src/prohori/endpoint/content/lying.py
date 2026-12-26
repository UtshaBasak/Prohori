# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Keys and passwords that lie in files (step 87b, ADR-0171). Reads, changes nothing.

What a password thief looks for first, looked for by you: keys by their shape (the patterns of the
agents' guard), lists of passwords that browsers and password programs write out, key files without
a passphrase, and files whose name says "passwords". The values themselves are never shown, not
even in part: only where they are and what they are.
"""

import lzma
import os
import re
import stat
import zipfile
import zlib
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

from prohori.endpoint.guard import dlp
from prohori.supply.findings import Level

MAX_FILE = 5 * 1024 * 1024
MAX_FILES = 200_000
MAX_OFFICE = 20 * 1024 * 1024
#: Folders programs fill by themselves; nobody keeps a password there by hand.
SKIPPED = frozenset(
    [
        "node_modules", ".git", ".venv", "venv", "__pycache__", "site-packages", ".tox",
        ".mypy_cache", ".ruff_cache", "$recycle.bin", "windowsapps",
    ]
)  # fmt: skip
#: Kinds of content that hold no text.
_BINARY = frozenset(
    [
        "exe", "dll", "sys", "msi", "png", "jpg", "jpeg", "gif", "bmp", "ico", "webp", "mp3",
        "mp4", "mkv", "avi", "mov", "wav", "flac", "zip", "7z", "rar", "gz", "xz", "bz2", "iso",
        "vhd", "vhdx", "pdf", "woff", "woff2", "ttf", "otf", "pyc", "pyd", "so", "class", "jar",
        "parquet", "db", "sqlite", "sqlite3", "bin",
    ]
)  # fmt: skip
_OFFICE = frozenset({"docx", "xlsx", "pptx"})
_NAMED = re.compile(
    r"(?:^|[^a-z])(?:passwords?|passwort|passwoerter|contrase[nñ]as?|mots? de passe|logins?"
    r"|credentials?|pass ?words? list|পাসওয়ার্ড)(?:[^a-z]|$)",
    re.IGNORECASE,
)
_NAMED_ENDINGS = frozenset(
    [
        "txt", "doc", "docx", "xls", "xlsx", "csv", "odt", "ods", "rtf", "md", "html", "one",
    ]
)  # fmt: skip
#: The first line of the lists browsers and password programs write out.
_EXPORT = re.compile(
    r"^[\ufeff\"]*(?=[^\n]*\b(?:url|login_uri|website|hostname|title|name)\b)"
    r"(?=[^\n]*\b(?:username|login_username|user ?name|login)\b)[^\n]*\b(?:login_)?password\b",
    re.IGNORECASE,
)
_LOCKED_KEY = re.compile(r"BEGIN ENCRYPTED|Proc-Type: 4,ENCRYPTED|aes256-c|bcrypt")
_SYNCED = re.compile(
    r"[\\/](?:OneDrive[^\\/]*|Dropbox|Google Drive|My Drive|iCloudDrive)[\\/]", re.IGNORECASE
)
#: One of these stands in every key known by its shape; looking for them first is much faster.
_HINT = re.compile(
    r"A[KSBC][ICA][AC]|gh[pousr]_|github_pat|glpat-|xox|hooks\.slack|webhooks|_live_|AIza|sk-|hf_"
    r"|npm_|pypi-|SG\.|AccountKey|PRIVATE KEY|secret_?(?:access_?)?key",
    re.IGNORECASE,
)
_TEXT = re.compile(r"<[^<>]+>")


@dataclass(frozen=True)
class Lying:
    """One thing that lies in a file."""

    path: str
    line: int
    kind: str
    words: str
    level: Level


@dataclass
class Report:
    found: list[Lying] = field(default_factory=list)
    files: int = 0
    not_read: int = 0
    cut: bool = False

    @property
    def paths(self) -> list[str]:
        return list(dict.fromkeys(f.path for f in self.found))


_UNREADABLE = (
    OSError,
    zipfile.BadZipFile,
    zlib.error,
    lzma.LZMAError,
    EOFError,
    ValueError,
    NotImplementedError,
    RuntimeError,
)


def scan(places: Iterable[Path], *, everything: bool = False) -> Report:
    """Look through files and folders, without following links."""
    report = Report()
    for path in _files(places, report):
        report.files += 1
        if report.files > MAX_FILES:
            report.cut = True
            break
        try:
            report.found += _in(path, everything=everything)
        except _UNREADABLE:  # one damaged file must not end the search in the others
            report.not_read += 1
    order = list(Level)
    report.found.sort(key=lambda f: (order.index(f.level), f.path, f.line))
    return report


def _files(places: Iterable[Path], report: Report) -> Iterator[Path]:
    for place in places:
        if place.is_file():
            yield place
            continue
        waiting = [place]
        while waiting:
            folder = waiting.pop()
            try:
                with os.scandir(folder) as entries:
                    rows = sorted(entries, key=lambda e: e.name.casefold())
            except OSError:
                report.not_read += 1
                continue
            for entry in rows:
                try:
                    info = entry.stat(follow_symlinks=False)
                except OSError:
                    report.not_read += 1
                    continue
                # A link, a junction, or a file that is only in the cloud: reading it fetches it.
                if entry.is_symlink() or getattr(info, "st_file_attributes", 0) & 0x401400:
                    continue
                if stat.S_ISDIR(info.st_mode):
                    if entry.name.casefold() not in SKIPPED:
                        waiting.append(Path(entry.path))
                elif stat.S_ISREG(info.st_mode):
                    yield Path(entry.path)


def _in(path: Path, *, everything: bool) -> Iterator[Lying]:
    ending = path.suffix[1:].lower()
    name, size = str(path), path.stat().st_size
    if ending in _NAMED_ENDINGS and _NAMED.search(path.stem.replace("_", " ")) and size:
        words = "a file named as if it held passwords"
        yield Lying(name, 0, "named", words, Level.MEDIUM)
    if ending in _OFFICE and size <= MAX_OFFICE:
        yield from _judge(name, _office_text(path), everything=everything, lines=False)
        return
    if ending in _BINARY or size > MAX_FILE or not size:
        return
    data = path.read_bytes()
    if b"\0" in data[:4096] and not data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return
    code = "utf-16" if data.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8"
    yield from _judge(name, data.decode(code, "replace"), everything=everything)


def _judge(name: str, text: str, *, everything: bool, lines: bool = True) -> Iterator[Lying]:
    if _EXPORT.match(text[:2000]):
        count = max(text.count("\n") - 1, 1)
        words = f"a list of passwords as browsers write it out, about {count} of them"
        yield Lying(name, 1, "password-list", words, Level.HIGH)
        return
    if not everything and _HINT.search(text) is None:
        return
    only = None if everything else dlp.READ_KINDS
    line, counted = 1, 0
    for hit in dlp.find_secrets(text, only):
        words, level = hit.words, Level.HIGH
        if hit.kind == "private-key" and _LOCKED_KEY.search(text[hit.start : hit.start + 400]):
            words, level = "a private key with a passphrase", Level.INFO
        elif hit.kind not in dlp.READ_KINDS:
            level = Level.MEDIUM
        line += text.count("\n", counted, hit.start)
        counted = hit.start
        yield Lying(name, line if lines else 0, hit.kind, words, level)


def _office_text(path: Path) -> str:
    """The text of a docx, xlsx or pptx, without its marks."""
    parts, room = [], MAX_FILE
    with zipfile.ZipFile(path) as archive:
        for entry in archive.infolist():
            if not re.search(r"(?:document|sharedStrings|slide\d+)\.xml$", entry.filename):
                continue
            with archive.open(entry) as inner:
                data = inner.read(room)
            room -= len(data)
            parts.append(_TEXT.sub(" ", data.decode("utf-8", "replace")))
            if room <= 0:
                break
    return "\n".join(parts)


def is_synced(path: str) -> bool:
    """Whether the file also lies on somebody else's computer."""
    return _SYNCED.search(path) is not None
