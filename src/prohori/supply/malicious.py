# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Packages known to be malicious, looked up offline (step 57b).

``prohori pkg update`` downloads the public OSV archives for PyPI, npm, crates.io and Go, keeps only
the entries of the OpenSSF malicious-packages list (``MAL-...``), and stores names and versions in a
small SQLite file in ``~/.prohori/guard/supply``, a folder the guard keeps agents out of. Nothing
else is downloaded and no name is ever sent anywhere: the whole list comes here, and every look-up
is local.

An entry can mean that a package was malicious from the start, or that some versions of an honest
package were (a stolen account). The two are kept apart, so ``chalk`` is not refused for one bad
release.
"""

import json
import sqlite3
import tempfile
import zipfile
from collections.abc import Iterable, Iterator
from contextlib import closing
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import IO, Any

import httpx

from prohori.supply.findings import MALICIOUS, WAS_MALICIOUS, Finding, Level
from prohori.supply.names import REGISTRY_NAMES, Ecosystem, normalise, popular

URLS = {
    Ecosystem.PYPI: "https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip",
    Ecosystem.NPM: "https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip",
    Ecosystem.CRATES: "https://osv-vulnerabilities.storage.googleapis.com/crates.io/all.zip",
    Ecosystem.GO: "https://osv-vulnerabilities.storage.googleapis.com/Go/all.zip",
}
#: The npm archive was 226 MB and the PyPI one 39 MB on 2026-12-23.
MAX_DOWNLOAD = 1024 * 1024 * 1024
MAX_ENTRY = 4 * 1024 * 1024
#: New malicious packages are reported every day: an older list is mentioned.
OLD_AFTER_DAYS = 7
FILE_NAME = "malicious.db"
_SCHEMA = """
CREATE TABLE packages (
    ecosystem TEXT NOT NULL, name TEXT NOT NULL, id TEXT NOT NULL,
    whole INTEGER NOT NULL, versions TEXT NOT NULL,
    PRIMARY KEY (ecosystem, name, id)
) WITHOUT ROWID;
CREATE TABLE lists (ecosystem TEXT PRIMARY KEY, retrieved TEXT NOT NULL);
"""


class ListError(Exception):
    """The list could not be renewed. The message is safe to show."""


@dataclass(frozen=True)
class Entry:
    """One report about one package."""

    name: str
    id: str
    #: Every version is malicious, not only :attr:`versions`.
    whole: bool
    versions: tuple[str, ...] = ()


def default_root() -> Path:
    from prohori.endpoint.guard import staging

    return staging.default_root() / "supply"


class MaliciousList:
    def __init__(self, root: Path | None = None) -> None:
        self.file = (root or default_root()) / FILE_NAME

    def _open(self) -> sqlite3.Connection | None:
        """Read-only; ``None`` when there is no list yet."""
        if not self.file.is_file():
            return None
        return sqlite3.connect(f"{self.file.as_uri()}?mode=ro", uri=True, timeout=1.0)

    def find(self, name: str, ecosystem: Ecosystem) -> list[Entry]:
        """The reports about ``name``; none when the list is missing or cannot be read. A Go path
        may lead into a module, so its parents are looked up as well."""
        key = normalise(name, ecosystem)
        if ecosystem is Ecosystem.GO and key.count("/") > 1:
            parent = self.find(key.rpartition("/")[0], ecosystem)
            if parent:
                return parent
        try:
            db = self._open()
            if db is None:
                return []
            with closing(db):
                rows = db.execute(
                    "SELECT id, whole, versions FROM packages WHERE ecosystem = ? AND name = ?",
                    (ecosystem.value, key),
                ).fetchall()
        except sqlite3.Error:
            return []
        return [Entry(key, i, bool(w), tuple(v.split(" ")) if v else ()) for i, w, v in rows]

    def retrieved(self) -> dict[Ecosystem, datetime]:
        """When each registry's list was downloaded."""
        try:
            db = self._open()
            if db is None:
                return {}
            with closing(db):
                rows = db.execute("SELECT ecosystem, retrieved FROM lists").fetchall()
        except sqlite3.Error:
            return {}
        return {Ecosystem(e): datetime.fromisoformat(t) for e, t in rows}

    def store(self, ecosystem: Ecosystem, entries: Iterable[Entry], now: datetime) -> int:
        """Replace one registry's list; the others stay. The number of reports stored."""
        from prohori.endpoint import moving

        self.file.parent.mkdir(parents=True, exist_ok=True)
        fresh = self.file.with_name(f"{FILE_NAME}.new")
        fresh.unlink(missing_ok=True)
        with closing(sqlite3.connect(fresh)) as db:
            db.executescript(_SCHEMA)
            if self.file.is_file():
                db.execute("ATTACH ? AS old", (str(self.file),))
                for table in ("packages", "lists"):
                    query = f"INSERT INTO {table} SELECT * FROM old.{table} WHERE ecosystem != ?"  # noqa: S608
                    db.execute(query, (ecosystem.value,))
                db.commit()
                db.execute("DETACH old")
            rows = (
                (ecosystem.value, normalise(e.name, ecosystem), e.id, e.whole, " ".join(e.versions))
                for e in entries
            )
            db.executemany("INSERT OR REPLACE INTO packages VALUES (?, ?, ?, ?, ?)", rows)
            db.execute("INSERT INTO lists VALUES (?, ?)", (ecosystem.value, now.isoformat()))
            db.commit()
            count = db.execute(
                "SELECT count(*) FROM packages WHERE ecosystem = ?", (ecosystem.value,)
            ).fetchone()[0]
        moving.replace(fresh, self.file)
        return int(count)


def read_archive(stream: IO[bytes], ecosystem: Ecosystem) -> Iterator[Entry]:
    """The malicious packages in an OSV archive.

    Raises:
        ListError: when it is not such an archive.
    """
    try:
        with zipfile.ZipFile(stream) as archive:
            for member in archive.infolist():
                if not member.filename.startswith("MAL-") or member.file_size > MAX_ENTRY:
                    continue
                try:
                    report = json.loads(archive.read(member))
                except (ValueError, RecursionError):
                    continue
                if isinstance(report, dict) and not report.get("withdrawn"):
                    yield from _entries(report, REGISTRY_NAMES[ecosystem])
    except (zipfile.BadZipFile, OSError, EOFError):
        raise ListError("the archive cannot be read") from None


def _entries(report: dict[str, Any], ecosystem: str) -> Iterator[Entry]:
    for affected in report.get("affected") or []:
        package = affected.get("package") or {}
        if package.get("ecosystem") != ecosystem or not package.get("name"):
            continue
        events = [
            event
            for r in affected.get("ranges") or []
            if r.get("type") != "GIT"
            for event in r.get("events") or []
        ]
        from_start = any(e.get("introduced") == "0" for e in events)
        ended = any("fixed" in e or "last_affected" in e for e in events)
        versions = tuple(v for v in map(str, affected.get("versions") or []) if " " not in v)
        yield Entry(str(package["name"]), str(report["id"]), from_start and not ended, versions)


def download(client: httpx.Client, ecosystem: Ecosystem, out: IO[bytes]) -> None:
    """Fetch the registry's OSV archive into ``out``.

    Raises:
        ListError: on any answer but a whole archive of a sensible size.
    """
    url = URLS[ecosystem]
    host = httpx.URL(url).host
    size = 0
    try:
        with client.stream("GET", url, follow_redirects=False) as answer:
            if answer.status_code != 200:
                raise ListError(f"{host} answered with HTTP {answer.status_code}")
            for part in answer.iter_bytes():
                size += len(part)
                if size > MAX_DOWNLOAD:
                    raise ListError(f"{host} sent more than {MAX_DOWNLOAD // 2**20} MB")
                out.write(part)
    except httpx.HTTPError as error:
        raise ListError(f"{host}: {type(error).__name__}") from None


def update(
    known: MaliciousList, client: httpx.Client, ecosystem: Ecosystem, now: datetime | None = None
) -> int:
    """Renew one registry's list; the number of reports in it.

    Raises:
        ListError: when that fails; the list stays as it was.
    """
    known.file.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryFile(dir=known.file.parent) as archive:
        download(client, ecosystem, archive)
        archive.seek(0)
        try:
            entries = list(read_archive(archive, ecosystem))
            if not entries:
                raise ListError("the archive holds no malicious packages, so it was not used")
            return known.store(ecosystem, entries, now or datetime.now(UTC))
        except (sqlite3.Error, OSError) as error:
            raise ListError(f"the list could not be stored ({error})") from None


def check(
    known: MaliciousList, name: str, ecosystem: Ecosystem, version: str = ""
) -> list[Finding]:
    """What the list says about installing ``name`` (at ``version``, when that is fixed)."""
    entries = known.find(name, ecosystem)
    version = version.removeprefix("v") if ecosystem is Ecosystem.GO else version
    bad = [e for e in entries if e.whole or (version and version in e.versions)]
    if bad:
        what = "this version" if not bad[0].whole else "it"
        reason = f"{what} is on the public list of malicious packages ({bad[0].id})"
        return [Finding(Level.HIGH, MALICIOUS, reason, name)]
    if entries and not version and normalise(name, ecosystem) not in popular(ecosystem):
        reason = (
            f"some versions of it are on the public list of malicious packages ({entries[0].id})"
        )
        return [Finding(Level.MEDIUM, WAS_MALICIOUS, reason, name)]
    return []


def age_note(known: MaliciousList, ecosystem: Ecosystem, now: datetime) -> str:
    """What the user should know about the list's age; empty when it is fresh."""
    retrieved = known.retrieved().get(ecosystem)
    if retrieved is None:
        return "there is no list of known malicious packages here yet; `prohori pkg update` gets it"
    days = (now - retrieved).days
    if days <= OLD_AFTER_DAYS:
        return ""
    return (
        f"the list of known malicious packages is {days} days old; `prohori pkg update` renews it"
    )
