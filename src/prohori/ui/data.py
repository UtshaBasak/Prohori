# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""What the pages show: incidents and alerts from a triage folder or from the DuckDB file.

Both are only read. The DuckDB file is opened for each question and closed again, so that the
pipeline can write to it in between. Files and rows may come from somebody else: what does not
fit the schema is left out and counted, and no path or SQL is ever made from a request.
"""

import threading
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Generic, Protocol, TypeVar

from pydantic import BaseModel, ValidationError

from prohori.incidents.files import documents
from prohori.schema import Alert, Incident, Severity

if TYPE_CHECKING:
    import duckdb

INCIDENTS_FILE = "incidents.jsonl"
#: Largest file read, in bytes, and the most folders of a folder looked into.
MAX_FILE_BYTES = 64 * 1024 * 1024
MAX_FOLDERS = 200
DATABASE_SUFFIXES = frozenset({".duckdb", ".db"})
_RANK = {severity: rank for rank, severity in enumerate(Severity)}

T = TypeVar("T")
M = TypeVar("M", bound=BaseModel)


class SourceError(Exception):
    """The data cannot be read now; the message is for the person at the browser."""


@dataclass(frozen=True)
class Wanted:
    """What a list is narrowed down to."""

    text: str = ""
    severity: Severity | None = None
    rule: str = ""


@dataclass(frozen=True)
class Found(Generic[T]):
    """One page of a list, and how many there are in all."""

    items: list[T]
    total: int


@dataclass(frozen=True)
class AlertHit:
    alert: Alert
    incident_id: str = ""  # where the source knows it


@dataclass(frozen=True)
class Overview:
    """The numbers of the first page."""

    severities: dict[Severity, int]
    alerts: int
    latest: list[Incident]


class Source(Protocol):
    """Where incidents and alerts come from."""

    @property
    def name(self) -> str:
        """What it is, for the pages."""

    @property
    def hint(self) -> str:
        """What a reader has to know about its alerts."""

    def overview(self, latest: int) -> Overview:
        """The counts, and the ``latest`` worst incidents."""

    def incidents(self, wanted: Wanted, offset: int, limit: int) -> Found[Incident]:
        """The incidents that fit, the worst first."""

    def incident(self, incident_id: str) -> Incident | None:
        """The incident of that id."""

    def alerts(self, wanted: Wanted, offset: int, limit: int) -> Found[AlertHit]:
        """The alerts that fit, the newest first."""

    def about(self, address: str, limit: int) -> Found[Incident]:
        """The incidents an IP address is part of, whole addresses only, the worst first."""

    def left_out(self) -> int:
        """How many entries of the last look did not fit and were left out."""


def _worst_first(incident: Incident) -> tuple[int, float, float, str]:
    return (
        -_RANK[incident.severity],
        -incident.score,
        -incident.last_seen.timestamp(),
        incident.id,
    )


def _says(texts: Iterable[str], wanted: str) -> bool:
    return any(wanted in text.casefold() for text in texts)


def _incident_texts(incident: Incident) -> Iterable[str]:
    yield incident.id
    yield incident.title
    for values in incident.entities.values():
        yield from values
    for alert in incident.alerts:
        yield alert.detector_id


def _alert_texts(alert: Alert) -> Iterable[str]:
    yield alert.detector_id
    yield alert.title
    yield alert.explanation
    yield from alert.entities.values()


# ---------------------------------------------------------------------- a folder


@dataclass(frozen=True)
class _Read:
    stamp: tuple[int, int]
    incidents: tuple[Incident, ...]
    left_out: int
    #: Why nothing of the file could be read.
    problem: str = ""


def _read_file(path: Path, stamp: tuple[int, int]) -> _Read:
    try:
        with path.open("rb") as handle:
            data = handle.read(MAX_FILE_BYTES + 1)
    except OSError as error:
        raise SourceError(f"{path.name} cannot be read: {error.strerror or error}") from None
    if len(data) > MAX_FILE_BYTES:
        raise SourceError(f"{path.name} is larger than {MAX_FILE_BYTES // (1024 * 1024)} MiB")
    try:
        lines = documents(data)
    except RecursionError:
        raise SourceError(f"{path.name} is nested too deeply") from None
    fitting, left_out = _fitting(lines, Incident)
    return _Read(stamp, tuple(fitting), left_out)


def _fitting(records: Iterable[str], model: type[M]) -> tuple[list[M], int]:
    """The records that fit the schema, and how many did not."""
    fitting, left_out = [], 0
    for record in records:
        try:
            fitting.append(model.model_validate_json(record))
        except (ValidationError, RecursionError):
            left_out += 1
    return fitting, left_out


@dataclass
class FolderSource:
    """A folder ``prohori triage`` or ``prohori demo`` wrote, or one file of incidents.

    ``path`` may hold ``incidents.jsonl`` itself or in the folders right below it. The files are
    read again when they change.
    """

    path: Path
    _seen: dict[Path, _Read] = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock)

    @property
    def name(self) -> str:
        return self.path.name or str(self.path)

    @property
    def hint(self) -> str:
        return "Listed are the alerts that belong to an incident; the triage keeps no others."

    def files(self) -> list[Path]:
        if self.path.is_file():
            return [self.path]
        if not self.path.exists():  # the app before its first check
            return []
        try:
            # The app names them by their date: the newest are the ones somebody looks for.
            inner = sorted((p for p in self.path.iterdir() if p.is_dir()), reverse=True)
            inner = inner[:MAX_FOLDERS]
        except OSError as error:
            msg = f"the folder {self.name} cannot be read: {error.strerror or error}"
            raise SourceError(msg) from None
        places = [self.path, *inner]
        return [p / INCIDENTS_FILE for p in places if (p / INCIDENTS_FILE).is_file()]

    def _all(self) -> list[Incident]:
        with self._lock:
            now: dict[Path, _Read] = {}
            for path in self.files():
                try:
                    info = path.stat()
                except OSError:  # taken away in this moment
                    continue
                stamp = (info.st_mtime_ns, info.st_size)
                before = self._seen.get(path)
                if before is not None and before.stamp == stamp:
                    now[path] = before
                    continue
                try:
                    now[path] = _read_file(path, stamp)
                except SourceError as error:
                    if path == self.path:
                        raise
                    # One bad file does not hide the others.
                    now[path] = _Read(stamp, (), 1, str(error))
            self._seen = now
        found: dict[str, Incident] = {}
        for read in now.values():
            for incident in read.incidents:
                found.setdefault(incident.id, incident)
        return sorted(found.values(), key=_worst_first)

    def left_out(self) -> int:
        with self._lock:
            return sum(read.left_out for read in self._seen.values())

    def problems(self) -> list[str]:
        with self._lock:
            return [read.problem for read in self._seen.values() if read.problem]

    def overview(self, latest: int) -> Overview:
        every = self._all()
        return Overview(
            severities={s: sum(i.severity is s for i in every) for s in Severity},
            alerts=len({a.id for i in every for a in i.alerts}),
            latest=every[:latest],
        )

    def incident(self, incident_id: str) -> Incident | None:
        return next((i for i in self._all() if i.id == incident_id), None)

    def incidents(self, wanted: Wanted, offset: int, limit: int) -> Found[Incident]:
        text = wanted.text.casefold()
        found = [
            i
            for i in self._all()
            if (wanted.severity is None or i.severity is wanted.severity)
            and (not text or _says(_incident_texts(i), text))
        ]
        return Found(found[offset : offset + limit], len(found))

    def alerts(self, wanted: Wanted, offset: int, limit: int) -> Found[AlertHit]:
        text = wanted.text.casefold()
        found: dict[str, AlertHit] = {}
        for incident in self._all():
            for alert in incident.alerts:
                if (
                    (wanted.severity is None or alert.severity is wanted.severity)
                    and (not wanted.rule or alert.detector_id == wanted.rule)
                    and (not text or _says(_alert_texts(alert), text))
                ):
                    found.setdefault(alert.id, AlertHit(alert, incident.id))
        hits = sorted(found.values(), key=lambda h: (-h.alert.last_seen.timestamp(), h.alert.id))
        return Found(hits[offset : offset + limit], len(hits))

    def about(self, address: str, limit: int) -> Found[Incident]:
        found = [
            i
            for i in self._all()
            if any(address == indicator.value for indicator in i.indicators)
            or any(address in values for values in i.entities.values())
        ]
        return Found(found[:limit], len(found))


# ---------------------------------------------------------------------- the DuckDB file

#: The severities as numbers, worst first when sorted downwards.
_BY_SEVERITY = (
    "CASE severity "
    + " ".join(f"WHEN '{severity.value}' THEN {rank}" for severity, rank in _RANK.items())
    + " ELSE -1 END"
)
_WORST_FIRST = f"{_BY_SEVERITY} DESC, score DESC, last_seen DESC, id"
_ABOUT = (
    "(list_contains(json_extract_string(record, '$.indicators[*].value'), ?)"
    " OR list_contains(json_extract_string(record, '$.entities.*[*]'), ?))"
)
#: Texts searched in each table. ``->>`` gives them as they are, without JSON's escapes.
_SEARCHED = {
    "incidents": (
        "id",
        "title",
        "array_to_string(json_extract_string(record, '$.entities.*[*]'), chr(10))",
        "array_to_string(json_extract_string(record, '$.alerts[*].detector_id'), chr(10))",
    ),
    "alerts": (
        "detector_id",
        "title",
        "record ->> '$.explanation'",
        "array_to_string(json_extract_string(record, '$.entities.*'), chr(10))",
    ),
}


@dataclass
class DatabaseSource:
    """The DuckDB file of ``prohori pipeline`` in lite mode, opened for reading only."""

    path: Path
    _left_out: int = 0

    @property
    def name(self) -> str:
        return self.path.name

    @property
    def hint(self) -> str:
        return "Listed are all alerts the pipeline stored, also those outside any incident."

    def left_out(self) -> int:
        return self._left_out

    def _ask(self, question: "Callable[[duckdb.DuckDBPyConnection], T]") -> T:
        try:
            import duckdb
        except ImportError:
            raise SourceError(
                f"{self.name} is a DuckDB file, and reading it needs the pipeline extra: "
                'pip install "prohori[pipeline,ui]"'
            ) from None

        # A database can hold views that read other files or load extensions; neither works here.
        settings: dict[str, Any] = {
            "enable_external_access": "false",
            "autoinstall_known_extensions": "false",
            "autoload_known_extensions": "false",
        }
        try:
            with duckdb.connect(str(self.path), read_only=True, config=settings) as connection:
                return question(connection)
        except duckdb.CatalogException:
            raise SourceError(f"{self.name} is not a database of the Prohori pipeline") from None
        except duckdb.IOException as error:
            if "lock" in str(error) or "used by another process" in str(error):
                raise SourceError(
                    f"{self.name} is in use, for example by a running pipeline. "
                    "Try again when it has finished."
                ) from None
            raise SourceError(f"{self.name} cannot be opened as a DuckDB database") from None
        except duckdb.Error as error:
            msg = f"{self.name} cannot be read ({type(error).__name__})"
            raise SourceError(msg) from None

    def _page(
        self,
        table: str,
        model: type[M],
        narrowed: tuple[str, list[str]],
        order: str,
        offset: int,
        limit: int,
    ) -> Found[M]:
        where, values = narrowed

        def question(connection: "duckdb.DuckDBPyConnection") -> tuple[int, list[str]]:
            # Only our own words are put into the SQL; everything asked for is a parameter.
            counted = connection.execute(
                f"SELECT count(*) FROM {table} WHERE {where}",  # noqa: S608
                values,
            ).fetchone()
            rows = connection.execute(
                f"SELECT CAST(record AS VARCHAR) FROM {table} WHERE {where} "  # noqa: S608
                f"ORDER BY {order} LIMIT ? OFFSET ?",
                [*values, limit, offset],
            ).fetchall()
            return int(counted[0]) if counted else 0, [str(row[0]) for row in rows]

        total, records = self._ask(question)
        fitting, self._left_out = _fitting(records, model)
        return Found(fitting, total)

    def overview(self, latest: int) -> Overview:
        def question(connection: "duckdb.DuckDBPyConnection") -> tuple[dict[str, int], int]:
            rows = connection.execute(
                "SELECT severity, count(*) FROM incidents GROUP BY 1"
            ).fetchall()
            alerts = connection.execute("SELECT count(*) FROM alerts").fetchone()
            return {str(s): int(n) for s, n in rows}, int(alerts[0]) if alerts else 0

        counts, alerts = self._ask(question)
        return Overview(
            severities={s: counts.get(s.value, 0) for s in Severity},
            alerts=alerts,
            latest=self.incidents(Wanted(), 0, latest).items,
        )

    def incidents(self, wanted: Wanted, offset: int, limit: int) -> Found[Incident]:
        narrowed = _conditions("incidents", wanted)
        return self._page("incidents", Incident, narrowed, _WORST_FIRST, offset, limit)

    def about(self, address: str, limit: int) -> Found[Incident]:
        narrowed = (_ABOUT, [address, address])
        return self._page("incidents", Incident, narrowed, _WORST_FIRST, 0, limit)

    def incident(self, incident_id: str) -> Incident | None:
        def question(connection: "duckdb.DuckDBPyConnection") -> str | None:
            row = connection.execute(
                "SELECT CAST(record AS VARCHAR) FROM incidents WHERE id = ?", [incident_id]
            ).fetchone()
            return str(row[0]) if row else None

        record = self._ask(question)
        if record is None:
            return None
        fitting, _ = _fitting([record], Incident)
        if not fitting:
            raise SourceError(f"the incident in {self.name} is damaged and cannot be shown")
        return fitting[0]

    def alerts(self, wanted: Wanted, offset: int, limit: int) -> Found[AlertHit]:
        narrowed = _conditions("alerts", wanted)
        found = self._page("alerts", Alert, narrowed, "last_seen DESC, id", offset, limit)
        return Found([AlertHit(alert) for alert in found.items], found.total)


def _conditions(table: str, wanted: Wanted) -> tuple[str, list[str]]:
    """The WHERE of a list, with a mark for every value."""
    parts, values = ["true"], []
    if wanted.severity is not None:
        parts.append("severity = ?")
        values.append(wanted.severity.value)
    if wanted.rule and table == "alerts":
        parts.append("detector_id = ?")
        values.append(wanted.rule)
    if wanted.text:
        searched: Sequence[str] = _SEARCHED[table]
        parts.append(
            "("
            + " OR ".join(f"contains(lower(coalesce({s}, '')), lower(?))" for s in searched)
            + ")"
        )
        values += [wanted.text] * len(searched)
    return " AND ".join(parts), values


# ---------------------------------------------------------------------- choosing


@dataclass(frozen=True)
class EmptySource:
    """Nothing was triaged yet; the pages say what to do."""

    name: str = ""
    hint: str = ""

    def left_out(self) -> int:
        return 0

    def overview(self, latest: int) -> Overview:
        del latest
        return Overview(dict.fromkeys(Severity, 0), 0, [])

    def incidents(self, wanted: Wanted, offset: int, limit: int) -> Found[Incident]:
        del wanted, offset, limit
        return Found([], 0)

    def incident(self, incident_id: str) -> Incident | None:
        del incident_id
        return None

    def alerts(self, wanted: Wanted, offset: int, limit: int) -> Found[AlertHit]:
        del wanted, offset, limit
        return Found([], 0)

    def about(self, address: str, limit: int) -> Found[Incident]:
        del address, limit
        return Found([], 0)


def is_database(path: Path) -> bool:
    return path.is_file() and path.suffix.lower() in DATABASE_SUFFIXES


def open_source(path: Path) -> Source:
    """The source at ``path``, looked at once so that a mistake is told before the browser opens.

    Raises:
        SourceError: if there are no incidents to read there.
    """
    if is_database(path):
        database = DatabaseSource(path)
        database.overview(1)
        return database
    if not path.exists():
        raise SourceError(f"not found: {path}")
    folder = FolderSource(path)
    if not folder.files():
        raise SourceError(
            f"no {INCIDENTS_FILE} in {path}; `prohori triage LOG -o FOLDER` makes one"
        )
    if not folder._all() and folder.left_out():
        if folder.problems():
            raise SourceError(folder.problems()[0])
        raise SourceError(f"nothing in {path} is an incident of Prohori")
    return folder


def usual_source(places: Sequence[Path]) -> Source:
    """The first of the ``places`` that has something, or the empty source. A database that is in
    use now is taken too: the pages say so, and show it when it is free."""
    for place in places:
        if is_database(place):
            return DatabaseSource(place)
        folder = FolderSource(place)
        if place.is_dir() and folder.files():
            return folder
    return EmptySource()
