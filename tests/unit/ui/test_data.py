# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Incidents and alerts from a folder and from the DuckDB file, which are only read."""

import hashlib
import sys
from pathlib import Path

import duckdb
import pytest

from prohori.schema import Severity
from prohori.ui import data
from prohori.ui.data import (
    DatabaseSource,
    EmptySource,
    FolderSource,
    Source,
    SourceError,
    Wanted,
    open_source,
    usual_source,
)
from tests.unit.ui.conftest import make_incident, write_database, write_folder

BANGLA = "রহিম"


@pytest.fixture(params=["folder", "database"])
def source(request: pytest.FixtureRequest, tmp_path: Path) -> Source:
    incidents = [
        make_incident(1),
        make_incident(2, severity="critical", score=90),
        make_incident(3, severity="low", score=5, title="50% of C:\\x", entities={"u": [BANGLA]}),
    ]
    if request.param == "folder":
        return open_source(write_folder(tmp_path / "triage", incidents))
    return open_source(write_database(tmp_path / "prohori.duckdb", incidents))


def test_the_worst_comes_first(source: Source) -> None:
    found = source.incidents(Wanted(), 0, 10)
    assert [i.severity.value for i in found.items] == ["critical", "high", "low"]
    overview = source.overview(1)
    assert [i.id for i in overview.latest] == [found.items[0].id]
    assert overview.severities[Severity.MEDIUM] == 0
    assert overview.severities[Severity.LOW] == 1
    assert overview.alerts == 3


def test_pages_of_a_list(source: Source) -> None:
    found = source.incidents(Wanted(), 1, 1)
    assert (len(found.items), found.total) == (1, 3)
    assert source.alerts(Wanted(), 2, 10).total == 3


@pytest.mark.parametrize(
    ("text", "count"),
    [
        ("NUMBER 1", 1),
        ("AMINA", 2),
        (BANGLA, 1),
        ("50%", 1),
        ("%", 1),
        ("c:\\x", 1),
        ("prh-auth-001", 3),
        ("' OR 1=1 --", 0),
        ("_", 0),
    ],
)
def test_a_search_takes_the_text_as_it_is(source: Source, text: str, count: int) -> None:
    assert source.incidents(Wanted(text), 0, 10).total == count


def test_filters_of_alerts(source: Source) -> None:
    assert source.alerts(Wanted("203.0.113.7", Severity.HIGH, "PRH-AUTH-001"), 0, 10).total == 3
    assert source.alerts(Wanted("12 failures"), 0, 10).total == 3
    assert source.alerts(Wanted(rule="PRH-AUTH-002"), 0, 10).total == 0
    assert source.incidents(Wanted(severity=Severity.CRITICAL), 0, 10).total == 1


def test_one_incident(source: Source) -> None:
    incident = source.incident("INC-0000000000000001")
    assert incident is not None
    assert incident.title == "Incident number 1"
    assert source.incident("INC-1' OR '1'='1") is None


# ---------------------------------------------------------------------- folders


def test_a_folder_of_folders_and_a_file(tmp_path: Path) -> None:
    write_folder(tmp_path / "one", [make_incident(1)])
    write_folder(tmp_path / "two", [make_incident(1), make_incident(2)])
    assert open_source(tmp_path).incidents(Wanted(), 0, 10).total == 2
    assert open_source(tmp_path / "one" / "incidents.jsonl").overview(1).alerts == 1


def test_what_does_not_fit_is_counted(tmp_path: Path) -> None:
    folder = write_folder(tmp_path, [make_incident(1)], '{"id": "x"}', "not json", "[" * 5000)
    source = open_source(folder)
    assert source.incidents(Wanted(), 0, 10).total == 1
    assert source.left_out() == 3


def test_a_changed_file_is_read_again(tmp_path: Path) -> None:
    source = open_source(write_folder(tmp_path, [make_incident(1)]))
    assert source.overview(1).alerts == 1
    write_folder(tmp_path, [make_incident(1), make_incident(2)])
    assert source.overview(1).alerts == 2


def test_what_is_no_source(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(SourceError, match="not found"):
        open_source(tmp_path / "nowhere")
    with pytest.raises(SourceError, match=r"no incidents\.jsonl"):
        open_source(tmp_path)
    (tmp_path / "notes.txt").write_text("hello", encoding="utf-8")
    with pytest.raises(SourceError, match="nothing in"):
        open_source(tmp_path / "notes.txt")
    monkeypatch.setattr(data, "MAX_FILE_BYTES", 10)
    with pytest.raises(SourceError, match="larger than"):
        open_source(write_folder(tmp_path / "big", [make_incident(1)]))


# ---------------------------------------------------------------------- the database


def test_reading_leaves_the_database_as_it_was(tmp_path: Path) -> None:
    path = write_database(tmp_path / "p.duckdb", [make_incident(1)])
    before = hashlib.sha256(path.read_bytes()).hexdigest()
    source = open_source(path)
    source.incidents(Wanted("x"), 0, 10)
    source.alerts(Wanted(), 0, 10)
    assert hashlib.sha256(path.read_bytes()).hexdigest() == before
    assert [p.name for p in tmp_path.iterdir()] == ["p.duckdb"]


def test_the_pipeline_can_write_between_two_looks(tmp_path: Path) -> None:
    path = write_database(tmp_path / "p.duckdb", [make_incident(1)])
    source = open_source(path)
    write_database(path, [make_incident(2)])
    assert source.incidents(Wanted(), 0, 10).total == 2


def test_a_database_in_use_says_so(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    source = DatabaseSource(write_database(tmp_path / "p.duckdb", []))

    def busy(*_: object, **__: object) -> None:
        raise duckdb.IOException("IO Error: Could not set lock on file")

    monkeypatch.setattr(duckdb, "connect", busy)
    with pytest.raises(SourceError, match="in use"):
        source.overview(1)


def test_a_database_without_the_extra(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = write_database(tmp_path / "p.duckdb", [])
    monkeypatch.setitem(sys.modules, "duckdb", None)
    with pytest.raises(SourceError, match=r"prohori\[pipeline,ui\]"):
        usual_source([path]).overview(1)


def test_what_is_no_database_of_ours(tmp_path: Path) -> None:
    (tmp_path / "text.duckdb").write_bytes(b"hello " * 5000)
    with pytest.raises(SourceError):
        open_source(tmp_path / "text.duckdb")
    with duckdb.connect(str(tmp_path / "other.duckdb")) as other:
        other.execute("CREATE TABLE things (id INTEGER)")
    with pytest.raises(SourceError, match="not a database of the Prohori pipeline"):
        open_source(tmp_path / "other.duckdb")


def test_a_view_in_a_strange_database_reads_no_files(tmp_path: Path) -> None:
    secret = tmp_path / "secret.csv"
    secret.write_text("severity\nhigh\n", encoding="utf-8")
    path = tmp_path / "bad.duckdb"
    with duckdb.connect(str(path)) as bad:
        bad.execute(f"CREATE VIEW incidents AS SELECT * FROM read_csv('{secret.as_posix()}')")  # noqa: S608
        bad.execute("CREATE TABLE alerts (id INTEGER)")
    with pytest.raises(SourceError):
        open_source(path)


def test_damaged_rows_are_counted_or_said(tmp_path: Path) -> None:
    path = write_database(tmp_path / "p.duckdb", [make_incident(1), make_incident(2)])
    with duckdb.connect(str(path)) as other:
        other.execute("UPDATE incidents SET record = '{}' WHERE title = 'Incident number 1'")
    source = open_source(path)
    assert len(source.incidents(Wanted(), 0, 10).items) == 1
    assert source.left_out() == 1
    with pytest.raises(SourceError, match="damaged"):
        source.incident("INC-0000000000000001")


# ---------------------------------------------------------------------- nothing named


def test_the_usual_places(tmp_path: Path) -> None:
    folder, base = tmp_path / "triage", tmp_path / "prohori.duckdb"
    assert isinstance(usual_source([folder, base]), EmptySource)
    write_database(base, [])
    assert isinstance(usual_source([folder, base]), DatabaseSource)
    write_folder(folder, [make_incident(1)])
    assert isinstance(usual_source([folder, base]), FolderSource)
