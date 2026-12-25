# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori file check`` on made-up files (step 87a). All are built in memory."""

import json
import random
import time
from pathlib import Path

import pytest
from typer.testing import CliRunner

from prohori.cli import app
from prohori.endpoint.content import files
from prohori.endpoint.content.files import FileError, look
from tests.unit.endpoint.file_samples import (
    JPG,
    TEXT,
    Sample,
    image,
    pdf,
    program,
    samples,
    tarred,
    zipped,
)

runner = CliRunner(env={"COLUMNS": "200", "NO_COLOR": "1"})
SAMPLES = samples()
#: Kinds that ``file_finding`` gives under more than one name.
SAME = {"script": {"program", "script"}, "program": {"program", "disguised-file"}}


def _id(sample: Sample) -> str:
    return f"{'bad' if sample.bad else 'good'}-{ascii(sample.name)[1:24]}-{len(sample.data)}"


@pytest.mark.parametrize("sample", SAMPLES, ids=map(_id, SAMPLES))
def test_each_sample(sample: Sample) -> None:
    found = look(sample.name, sample.data)
    kinds = {f.kind for f in found.findings if f.serious}
    assert found.serious is sample.bad, found.findings
    for kind in sample.kinds:
        assert kinds & SAME.get(kind, {kind}), found.findings


def test_what_is_inside_is_listed_with_its_place() -> None:
    inner = zipped({"b.txt": TEXT})
    found = look("a.zip", zipped({"one.zip": inner, "photo.jpg": JPG}))
    assert found.inside == ["one.zip", "one.zip > b.txt", "photo.jpg"]
    assert found.kind == "zip"
    found = look("a.tar", tarred({"x/tool.exe": program()}))
    assert [f.subject for f in found.findings] == ["x/tool.exe"]
    listed = look("a.iso", image({"Ünïcode name.txt": (TEXT, False)}))
    assert listed.inside == ["Ünïcode name.txt"]


def test_reading_is_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(files, "MAX_ENTRIES", 10)
    found = look("many.zip", zipped({f"{n}.txt": b"x" for n in range(50)}))
    assert [f.kind for f in found.findings] == ["many"]
    assert len(found.inside) == 10
    monkeypatch.setattr(files, "MAX_ENTRIES", 5000)
    monkeypatch.setattr(files, "MAX_READ", 1000)
    late = {"a.txt": b"\0" * 5000, "b.exe": program()}
    assert [f.kind for f in look("a.zip", zipped(late)).findings] == ["program", "not-all"]
    monkeypatch.setattr(files, "MAX_FILE", 100)
    with pytest.raises(FileError, match="larger than"):
        look("a.txt", b"\0" * 101)


def test_a_stream_that_grows_without_end(monkeypatch: pytest.MonkeyPatch) -> None:
    import gzip

    monkeypatch.setattr(files, "MAX_ENTRY", 4 * 1024 * 1024)
    found = look("a.gz", gzip.compress(b"\0" * 8 * 1024 * 1024))
    assert [f.kind for f in found.findings] == ["bomb"]


def test_broken_files_are_told_and_never_raise() -> None:
    chance = random.Random(87)  # noqa: S311 - only has to be the same each time
    began = time.monotonic()
    for sample in SAMPLES:
        for _ in range(12):
            data = bytearray(sample.data)
            for _change in range(chance.randint(1, 12)):
                if data:
                    data[chance.randrange(len(data))] = chance.randrange(256)
            look(sample.name, bytes(data[: chance.randint(0, len(data))]))
            look(sample.name, bytes(data))
    assert time.monotonic() - began < 60
    found = look("a.zip", zipped({"a.txt": TEXT})[:60])
    assert [f.kind for f in found.findings] == ["damaged"]


def test_the_command(tmp_path: Path) -> None:
    good, bad = tmp_path / "minutes.txt", tmp_path / "folder.zip"
    good.write_bytes(TEXT)
    bad.write_bytes(zipped({f"{n}.txt": b"x" for n in range(20)} | {"../out.txt": b"x"}))
    result = runner.invoke(app, ["file", "check", str(good)])
    assert result.exit_code == 0
    assert "nothing odd found, which does not mean that it is safe" in result.output
    result = runner.invoke(app, ["file", "check", str(good), str(bad)])
    assert result.exit_code == 3
    assert "../out.txt: its place leads out of the folder" in result.output
    assert "and 9 more" in result.output
    data = json.loads(runner.invoke(app, ["file", "check", str(bad), "-f", "json"]).stdout)
    (row,) = data["files"]
    assert (row["kind"], row["serious"], len(row["inside"])) == ("zip", True, 21)
    assert sorted(p.name for p in tmp_path.iterdir()) == ["folder.zip", "minutes.txt"]
    missing = runner.invoke(app, ["file", "check", str(tmp_path / "no.txt")])
    assert missing.exit_code == 2


def test_the_published_score_is_the_one_of_today() -> None:
    from scripts import evaluate_files

    published = json.loads(evaluate_files.RESULTS.read_text(encoding="utf-8"))
    assert published == evaluate_files.evaluate()


def test_a_name_in_a_pdf_may_be_written_with_numbers() -> None:
    assert not look("a.pdf", pdf("/Pages 2 0 R", "/L#61ng (en)")).serious


@pytest.mark.parametrize(
    "piece", [b"<!---->", b"<!--", b" ", b"<input ", b"<script", b"<Relationship "]
)
def test_a_page_made_to_be_slow_is_read_at_once(piece: bytes) -> None:
    """Patterns that go back and forth took hours for such a file (a CodeQL finding of ours)."""
    began = time.monotonic()
    for start in (b"", b"<html>"):
        look("page" + " " * 20_000 + ".html", start + piece * (1_000_000 // len(piece)))
    assert time.monotonic() - began < 20


def test_comments_may_stand_before_a_page() -> None:
    page = b" <!-- one --> <!-- " + b"x" * 5000 + b" -->\n<!DOCTYPE html><html></html>"
    assert files.kind_of(page) == "page"
    assert files.kind_of(b"<!-- a note --> text") == ""
