# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Files, mails and lists made so that a check says nothing, takes for ever or falls over.

Found by a review in step 96. The rule for all of them: what was not looked at is told.
"""

import gzip
import json
import struct
import time
import zipfile
import zlib
from datetime import UTC, datetime
from email.message import EmailMessage
from pathlib import Path

import pytest

from prohori.cli import outdated
from prohori.endpoint import leaks
from prohori.endpoint.content import files, links, mails
from prohori.endpoint.content.files import look
from prohori.endpoint.content.lying import scan
from prohori.endpoint.content.mails import MailError
from prohori.endpoint.holes import trim
from prohori.endpoint.lookback import linux
from prohori.endpoint.lookback.places import Places
from prohori.supply.findings import Level
from prohori.team.bundle import BundleError, open_bundle, seal
from tests.unit.endpoint.file_samples import office, program, zipped
from tests.unit.endpoint.mail_samples import mail
from tests.unit.team.test_team import KEY, T0, event, records


def _kinds(name: str, data: bytes) -> list[str]:
    return [f.kind for f in look(name, data).findings]


# ---------------------------------------------------------------------- files


def test_small_packed_parts_do_not_use_up_what_may_be_unpacked() -> None:
    small = {f"{n}.gz": gzip.compress(b"x") for n in range(6)}
    assert _kinds("a.zip", zipped({**small, "photo.jpg": program()})) == ["other-kind"]
    streams = b"%PDF-1.7\n" + b"/ObjStm >> stream\n" * 0
    for text in [b"a"] * 100 + [b"/Launch"]:
        streams += b"1 0 obj << /Type /ObjStm >> stream\n" + zlib.compress(text) + b"\nendstream\n"
    assert "starts-program" in _kinds("a.pdf", streams)


def test_what_is_not_unpacked_is_told(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(files, "MAX_READ", 1000)
    many = zipped({f"{n}.txt": bytes([n]) * 400 for n in range(5)})
    found = look("a.zip", many)
    assert [(f.kind, f.level) for f in found.findings] == [("not-all", Level.MEDIUM)]
    assert found.serious


def test_a_long_film_in_an_archive_is_no_reason_to_warn() -> None:
    """Its beginning tells what it is; only what can be looked into is read in full."""
    film = b"\x00\x00\x00\x18ftypmp42" + bytes(range(256)) * 4096 * 20
    assert _kinds("films.zip", zipped({f"{n}.mp4": film for n in range(5)})) == []


def test_an_archive_is_no_document_because_of_one_name_in_it() -> None:
    trap = {"[Content_Types].xml": b"<Types/>", "invoice.pdf.exe": program()}
    assert "disguised-file" in _kinds("invoice.zip", zipped(trap))
    assert "disguised-file" in _kinds("invoice.docx", zipped(trap))  # opened as an archive as well
    assert _kinds("a.docx", office()) == []


def _image_of_overlapping_folders(count: int) -> bytes:
    """Each folder's list lies in the others' lists, and names all of them."""
    sector = files.SECTOR

    def row(place: int, size: int) -> bytes:
        name = b"A"
        body = bytearray(34)
        body[0] = 34
        body[2:6] = struct.pack("<I", place)
        body[10:14] = struct.pack("<I", size)
        body[25] = 2
        body[32] = 1
        body[33:34] = name
        return bytes(body)

    lists = b"".join(row(20 + n, count * sector) for n in range(count))
    data = bytearray(20 * sector + count * sector + len(lists))
    first = bytearray(sector)
    first[0:6] = b"\x01CD001"
    first[158:162], first[166:170] = struct.pack("<I", 20), struct.pack("<I", len(lists))
    data[16 * sector : 17 * sector] = first
    for n in range(count):
        at = (20 + n) * sector
        rows = lists[: sector // 34 * 34]
        data[at : at + len(rows)] = rows
    return bytes(data)


def test_a_disk_image_whose_folders_overlap_has_an_end() -> None:
    began = time.perf_counter()
    assert "not-all" in _kinds("a.iso", _image_of_overlapping_folders(600))
    assert time.perf_counter() - began < 20


@pytest.mark.parametrize(
    ("name", "data", "kind"),
    [
        ("a.html", b"\xef\xbb\xbf<!doctype html><input type=password>", "asks-password"),
        ("a.html", b"<meta charset=utf-8><form><input type=password>", "asks-password"),
        ("a.pdf", b"\n%PDF-1.7\n<< /Launch >>", "starts-program"),
        ("a.pdf", b"nothing of the kind", "unknown-kind"),
        ("a.docx", b"nothing of the kind", "unknown-kind"),
    ],
)
def test_small_changes_do_not_hide_what_it_is(name: str, data: bytes, kind: str) -> None:
    assert kind in _kinds(name, data)


def test_both_ways_to_write_a_link_in_a_document() -> None:
    row = (
        "<Relationship Id='a' Type='http://x/attachedTemplate' "
        "Target='https://files.example/t.dotm' TargetMode='External'/>"
    )
    parts = {"[Content_Types].xml": b"<Types/>", "word/_rels/settings.xml.rels": row.encode()}
    assert "fetches" in _kinds("a.docx", zipped(parts))


# ---------------------------------------------------------------------- mails and links


def test_a_name_longer_than_a_name_can_be() -> None:
    letters = "".join(chr(0x4E00 + n) for n in range(6000))
    began = time.perf_counter()
    for host in (letters, ".".join(["a" * 60] * 6), "a" * 64):
        with pytest.raises(links.TooLongError):
            links.check(f"https://{host}/")
    assert time.perf_counter() - began < 1
    assert links.check("https://xn--mnchen-3ya.example/").host == "münchen.example"


def test_a_text_after_a_large_attachment_is_read() -> None:
    text = "Please sign in: https://paypal.example.com.evil-site.example/login"
    small, large = mail(text=text), EmailMessage()
    large["From"], large["To"], large["Subject"] = "a@example.com", "b@example.com", "Hello"
    large.set_content("See below.")
    large.add_attachment(b"\0" * 9_000_000, maintype="image", subtype="png", filename="a.png")
    large.add_attachment(text.encode(), maintype="text", subtype="plain")
    del large.get_payload()[-1]["Content-Disposition"]  # type: ignore[union-attr,index]
    assert mails.check(bytes(large)).message.count == mails.check(small).message.count == 1


def test_a_link_too_long_to_be_looked_at_is_told() -> None:
    found = mails.check(mail(text="https://example.com/" + "a" * 20_000)).message.findings
    assert [f.kind for f in found if f.serious] == ["long-link"]


def test_the_names_of_all_attachments_are_judged(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(mails, "MAX_ATTACHMENTS", 2)
    message = EmailMessage()
    message["From"], message["To"], message["Subject"] = "a@example.com", "b@example.com", "x"
    message.set_content("Three files.")
    for name in ("a.txt", "b.txt", "c.txt", "invoice.pdf.exe"):
        message.add_attachment(b"x", maintype="application", subtype="x", filename=name)
    report = mails.check(bytes(message))
    assert report.serious
    assert report.attachments[-1].findings[0].kind == "disguised-file"


def test_parts_in_parts_in_parts_end_in_a_plain_answer() -> None:
    head = b"From: a@example.com\nTo: b@example.com\nSubject: x\n"
    data = head + b"".join(
        b'Content-Type: multipart/mixed; boundary="b%d"\n\n--b%d\n' % (n, n) for n in range(3000)
    )
    try:
        mails.check(data)
    except MailError as error:
        assert "deeper" in str(error)  # noqa: PT017 - whether it gets there depends on Python


# ---------------------------------------------------------------------- lists and bundles


def test_one_damaged_file_does_not_end_the_search_for_keys(tmp_path: Path) -> None:
    good = zipped({"word/document.xml": b"<w:t>x</w:t>" * 500})
    middle = good.index(b"word/document.xml") + 40
    (tmp_path / "a.docx").write_bytes(good[:middle] + b"\xff" * 60 + good[middle + 60 :])
    (tmp_path / "b.env").write_text("KEY=ghp_" + "a1B2c3D4e5F6g7H8i9J0" + "k1L2m3N4o5P6q7R8")
    report = scan([tmp_path])
    assert report.files == 2
    assert any(path.endswith("b.env") for path in report.paths)


def test_a_field_of_a_list_that_has_no_end() -> None:
    with pytest.raises(ValueError, match="cannot be read as a list"):
        leaks.read_list('url,password\n"' + "a" * 200_000 + '",x\n')


def test_a_list_of_holes_that_is_not_whole(monkeypatch: pytest.MonkeyPatch) -> None:
    now = datetime(2026, 12, 25, tzinfo=UTC)
    with pytest.raises(ValueError, match="holds 1 of 3"):
        trim({"totalResults": 3, "vulnerabilities": [{}]}, now)
    asked: list[int] = []

    def fetch(start: int = 0) -> bytes:
        asked.append(start)
        return json.dumps({"totalResults": 3, "vulnerabilities": [{}, {}][: 3 - start]}).encode()

    monkeypatch.setattr(outdated, "_fetch", fetch)
    assert len(outdated._all_pages()["vulnerabilities"]) == 3
    assert asked == [0, 2]


def test_a_name_somebody_only_tried_does_not_change_other_events(tmp_path: Path) -> None:
    """Else trying to sign in as ``powershell`` would hide PowerShell in every command line."""
    command = "powershell.exe -File C:\\tools\\a.ps1"
    ran = event(
        5,
        "process.created",
        host="TILL",
        event={"action": "process.created", "category": "process", "outcome": "success"},
        process={"pid": 7, "name": "powershell.exe", "command_line": command},
        user={"name": "shop"},
    )
    tried = event(6, host="TILL", user={"name": "powershell"})
    path = tmp_path / "till.prohori"
    path.write_bytes(seal(records("TILL", ran, tried), KEY, made=T0, encrypt=False))
    events = open_bundle(path, KEY).events
    process = next(e.process for e in events if e.event.action == "process.created")
    assert process is not None
    assert process.command_line == command
    assert all(e.user.name != "powershell" for e in events)


def test_a_foreign_bundle_is_not_unpacked(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "a.prohori"
    manifest = b'{"format": "x"}'
    names = {"manifest.json": manifest, "manifest.sig": b"no", "events.jsonl": b"", "x": b""}
    path.write_bytes(zipped(names))
    with pytest.raises(BundleError):
        open_bundle(path, KEY)
    from prohori.team import bundle

    parts = [bundle.MANIFEST, bundle.SIGNATURE, *bundle.PARTS]
    path.write_bytes(zipped(dict.fromkeys(parts, b"x")))
    read: list[str] = []
    part = bundle._part

    def noted(archive: zipfile.ZipFile, name: str, limit: int) -> bytes:
        read.append(name)
        return part(archive, name, limit)

    monkeypatch.setattr(bundle, "_part", noted)
    with pytest.raises(BundleError, match="another key"):
        open_bundle(path, KEY)
    assert set(read) == {bundle.MANIFEST, bundle.SIGNATURE}


# ---------------------------------------------------------------------- the look back on Linux


def test_a_journal_filled_by_a_stranger_is_told(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(linux, "MAX_EVENTS", 5)
    start = datetime(2026, 12, 25, 9, tzinfo=UTC)
    lines = [
        json.dumps(
            {
                "__REALTIME_TIMESTAMP": str(int(start.timestamp() + 60 * n) * 10**6),
                "SYSLOG_IDENTIFIER": "sshd",
                "_UID": "1000",
                "MESSAGE": "not from sshd",
            }
        )
        for n in range(5)
    ]
    coverage, found = linux.read_journal(start, lambda _args: (0, "\n".join(reversed(lines))))
    assert found == []
    assert coverage.cut_at == start


def test_a_file_too_large_to_read_is_told() -> None:
    places = Places(not_read={"/home/amina/.ssh/authorized_keys": "too large"})
    assert list(linux.not_read(places).values()) == ["a file there is too large to be read"]
