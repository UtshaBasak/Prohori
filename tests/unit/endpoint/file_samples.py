# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Made-up files for ``prohori file check`` (step 87a), built in memory and never written to disk.

None of them does anything: a "program" is only the two marks by which programs are known, a
"macro" an empty part with the right name. Texts that scanners look for are put together here from
pieces, so that no file of this repository holds one.
"""

import bz2
import gzip
import io
import lzma
import struct
import tarfile
import zipfile
import zlib
from collections.abc import Callable, Mapping
from dataclasses import dataclass

WORD = "[Content_Types].xml"
SECTOR = 2048


@dataclass(frozen=True)
class Sample:
    name: str
    data: bytes
    #: The kinds of finding it has to give; empty for an honest file.
    kinds: frozenset[str] = frozenset()

    @property
    def bad(self) -> bool:
        return bool(self.kinds)


def program(size: int = 256) -> bytes:
    """The marks of a Windows program and nothing else."""
    return b"MZ" + b"\0" * 58 + struct.pack("<I", 64) + b"PE\0\0" + b"\0" * size


def zipped(entries: Mapping[str, bytes], *, locked: bool = False) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in entries.items():
            archive.writestr(zipfile.ZipInfo(name), data, zipfile.ZIP_DEFLATED)
    made = bytearray(out.getvalue())
    if locked:  # the mark of a password, in both places it stands
        for mark, at in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
            place = made.find(mark)
            while place >= 0:
                made[place + at] |= 1
                place = made.find(mark, place + 4)
    return bytes(made)


def tarred(entries: Mapping[str, bytes], link: str = "") -> bytes:
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as archive:
        for name, data in entries.items():
            row = tarfile.TarInfo(name)
            row.size = len(data)
            archive.addfile(row, io.BytesIO(data))
        if link:
            row = tarfile.TarInfo("shortcut")
            row.type, row.linkname = tarfile.SYMTYPE, link
            archive.addfile(row)
    return out.getvalue()


def _row(name: bytes, place: int, size: int, flags: int) -> bytes:
    length = 33 + len(name) + (1 - len(name) % 2)
    head = struct.pack("<BB", length, 0) + struct.pack("<I", place) + struct.pack(">I", place)
    head += struct.pack("<I", size) + struct.pack(">I", size) + b"\0" * 7
    head += struct.pack("<BBB", flags, 0, 0) + b"\1\0\0\1" + bytes([len(name)]) + name
    return head.ljust(length, b"\0")


def image(entries: Mapping[str, tuple[bytes, bool]]) -> bytes:
    """An ISO image with one folder: name -> (content, hidden). Its names are kept twice, the old
    way and in Unicode, as Windows writes them."""
    places, at = {}, 22
    for name, (data, _hidden) in entries.items():
        places[name] = at
        at += -(-len(data) // SECTOR)
    sectors: dict[int, bytes] = {}
    for number, start, wide in ((16, 20, False), (17, 21, True)):
        rows = _row(b"\0", start, SECTOR, 2) + _row(b"\1", start, SECTOR, 2)
        for name, (data, hidden) in entries.items():
            raw = name.encode("utf-16-be") if wide else name.upper()[:30].encode("ascii", "replace")
            rows += _row(raw, places[name], len(data), int(hidden))
        sectors[start] = rows
        volume = bytearray(SECTOR)
        volume[0:7] = bytes([2 if wide else 1]) + b"CD001\1"
        if wide:
            volume[88:91] = b"%/E"
        volume[156 : 156 + 34] = _row(b"\0", start, SECTOR, 2)
        sectors[number] = bytes(volume)
    sectors[18] = b"\xffCD001\1"
    whole = b"".join(sectors.get(n, b"").ljust(SECTOR, b"\0") for n in range(22))
    return whole + b"".join(
        data.ljust(-(-len(data) // SECTOR) * SECTOR, b"\0") for data, _hidden in entries.values()
    )


def _relation(kind: str, target: str) -> bytes:
    office = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/"
    return (
        f'<Relationships><Relationship Id="r1" Type="{office}{kind}" Target="{target}" '
        'TargetMode="External"/></Relationships>'
    ).encode()


def office(**parts: bytes) -> bytes:
    """An Office file; ``word__document_xml`` stands for ``word/document.xml``."""
    entries = {WORD: b"<Types/>", "word/document.xml": b"<w:document>Dear reader</w:document>"}
    names = {"macros": "word/vbaProject.bin", "links": "word/_rels/settings.xml.rels"}
    names |= {"text": "word/document.xml", "inside": "word/embeddings/oleObject1.bin"}
    names |= {"sheet": "xl/macrosheets/sheet1.xml"}
    entries |= {names[key]: data for key, data in parts.items()}
    return zipped(entries)


def old_office(*streams: str, more: bytes = b"") -> bytes:
    names = b"".join(name.encode("utf-16-le") + b"\0" * 8 for name in streams)
    return b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\0" * 504 + names + more


def pdf(*parts: str) -> bytes:
    return ("%PDF-1.7\n1 0 obj << /Type /Catalog " + " ".join(parts) + " >> endobj\n%%EOF").encode()


def packed_pdf(part: str) -> bytes:
    stream = zlib.compress(f"1 0 << {part} >>".encode())
    head = f"%PDF-1.7\n2 0 obj << /Type /ObjStm /N 1 /Length {len(stream)} >>\nstream\n".encode()
    return head + stream + b"\nendstream endobj\n%%EOF"


def shortcut(target: str) -> bytes:
    head = b"L\0\0\0\x01\x14\x02\0\0\0\0\0\xc0\0\0\0\0\0\0F" + b"\0" * 56
    return head + target.encode("utf-16-le") + b"\0\0"


def note(*inside: bytes) -> bytes:
    mark = bytes.fromhex("e716e3bd65261145a4c48d4d0b7a9eac")
    start = b"\xe4\x52\x5c\x7b\x8c\xd8\xa7\x4d" + b"\0" * 64
    return start + b"".join(mark + b"\0" * 20 + data for data in inside)


JPG = b"\xff\xd8\xff\xe0" + bytes(range(256)) * 20
TEXT = b"Dear all, the minutes of our meeting are attached. Best regards, Amina\n" * 20
PAGE = b"<!DOCTYPE html><html><body><h1>Minutes</h1><p>All agreed.</p></body></html>"
_BUILDER = (
    "<html><script>var d = at" + "ob('SGVsbG8='); var b = new Bl" + "ob([d]); "
    "a.href = URL.createObj" + "ectURL(b); a.down" + "load = 'x.zip';</script></html>"
).encode()
_ASKS = b"<html><form action='https://files.example/a'><input name=p type='password'></form></html>"
_SHELL = "power" + "shell.exe"


def _bomb() -> bytes:
    """Says that it holds a gigabyte; the number is made up, nothing was packed."""
    made = bytearray(zipped({"a.txt": b"\0" * 4096}))
    at = made.find(b"PK\x01\x02")
    made[at + 24 : at + 28] = struct.pack("<I", 2**30)
    return bytes(made)


def _bad() -> list[Sample]:
    def sample(name: str, data: bytes, *kinds: str) -> Sample:
        return Sample(name, data, frozenset(kinds))

    run = program()
    link = image({"letter.lnk": (shortcut(f"{_SHELL} -c x"), False)})
    turned = "photo\u202egpj.exe"
    return [
        sample("invoice.pdf.exe", run, "disguised-file"),
        sample("photo.jpg", run, "other-kind"),
        sample(turned, run, "turned-name"),
        sample("invoice.pdf" + " " * 40 + ".exe", run, "hidden-ending"),
        sample("report.pdf", shortcut("C:\\Windows\\System32\\cmd.exe /c echo"), "other-kind"),
        sample("invoice.zip", zipped({"invoice.pdf.exe": run}), "disguised-file"),
        sample("scan.zip", zipped({"scan.jpg": run}), "other-kind"),
        sample("papers.zip", zipped({"open me.js": b"// nothing"}), "script"),
        sample("papers.zip", zipped({"a.txt": TEXT, "read.hta": PAGE}), "program"),
        sample("secret.zip", zipped({"invoice.exe": run}, locked=True), "locked", "program"),
        sample("two.zip", zipped({"one.zip": zipped({"letter.scr": run})}), "program"),
        sample(
            "deep.zip", zipped({"1.zip": zipped({"2.zip": zipped({"3.zip": b"PK\3\4"})})}), "deep"
        ),
        sample("out.zip", zipped({"../../start/a.txt": TEXT}), "leads-out"),
        sample("big.zip", _bomb(), "bomb"),
        sample("packed.tar", tarred({"tool.exe": run}), "program"),
        sample("link.tar", tarred({"a.txt": TEXT}, link="../../etc/x"), "leads-out"),
        sample("notes.tar.gz", gzip.compress(tarred({"notes.vbs": b"' nothing"})), "program"),
        sample("page.html.gz", gzip.compress(_ASKS), "asks-password"),
        sample("letter.iso", link, "disk-image", "starts-program"),
        sample("letter.img", image({"a.txt": (TEXT, False), "x.dll": (run, True)}), "hidden"),
        sample("disk.vhdx", b"vhdxfile" + b"\0" * 600, "disk-image"),
        sample("papers.7z", b"7z\xbc\xaf\x27\x1c" + b"\0" * 60, "not-listed"),
        sample("letter.docm", office(macros=b"\0" * 40), "macros"),
        sample(
            "letter.docx",
            office(links=_relation("attachedTemplate", "https://files.example/t.dotm")),
            "fetches",
        ),
        sample("letter.docx", office(inside=old_office("Ole10Native", more=run)), "program-inside"),
        sample("letter.docx", office(inside=old_office("Ole10Native")), "file-inside"),
        sample(
            "letter.docx",
            office(text=b"<w:instrText>DD" + b"EAUTO c:\\\\x</w:instrText>"),
            "starts-program",
        ),
        sample("sums.xlsm", office(sheet=b"<x/>"), "macros"),
        sample("letter.doc", old_office("WordDocument", "_VBA_PROJECT"), "macros"),
        sample("sums.xls", old_office("EncryptedPackage"), "locked"),
        sample("letter.rtf", b"{\\rtf1 {\\object\\objupdate\\obj" + b"data 0105}}", "file-inside"),
        sample("letter.doc", b"{\\rtf1 {\\*\\template https://files.example/t}}", "fetches"),
        sample("form.pdf", pdf("/OpenAction << /S /Laun" + "ch /F (x) >>"), "starts-program"),
        sample("form.pdf", pdf("/OpenAction << /S /#4caunch >>"), "starts-program"),
        sample("form.pdf", packed_pdf("/S /Laun" + "ch"), "starts-program"),
        sample("form.pdf", pdf("/EmbeddedFiles 4 0 R"), "file-inside"),
        sample("notes.one", note(b"<scr" + b"ipt>nothing</script>"), "script-inside"),
        sample("notes.one", note(run), "program-inside"),
        sample("invoice.html", _BUILDER, "builds-file"),
        sample("sign in.htm", _ASKS, "asks-password"),
        sample("holiday.lnk", shortcut(f"C:\\Windows\\System32\\{_SHELL} -w h"), "starts-program"),
        sample("share.lnk", shortcut("\\\\198.51.100.7\\open\\letter"), "fetches"),
        sample("letter.xz", lzma.compress(run), "program"),
    ]


def _good() -> list[Sample]:
    folder = {"minutes.txt": TEXT, "photo.jpg": JPG, "plan.docx": office()}
    link = _relation("hyperlink", "https://www.example.com/")
    return [
        Sample("minutes.txt", TEXT),
        Sample("empty.txt", b""),
        Sample("photo.jpg", JPG),
        Sample("photo.png", b"\x89PNG\r\n\x1a\n" + bytes(range(256))),
        Sample("minutes.pdf", pdf("/Pages 2 0 R")),
        Sample("form.pdf", pdf("/Pages 2 0 R", "/Names << /JavaScript 3 0 R >>")),
        Sample("minutes.pdf", packed_pdf("/Type /Page")),
        Sample("plan.docx", office()),
        Sample("plan.docx", office(links=link)),
        Sample("plan.docx", office(text=b"<w:t>We ADDED EDDED and DDECK</w:t>")),
        Sample("plan.doc", old_office("WordDocument", "SummaryInformation")),
        Sample("plan.rtf", b"{\\rtf1\\ansi All agreed.}"),
        Sample("folder.zip", zipped(folder)),
        Sample("folder.zip", zipped({"sub/": b"", "sub/minutes.txt": TEXT})),
        Sample("inner.zip", zipped({"folder.zip": zipped(folder)})),
        Sample("folder.tar", tarred({"minutes.txt": TEXT}, link="minutes.txt")),
        Sample("folder.tar.gz", gzip.compress(tarred(folder))),
        Sample("minutes.txt.bz2", bz2.compress(TEXT)),
        Sample("minutes.txt.xz", lzma.compress(TEXT)),
        Sample("minutes.html", PAGE),
        Sample("export.xls", PAGE),  # many web programs write their tables so
        Sample("source.zip", zipped({f"{n}.js": b"// code" for n in range(9)})),
        Sample("page.html", b"<html><script>document.title = 'x'</script></html>"),
        Sample("notes.one", note()),
        Sample("v1.2.notes.txt", TEXT),
        Sample("a..b.zip", zipped({"a..b.txt": TEXT})),
        Sample("noise.bin", bytes(range(256)) * 16),
        Sample("many.zip", zipped({f"{n}.txt": b"x" for n in range(300)})),
    ]


BUILDERS: tuple[Callable[[], list[Sample]], ...] = (_bad, _good)


def samples() -> list[Sample]:
    return [sample for build in BUILDERS for sample in build()]
