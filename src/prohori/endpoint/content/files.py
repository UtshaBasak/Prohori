# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""May I open this file (step 87a, ADR-0170)? Read from its bytes alone, offline.

Nothing is run, nothing is opened with the program it belongs to, and nothing is written to disk.
Looked at are:

- **its name and its beginning:** a program that calls itself a picture, letters that turn the name
  around, an ending pushed out of sight by spaces;
- **archives and disk images** (zip, tar, gzip, bzip2, xz, ISO): what lies in them, also in
  archives inside, up to :data:`MAX_DEPTH`; names that lead out of the folder; a password, which
  keeps every scanner out; archives made to blow up. Of 7z, RAR, CAB and virtual disks only the
  kind is told;
- **documents:** macros, things that start by themselves, files put inside, and templates fetched
  from elsewhere, in Office files, RTF, PDF and OneNote;
- **web pages and shortcuts:** a page that builds a file by itself or asks for a password, and what
  a shortcut starts.

Reading is bounded everywhere (:data:`MAX_READ`, :data:`MAX_ENTRIES`), so a hostile file costs a
few seconds at most.
"""

import bz2
import io
import lzma
import re
import struct
import tarfile
import zipfile
import zlib
from collections import deque
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field

from prohori.endpoint.content import links
from prohori.supply.findings import Finding, Level

MAX_FILE = 256 * 1024 * 1024
#: Bytes unpacked in memory for one file, over all archives in it.
MAX_READ = 64 * 1024 * 1024
#: Bytes of one entry that are looked at.
MAX_ENTRY = 16 * 1024 * 1024
MAX_ENTRIES = 5000
MAX_DEPTH = 3
MAX_FINDINGS = 40
#: After :data:`MAX_ENTRIES`, only the names of so many more are judged.
MAX_NAMES = 100_000
#: So much of an entry tells what it is; the rest is read only of what can be looked into.
HEAD = 64 * 1024
MAX_LISTS = 8 * 1024 * 1024
#: So many times larger than packed, and larger than this, and it was made to blow up.
BOMB_RATIO = 200
BOMB_BYTES = 512 * 1024 * 1024
#: So many spaces before the ending push it out of sight.
PUSHED = 8
#: Characters that turn the direction of the text, so that ``gpj.exe`` reads ``exe.jpg``.
_TURNING = re.compile("[\u202a-\u202e\u2066-\u2069]")
#: Runs on a double click. In a large archive it is part of some program's source.
_SCRIPT = re.compile(r"\.js$", re.IGNORECASE)
FEW = 3
_ENDING = re.compile(r"\.([a-z0-9]{1,8})$", re.IGNORECASE)
_LEADS_OUT = re.compile(r"(?:^|[\\/])\.\.(?:[\\/]|$)|^[\\/]|^[a-z]:", re.IGNORECASE)

KINDS: tuple[tuple[bytes, str], ...] = (
    (b"MZ", "program"),
    (b"\x7fELF", "program"),
    (b"PK\x03\x04", "zip"),
    (b"PK\x05\x06", "zip"),
    (b"\x1f\x8b", "gzip"),
    (b"BZh", "bzip2"),
    (b"\xfd7zXZ\x00", "xz"),
    (b"7z\xbc\xaf\x27\x1c", "7z archive"),
    (b"Rar!\x1a\x07", "RAR archive"),
    (b"MSCF", "CAB archive"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "old office"),
    (b"%PDF", "pdf"),
    (b"{\\rt", "rtf"),
    (b"L\x00\x00\x00\x01\x14\x02\x00", "shortcut"),
    (b"conectix", "virtual disk"),
    (b"vhdxfile", "virtual disk"),
    (b"\xe4\x52\x5c\x7b\x8c\xd8\xa7\x4d", "onenote"),
    (b"\x89PNG", "picture"),
    (b"\xff\xd8\xff", "picture"),
    (b"GIF8", "picture"),
)
#: Endings that promise something harmless, and the kinds that keep the promise.
_PROMISES = {
    **dict.fromkeys(["jpg", "jpeg", "png", "gif"], frozenset({"picture", ""})),
    **dict.fromkeys(["txt", "csv", "log"], frozenset({""})),
    "pdf": frozenset({"pdf"}),
    **dict.fromkeys(["docx", "xlsx", "pptx"], frozenset({"zip", "old office"})),
    **dict.fromkeys(["doc", "xls", "ppt"], frozenset({"zip", "old office", "rtf", "", "page"})),
}
_WORDS = {
    "program": "a program",
    "shortcut": "a shortcut",
    "page": "a web page",
    "old office": "an Office file",
}


class FileError(ValueError):
    """The file cannot be looked at, in words for the user."""


@dataclass
class Look:
    """What one file is, what is in it and what is odd about it."""

    name: str
    kind: str = ""
    findings: list[Finding] = field(default_factory=list)
    #: The names inside, up to :data:`MAX_ENTRIES`.
    inside: list[str] = field(default_factory=list)
    #: There was more to unpack than Prohori does.
    cut: bool = False

    @property
    def serious(self) -> bool:
        return any(f.serious for f in self.findings)


class _Budget:
    """How much may still be unpacked for this file."""

    def __init__(self) -> None:
        self.left = MAX_READ
        self.entries = 0

        #: Bytes of folder lists read from disk images.
        self.lists = MAX_LISTS

    def room(self, wanted: int) -> int:
        """How much of so many bytes may be unpacked; :meth:`spend` says what it was in the end."""
        return min(wanted, self.left, MAX_ENTRY)

    def spend(self, data: bytes) -> bytes:
        self.left -= len(data)
        return data


def look(name: str, data: bytes) -> Look:
    """What is known about a file with this name and content."""
    if len(data) > MAX_FILE:
        msg = f"larger than {MAX_FILE // 2**20} MB"
        raise FileError(msg)
    found = Look(name)
    _look(found, name, data, _Budget(), depth=0, where="")
    if found.cut:
        text = "there is more in it than Prohori unpacks, so a part was not looked at"
        found.findings.append(Finding(Level.MEDIUM, "not-all", text))
    unique = dict.fromkeys(found.findings)
    found.findings = sorted(unique, key=lambda f: list(Level).index(f.level))[:MAX_FINDINGS]
    return found


_PAGE_START = re.compile(
    rb"<(?:!doctype html|html|head|title|meta|script|style|body|form|iframe|div|svg)\b",
    re.IGNORECASE,
)
#: Browsers step over a mark of the character set as over blanks.
_SPACE = re.compile(rb"(?:\xef\xbb\xbf)?\s*")


def _is_page(data: bytes) -> bool:
    """Whether it is a web page; comments may stand before its first tag."""
    at = _past_space(data, 0)
    while data.startswith(b"<!--", at):
        end = data.find(b"-->", at + 4)
        if end < 0:
            return False
        at = _past_space(data, end + 3)
    return _PAGE_START.match(data, at) is not None


def _past_space(data: bytes, at: int) -> int:
    found = _SPACE.match(data, at)
    return found.end() if found else at


def kind_of(data: bytes) -> str:
    for start, kind in KINDS:
        if data.startswith(start):
            return kind
    if data[0x8001:0x8006] == b"CD001":
        return "disk image"
    if data[257:262] == b"ustar":
        return "tar"
    if _is_page(data):
        return "page"
    if b"%PDF" in data[:1024]:  # PDF programs look for it, whatever stands before
        return "pdf"
    return ""


def _look(found: Look, name: str, data: bytes, budget: _Budget, *, depth: int, where: str) -> None:
    kind = kind_of(data)
    if not where:
        found.kind = kind or "unknown"
    say = _Teller(found, where)
    _judge_name(say, name)
    _judge_promise(say, name, kind)
    if kind == "program" and _ENDING.search(name) is None:
        say(Level.MEDIUM, "program", "a program, although its name does not say so")
    if not where and _SCRIPT.search(name):
        say(Level.MEDIUM, "script", "a script, which Windows runs when it is opened")
    inspect = _INSPECT.get(kind)
    if inspect is not None:
        try:
            inspect(_Task(found, say, name, data, budget, depth, where))
        except _BROKEN as error:
            say(Level.MEDIUM, "damaged", f"it cannot be read to its end ({type(error).__name__})")
    elif kind in {"7z archive", "RAR archive", "CAB archive"}:
        say(Level.MEDIUM, "not-listed", f"a {kind}; Prohori cannot list what is in it")
    elif kind == "virtual disk":
        say(
            Level.MEDIUM,
            "disk-image",
            "a virtual disk, a common way to bring programs past warnings",
        )


_BROKEN = (
    zipfile.BadZipFile,
    tarfile.TarError,
    lzma.LZMAError,
    zlib.error,
    EOFError,
    OSError,
    ValueError,
    struct.error,
    IndexError,
    KeyError,
    NotImplementedError,
    RuntimeError,
)


class _Teller:
    """Adds findings, with the place inside the file they are about."""

    def __init__(self, found: Look, where: str) -> None:
        self.found, self.where = found, where

    def __call__(self, level: Level, kind: str, reason: str) -> None:
        if len(self.found.findings) < 4 * MAX_FINDINGS:
            self.found.findings.append(Finding(level, kind, reason, self.where[:200]))


@dataclass
class _Task:
    found: Look
    say: _Teller
    name: str
    data: bytes
    budget: _Budget
    depth: int
    where: str


# ---------------------------------------------------------------------- names


def _judge_name(say: _Teller, name: str) -> None:
    if _TURNING.search(name):
        shown = _TURNING.sub("", name)
        say(
            Level.HIGH,
            "turned-name",
            f"its name is written to be read wrongly; it is {shown[-60:]}",
        )
        name = shown
    stem, _dot, ending = name.rpartition(".")
    if len(stem) - len(stem.rstrip()) >= PUSHED and ending.isalnum():
        say(Level.HIGH, "hidden-ending", "spaces push the end of its name out of sight")
        name = re.sub(r"\s{2,}", " ", name).replace(" .", ".")
    judged = links.file_finding(name)
    if judged is not None:
        level = Level.HIGH if judged.kind == "disguised-file" else Level.MEDIUM
        say(level, judged.kind, judged.reason)


def _judge_promise(say: _Teller, name: str, kind: str) -> None:
    ending = _ENDING.search(name)
    promised = _PROMISES.get(ending.group(1).lower()) if ending else None
    if promised is None or kind in promised:
        return
    if kind in _WORDS:
        level = Level.HIGH if kind in {"program", "shortcut"} else Level.MEDIUM
        text = (
            f"it calls itself .{ending.group(1).lower() if ending else ''}, but is {_WORDS[kind]}"
        )
        say(level, "other-kind", text)
    elif not kind and ending:
        text = f"it calls itself .{ending.group(1).lower()}, but does not begin like one"
        say(Level.MEDIUM, "unknown-kind", text)


# ---------------------------------------------------------------------- archives


def _entry(task: _Task, name: str, size: int, packed: int, read: Callable[[int], bytes]) -> bool:
    """One entry of an archive or image; whether to go on."""
    task.budget.entries += 1
    if task.budget.entries == MAX_ENTRIES + 1:
        text = f"of its entries after the first {MAX_ENTRIES} only the names were looked at"
        task.say(Level.INFO, "many", text)
    if task.budget.entries > MAX_ENTRIES + MAX_NAMES:
        task.found.cut = True
        return False
    inner = f"{task.where} > {name}" if task.where else name
    if len(task.found.inside) < MAX_ENTRIES:
        task.found.inside.append(inner[:300])
    say = _Teller(task.found, inner)
    if _LEADS_OUT.search(name):
        say(Level.HIGH, "leads-out", "its place leads out of the folder it is unpacked to")
    if size > BOMB_BYTES and packed and size / packed > BOMB_RATIO:
        say(Level.HIGH, "bomb", f"it grows from {packed:,} to {size:,} bytes when unpacked")
        return True
    if task.budget.entries > MAX_ENTRIES:
        _judge_name(say, name)
        return True
    room = task.budget.room(size)
    data = read(min(room, HEAD)) if room or not size else b""
    if len(data) < room and kind_of(data) in _INSPECT:
        data = read(room)
    task.budget.spend(data)
    if task.depth + 1 >= MAX_DEPTH and kind_of(data) in _ARCHIVES:
        say(Level.MEDIUM, "deep", "an archive in an archive in an archive; nothing deeper was read")
        _judge_name(say, name)
        return True
    if size and not room:
        task.found.cut = True
        _judge_name(say, name)
        return True
    _look(task.found, name, data, task.budget, depth=task.depth + 1, where=inner)
    return True


def _zip(task: _Task) -> None:
    with zipfile.ZipFile(io.BytesIO(task.data)) as archive:
        entries = archive.infolist()
        names = {e.filename for e in entries}
        if "[Content_Types].xml" in names:
            _new_office(task, archive, names)
            # An archive can hold this name as well. What is no part of a document is looked at.
            if _OFFICE_NAME.search(task.name):
                entries = [e for e in entries if not _OFFICE_PART.match(e.filename)]
        locked = [e for e in entries if e.flag_bits & 1]
        if locked:
            text = "it has a password, so no virus scanner can look into it"
            task.say(Level.MEDIUM, "locked", text)
        total = sum(e.file_size for e in entries)
        packed = sum(e.compress_size for e in entries) or 1
        if total > BOMB_BYTES and total / packed > BOMB_RATIO:
            task.say(Level.HIGH, "bomb", f"it grows from {packed:,} to {total:,} bytes")
            return
        files = [e.filename for e in entries if not e.is_dir()]
        if len(files) <= FEW and any(map(_SCRIPT.search, files)):
            text = "it holds a script, which Windows runs when it is opened"
            task.say(Level.MEDIUM, "script", text)
        for entry in entries:
            if entry.is_dir():
                continue

            def read(room: int, entry: zipfile.ZipInfo = entry) -> bytes:
                if entry.flag_bits & 1:
                    return b""
                with archive.open(entry) as inner:
                    return inner.read(room)

            if not _entry(task, entry.filename, entry.file_size, entry.compress_size, read):
                return


def _tar(task: _Task) -> None:
    with tarfile.open(fileobj=io.BytesIO(task.data), mode="r:") as archive:
        for entry in archive:
            if entry.issym() or entry.islnk():
                if _LEADS_OUT.search(entry.linkname):
                    text = f"a link that leads out of the folder ({entry.linkname[:80]})"
                    _Teller(task.found, entry.name)(Level.HIGH, "leads-out", text)
                continue
            if not entry.isfile():
                continue

            def read(room: int, entry: tarfile.TarInfo = entry) -> bytes:
                inner = archive.extractfile(entry)
                return inner.read(room) if inner is not None else b""

            if not _entry(task, entry.name, entry.size, entry.size, read):
                return


def _packed(open_: Callable[[io.BytesIO], io.BufferedIOBase]) -> Callable[[_Task], None]:
    def inspect(task: _Task) -> None:
        room = task.budget.room(MAX_ENTRY)
        with open_(io.BytesIO(task.data)) as stream:
            data = task.budget.spend(stream.read(room))
            more = len(data) == room and bool(stream.read(1))
        if more and len(data) / max(len(task.data), 1) > BOMB_RATIO:
            task.say(Level.HIGH, "bomb", "it grows more than two hundred times when unpacked")
            return
        if more and (not room or kind_of(data) in _INSPECT):
            task.found.cut = True
        inner = re.sub(r"\.(?:gz|bz2|xz)$", "", task.name, flags=re.IGNORECASE)
        inner = re.sub(r"\.(tgz|tbz2?|txz)$", ".tar", inner, flags=re.IGNORECASE)
        _look(
            task.found,
            inner if inner != task.name else "content",
            data,
            task.budget,
            depth=task.depth + 1,
            where=f"{task.where} > {inner}" if task.where else inner,
        )

    return inspect


def _gzip(stream: io.BytesIO) -> io.BufferedIOBase:
    import gzip

    return gzip.GzipFile(fileobj=stream)


_OFFICE_NAME = re.compile(
    r"\.(?:doc|dot|xls|xlt|xla|ppt|pot|pps|ppa|sld|vsd|vss|vst)[xmb]$|\.(?:nupkg|vsix|appx|msix)$",
    re.IGNORECASE,
)
_OFFICE_PART = re.compile(
    r"\[Content_Types\]\.xml$|(?:word|xl|ppt|visio|docProps|docMetadata|_rels|customXml|customUI)/",
    re.IGNORECASE,
)

SECTOR = 2048


def _image(task: _Task) -> None:
    """An ISO 9660 image, by its Joliet names when it has them."""
    task.say(
        Level.MEDIUM, "disk-image", "a disk image, a common way to bring programs past warnings"
    )
    root, wide = _volume(task.data)
    waiting, seen = deque([(root, "")]), set[int]()
    while waiting:
        (start, size), folder = waiting.popleft()
        if start in seen:
            continue
        # Folders may overlap in a made-up image, so that a small file has no end.
        size = min(size, task.budget.lists)
        if len(seen) >= MAX_ENTRIES or size <= 0:
            task.found.cut = True
            return
        seen.add(start)
        block = task.data[start * SECTOR : start * SECTOR + size]
        task.budget.lists -= len(block) + SECTOR
        for name, place, length, is_folder, hidden in _records(block, wide=wide):
            path = f"{folder}{name}"
            if is_folder:
                if len(waiting) < MAX_ENTRIES:
                    waiting.append(((place, length), f"{path[-300:]}/"))
                continue
            if hidden:
                text = "hidden in the image, so that you do not see it"
                _Teller(task.found, path)(Level.HIGH, "hidden", text)
            begin = place * SECTOR
            if not _entry(task, path, length, length, lambda n, b=begin: task.data[b : b + n]):  # type: ignore[misc]
                return


def _volume(data: bytes) -> tuple[tuple[int, int], bool]:
    root, wide = (0, 0), False
    for number in range(16, 32):
        block = data[number * SECTOR : (number + 1) * SECTOR]
        if block[1:6] != b"CD001" or block[0] == 255:
            break
        joliet = block[0] == 2 and block[88:91] in {b"%/@", b"%/C", b"%/E"}
        if (block[0] == 1 and not wide) or joliet:
            root = (
                int.from_bytes(block[158:162], "little"),
                int.from_bytes(block[166:170], "little"),
            )
            wide = joliet or wide
    if not root[0]:
        msg = "no list of files"
        raise ValueError(msg)
    return root, wide


def _records(block: bytes, *, wide: bool) -> Iterator[tuple[str, int, int, bool, bool]]:
    at = 0
    while at < len(block):
        length = block[at]
        if length == 0:  # the rest of this sector is empty
            at = (at // SECTOR + 1) * SECTOR
            continue
        row = block[at : at + length]
        at += length
        if len(row) < 34:
            return
        raw = row[33 : 33 + row[32]]
        if raw in {b"\x00", b"\x01"}:
            continue
        name = raw.decode("utf-16-be" if wide else "latin-1", "replace").partition(";")[0]
        place = int.from_bytes(row[2:6], "little")
        size = int.from_bytes(row[10:14], "little")
        yield name, place, size, bool(row[25] & 2), bool(row[25] & 1)


# ---------------------------------------------------------------------- documents

#: A place outside the file: the internet, or another computer.
_OUTSIDE = re.compile(
    rb"\bTarget\s*=\s*[\"']((?:https?:|file:|\\\\)[^\"']{1,500})[\"']", re.IGNORECASE
)
_EXTERNAL = re.compile(rb"\bTargetMode\s*=\s*[\"']External[\"']")
#: Relationships that Office follows by itself when the file is opened.
_FETCHED = re.compile(
    rb"/(?:attachedTemplate|oleObject|frame|externalLinkPath|subDocument)[\"']", re.I
)
_FIELD = re.compile(rb"\bDDE(?:AUTO)?\b")


def _new_office(task: _Task, archive: zipfile.ZipFile, names: set[str]) -> None:
    """docx, xlsx, pptx and their relatives."""
    if any(n.lower().endswith("vbaproject.bin") for n in names):
        _macros(task.say)
    if any("/activex/" in n.lower() for n in names):
        task.say(Level.MEDIUM, "active", "it holds controls that can run code (ActiveX)")
    if any("macrosheets/" in n.lower() for n in names):
        _macros(task.say, "old Excel macros (XLM)")
    for name in sorted(names)[:MAX_ENTRIES]:
        lower = name.lower()
        embedded = "/embeddings/" in lower
        if not (embedded or lower.endswith(".rels") or lower == "word/document.xml"):
            continue
        entry = archive.getinfo(name)
        if entry.file_size > BOMB_BYTES:
            task.say(Level.HIGH, "bomb", f"{name} grows to {entry.file_size:,} bytes")
            continue
        with archive.open(entry) as inner:
            room = task.budget.room(entry.file_size)
            data = task.budget.spend(inner.read(room))
        if len(data) < entry.file_size:
            task.found.cut = True
        if lower.endswith(".rels"):
            _judge_relations(task.say, data)
        elif embedded:
            _judge_embedded(task.say, data)
        elif _FIELD.search(data):
            task.say(Level.HIGH, "starts-program", "a field in it starts another program (DDE)")


def _judge_relations(say: _Teller, data: bytes) -> None:
    for row in re.findall(rb"<Relationship\b[^<>]*>", data):
        target = _OUTSIDE.search(row)
        if target is None or not _EXTERNAL.search(row) or not _FETCHED.search(row):
            continue
        place = target.group(1).decode("utf-8", "replace")[:120]
        say(Level.HIGH, "fetches", f"on opening it fetches something from {place}")


def _judge_embedded(say: _Teller, data: bytes) -> None:
    if _has_program(data):
        say(Level.HIGH, "program-inside", "a program is put into the document")
    elif kind_of(data) == "old office" and _package(data):
        say(
            Level.MEDIUM,
            "file-inside",
            "another file is put into the document; do not open it there",
        )


def _has_program(data: bytes) -> bool:
    """A Windows program somewhere in ``data``, by its two marks in the right distance."""
    at = data.find(b"MZ")
    while at >= 0:
        if len(data) >= at + 64:
            begin = at + int.from_bytes(data[at + 60 : at + 64], "little")
            if data[begin : begin + 4] == b"PE\0\0":
                return True
        at = data.find(b"MZ", at + 2)
    return False


def _package(data: bytes) -> bool:
    return "Ole10Native".encode("utf-16-le") in data


def _macros(say: _Teller, what: str = "macros") -> None:
    say(Level.HIGH, "macros", f"it holds {what}: small programs that can do anything on your PC")


def _old_office(task: _Task) -> None:
    """doc, xls, ppt, msi and msg: the names of the streams tell what is in it."""
    data = task.data
    if "_VBA_PROJECT".encode("utf-16-le") in data or "Macros".encode("utf-16-le") in data:
        _macros(task.say)
    if _package(data):
        task.say(Level.MEDIUM, "file-inside", "another file is put into it; do not open it there")
    if "EncryptedPackage".encode("utf-16-le") in data:
        task.say(Level.MEDIUM, "locked", "it has a password, so no virus scanner can look into it")
    if "EquationNative"[:8].encode("utf-16-le") in data and b"Equation.3" in data:
        task.say(Level.HIGH, "old-hole", "it uses the old equation editor, which has a known hole")


def _rtf(task: _Task) -> None:
    if re.search(rb"\\obj(?:data|update|autlink)", task.data):
        level = Level.HIGH if b"\\objupdate" in task.data else Level.MEDIUM
        task.say(level, "file-inside", "another file is put into it, or fetched when it is opened")
    if re.search(rb"\\\*\\template\s+(?:https?:|\\\\)", task.data, re.IGNORECASE):
        task.say(Level.HIGH, "fetches", "on opening it fetches a template from elsewhere")


def _pdf(task: _Task) -> None:
    text = re.sub(rb"#([0-9a-fA-F]{2})", lambda m: bytes([int(m[1], 16)]), task.data)
    parts = [text, *_streams(task)]
    marks = {
        "starts-program": (Level.HIGH, rb"/Launch\b", "it wants to start another program"),
        "active": (Level.INFO, rb"/(?:JavaScript|JS)\b", "it holds a script"),
        "file-inside": (Level.MEDIUM, rb"/EmbeddedFiles?\b", "another file is put into it"),
    }
    for kind, (level, mark, words) in marks.items():
        if any(re.search(mark, part) for part in parts):
            task.say(level, kind, words)
    if re.search(rb"/Encrypt\b", text):
        task.say(Level.INFO, "locked", "parts of it are encrypted and were not read")


def _streams(task: _Task) -> Iterator[bytes]:
    """The packed parts of a PDF that hold objects."""
    for match in re.finditer(rb"/ObjStm\b.{0,400}?stream\r?\n", task.data, re.DOTALL):
        room = task.budget.room(MAX_ENTRY)
        if not room:
            task.found.cut = True
            return
        try:
            packed = zlib.decompressobj()
            data = task.budget.spend(packed.decompress(task.data[match.end() :], room))
        except zlib.error:
            continue
        task.found.cut = task.found.cut or bool(packed.unconsumed_tail)
        yield data


_FILE_IN_NOTE = bytes.fromhex("e716e3bd65261145a4c48d4d0b7a9eac")


def _onenote(task: _Task) -> None:
    count = task.data.count(_FILE_IN_NOTE)
    if _has_program(task.data):
        task.say(Level.HIGH, "program-inside", "a program is put into the notes")
    if count and re.search(rb"(?i)wscript|<script|powershell|cmd(?:\.exe)? /c|<hta:", task.data):
        task.say(Level.HIGH, "script-inside", "a script is put into the notes")
    elif count:
        task.say(
            Level.MEDIUM, "file-inside", "files are put into the notes; do not open them there"
        )


# ---------------------------------------------------------------------- pages and shortcuts

_BUILDS = re.compile(rb"\b(?:new\s+Blob|createObjectURL|msSaveOrOpenBlob|msSaveBlob)\b")
_BRINGS = re.compile(rb"\batob\s*\(|\.download\s*=|\bdownload\s*=|fromCharCode|Uint8Array")
_PASSWORD = re.compile(rb"<input\b[^<>]{0,4000}type\s*=\s*[\"']?password", re.IGNORECASE)


def _page(task: _Task) -> None:
    if _BUILDS.search(task.data) and _BRINGS.search(task.data):
        text = "the page builds a file by itself and has you save it, past the scanners on the way"
        task.say(Level.HIGH, "builds-file", text)
    if _PASSWORD.search(task.data):
        text = "a page from a file asks for a password; real sign-in pages never come as a file"
        task.say(Level.HIGH, "asks-password", text)
    elif re.search(rb"<script\b", task.data, re.IGNORECASE):
        task.say(Level.INFO, "active", "the page holds a script")


_STARTS = re.compile(
    r"(?i)\b(powershell|pwsh|cmd|mshta|wscript|cscript|rundll32|regsvr32|msiexec|curl|certutil"
    r"|bitsadmin|forfiles|conhost)(?:\.exe)?\b"
)


def _shortcut(task: _Task) -> None:
    text = " ".join(_strings(task.data))
    started = _STARTS.search(text)
    if started:
        words = f"a shortcut that starts {started.group(1).lower()}, which can do anything"
        task.say(Level.HIGH, "starts-program", words)
    elif re.search(r"(?i)https?://|\\\\[\w.-]+\\", text):
        task.say(Level.HIGH, "fetches", "a shortcut to a place in the internet or another computer")
    else:
        task.say(Level.MEDIUM, "shortcut", "a shortcut; nobody needs to send you one")


def _strings(data: bytes) -> Iterable[str]:
    """The readable texts of 4 characters and more, in both of Windows' ways to write them."""
    data = data[:MAX_ENTRY]
    for found in re.findall(rb"(?:[\x20-\x7e]\x00){4,}", data):
        yield found.decode("utf-16-le")
    for found in re.findall(rb"[\x20-\x7e]{4,}", data):
        yield found.decode("ascii")


_INSPECT: dict[str, Callable[[_Task], None]] = {
    "zip": _zip,
    "tar": _tar,
    "gzip": _packed(_gzip),
    "bzip2": _packed(bz2.BZ2File),
    "xz": _packed(lzma.LZMAFile),
    "disk image": _image,
    "old office": _old_office,
    "rtf": _rtf,
    "pdf": _pdf,
    "onenote": _onenote,
    "page": _page,
    "shortcut": _shortcut,
}
_ARCHIVES = frozenset({"zip", "tar", "gzip", "bzip2", "xz", "disk image"})
