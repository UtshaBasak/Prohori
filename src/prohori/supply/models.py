# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Is it safe to load this model file (step 56b)? Read without loading it.

Model files are shared like pictures, and some of them can run code when they are loaded:

- **pickle** (``.pkl``, ``.joblib``, ``.pt``, ``.pth``, ``.bin``, object arrays in ``.npy`` and
  ``.npz``) is a program (:mod:`prohori.supply.pickles`);
- **Keras** files can hold Python code in ``Lambda`` layers, and **TorchScript** holds code;
- **safetensors** holds only numbers, and its header is checked;
- **skops** lists the types it asks for.

The kind is told from the content, not from the file's name. Archives are opened with limits, and
nothing is written out.
"""

import bz2
import gzip
import hashlib
import io
import json
import lzma
import math
import zipfile
import zlib
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import IO, Any

from prohori.supply.findings import Finding, Level
from prohori.supply.pickles import PickleScan, risk, scan_pickle

#: Of a compressed file, at most this much is unpacked (in memory).
MAX_UNPACKED = 512 * 1024 * 1024
MAX_MEMBERS = 20_000
MAX_HEADER = 100 * 1024 * 1024
#: Names listed one by one per file.
MAX_NAMES = 10
_DTYPE_BYTES = {
    "BOOL": 1, "U8": 1, "I8": 1, "F8_E5M2": 1, "F8_E4M3": 1, "I16": 2, "U16": 2, "F16": 2,
    "BF16": 2, "I32": 4, "U32": 4, "F32": 4, "F64": 8, "I64": 8, "U64": 8, "C64": 8,
}  # fmt: skip


class ModelFileError(Exception):
    """The file cannot be read."""


@dataclass(frozen=True)
class ModelReport:
    path: str
    #: What it is: ``pickle``, ``PyTorch archive``, ``safetensors``, ...
    kind: str
    sha256: str
    findings: tuple[Finding, ...]

    @property
    def unsafe(self) -> bool:
        return any(f.level is Level.HIGH for f in self.findings)


def scan_model(path: Path) -> ModelReport:
    """What loading the file at ``path`` could do.

    Raises:
        ModelFileError: if it cannot be opened.
    """
    try:
        with path.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
            stream.seek(0)
            kind, findings = scan_stream(stream, path.name)
    except OSError as error:
        raise ModelFileError(f"cannot read {path.name} ({error.strerror or error})") from None
    return ModelReport(str(path), kind, digest, tuple(findings))


def scan_stream(stream: IO[bytes], name: str = "") -> tuple[str, list[Finding]]:
    """The kind of model file and what was found in it."""
    head = stream.read(16)
    stream.seek(0)
    if head.startswith(b"PK\x03\x04"):
        return _archive(stream)
    if head.startswith(b"\x93NUMPY"):
        return "NumPy array", _numpy(stream, name)
    if len(head) > 8 and head[8:9] == b"{":
        return "safetensors", _safetensors(stream)
    if head.startswith(b"\x89HDF"):
        return "HDF5", [_note("Keras files of this kind can hold code in Lambda layers", name)]
    if head.startswith(b"GGUF"):
        return "GGUF", [_note("its chat template is text a program runs; it was not read", name)]
    unpacked = _unpack(stream, head)
    if unpacked is not None:
        kind, findings = scan_stream(io.BytesIO(unpacked), name)
        cut = [_cut_short(name)] if len(unpacked) >= MAX_UNPACKED else []
        return f"compressed {kind}", findings + cut
    if head[:1] in (b"\x80", b"(", b"c", b"]", b"}", b"I", b"S", b"V", b"X"):
        return "pickle", _judge(scan_pickle(stream), name)
    reason = "Prohori does not know this kind of file, so nothing in it was checked"
    return "unknown", [Finding(Level.MEDIUM, "not-checked", reason, name)]


def _note(reason: str, name: str) -> Finding:
    return Finding(Level.MEDIUM, "not-checked", reason, name)


def _cut_short(name: str) -> Finding:
    size = MAX_UNPACKED // 2**20
    return _note(f"only its first {size} MB, unpacked, were read", name)


def _unpack(stream: IO[bytes], head: bytes) -> bytes | None:
    """The start of a file compressed as joblib does, or ``None`` when it is not."""
    opened: gzip.GzipFile | bz2.BZ2File | lzma.LZMAFile
    if head.startswith(b"\x1f\x8b"):
        opened = gzip.GzipFile(fileobj=stream)
    elif head.startswith(b"BZh"):
        opened = bz2.BZ2File(stream)
    elif head.startswith((b"\xfd7zXZ", b"]\x00\x00")):
        opened = lzma.LZMAFile(stream)  # noqa: SIM115 - closed below, like the others
    elif head[:1] == b"\x78" and len(head) > 1 and (head[0] * 256 + head[1]) % 31 == 0:
        try:
            return zlib.decompressobj().decompress(stream.read(MAX_UNPACKED), MAX_UNPACKED)
        except zlib.error:
            stream.seek(0)
            return None
    else:
        return None
    try:
        with opened:
            return opened.read(MAX_UNPACKED)
    except (OSError, EOFError, lzma.LZMAError, zlib.error):
        stream.seek(0)
        return None


# ---------------------------------------------------------------- pickles


def _judge(scan: PickleScan, name: str) -> list[Finding]:
    by_risk: dict[str, list[str]] = {"dangerous": [], "unknown": [], "harmless": []}
    for asked in scan.names:
        by_risk[risk(asked)].append(asked)
    found = []
    for asked in by_risk["dangerous"][:MAX_NAMES]:
        reason = f"loading it calls on {asked}, which can run programs or change files"
        found.append(Finding(Level.HIGH, "runs-code", reason, name))
    if scan.unreadable:
        reason = "it names functions in a way that hides which ones"
        found.append(Finding(Level.HIGH, "hidden-name", reason, name))
    unknown = by_risk["unknown"]
    if unknown:
        shown = ", ".join(unknown[:MAX_NAMES])
        more = f" and {len(unknown) - MAX_NAMES} more" if len(unknown) > MAX_NAMES else ""
        reason = f"loading it uses code Prohori does not know to be harmless: {shown}{more}"
        found.append(Finding(Level.MEDIUM, "unknown-code", reason, name))
    if not scan.complete:
        reason = (
            "its instructions could not be followed to the end; the rest was only searched for "
            "function names"
        )
        if scan.unresolved:
            reason += ", and some of those could not be read"
        found.append(Finding(Level.MEDIUM, "partly-read", reason, name))
    return found


def _numpy(stream: IO[bytes], name: str) -> list[Finding]:
    head = stream.read(12)
    size = int.from_bytes(head[8:10], "little")
    start = 10 + size
    if head[6:7] != b"\x01":
        size = int.from_bytes(head[8:12], "little")
        start = 12 + size
    if size > MAX_HEADER:
        return [_broken("its header is too large", name)]
    stream.seek(start - size)
    header = stream.read(size)
    if b"'descr': '|O'" not in header and b"'O'" not in header:
        return []
    return _judge(scan_pickle(stream), name)


# ---------------------------------------------------------------- archives


def _archive(stream: IO[bytes]) -> tuple[str, list[Finding]]:
    found: list[Finding] = []
    kind = "archive"
    try:
        with zipfile.ZipFile(stream) as archive:
            members = archive.infolist()
            if len(members) > MAX_MEMBERS:
                return kind, [_broken(f"it holds more than {MAX_MEMBERS:,} files", "")]
            names = {m.filename for m in members}
            if "schema.json" in names:
                kind = "skops"
                found += _skops(_read(archive, "schema.json"))
            elif "config.json" in names and "metadata.json" in names:
                kind = "Keras archive"
                found += _keras(_read(archive, "config.json"))
            elif any(n.endswith("/data.pkl") for n in names):
                kind = "PyTorch archive"
            for member in members:
                found += _member(archive, member)
    except (zipfile.BadZipFile, zlib.error, EOFError, NotImplementedError, RuntimeError):
        found.append(_broken("the archive is damaged or locked with a password", ""))
    return kind, found


def _read(archive: zipfile.ZipFile, name: str) -> bytes:
    with archive.open(name) as member:
        return member.read(MAX_HEADER)


def _member(archive: zipfile.ZipFile, member: zipfile.ZipInfo) -> list[Finding]:
    name = member.filename
    lower = name.lower()
    if "/code/" in f"/{lower}" and lower.endswith(".py"):
        reason = "it holds TorchScript code, which runs when the model is used"
        return [Finding(Level.MEDIUM, "unknown-code", reason, name)]
    if not lower.endswith((".pkl", ".pickle", ".joblib", ".npy", ".pt", ".pth")):
        return []
    with archive.open(member) as opened:
        data = opened.read(MAX_UNPACKED)
    _kind, found = scan_stream(io.BytesIO(data), name)
    return [*found, _cut_short(name)] if len(data) >= MAX_UNPACKED else found


def _nodes(value: object) -> Iterator[dict[str, Any]]:
    """Every object in a JSON document, without recursion."""
    waiting = [value]
    while waiting:
        item = waiting.pop()
        if isinstance(item, dict):
            yield item
            waiting.extend(item.values())
        elif isinstance(item, list):
            waiting.extend(item)


def _json(data: bytes) -> object:
    try:
        return json.loads(data)
    except (ValueError, RecursionError):
        return None


def _skops(schema: bytes) -> list[Finding]:
    data = _json(schema)
    if data is None:
        return [_broken("its schema.json cannot be read", "schema.json")]
    scan = PickleScan()
    for node in _nodes(data):
        if "__module__" in node and "__class__" in node:
            scan.add(node["__module__"], node["__class__"])
    return _judge(scan, "schema.json")


def _keras(config: bytes) -> list[Finding]:
    data = _json(config)
    if data is None:
        return [_broken("its config.json cannot be read", "config.json")]
    if any(node.get("class_name") == "Lambda" for node in _nodes(data)):
        reason = "it has a Lambda layer, which holds Python code that runs when the model is loaded"
        return [Finding(Level.HIGH, "runs-code", reason, "config.json")]
    return []


# ---------------------------------------------------------------- safetensors


def _broken(reason: str, name: str) -> Finding:
    return Finding(Level.HIGH, "broken", reason, name)


def _safetensors(stream: IO[bytes]) -> list[Finding]:
    """The header must describe the rest of the file exactly, as the format asks."""
    size = int.from_bytes(stream.read(8), "little")
    end = stream.seek(0, io.SEEK_END)
    if size > MAX_HEADER or 8 + size > end:
        return [_broken("its header is longer than the format or the file allows", "header")]
    stream.seek(8)
    header = _json(stream.read(size))
    if not isinstance(header, dict):
        return [_broken("its header cannot be read", "header")]
    try:
        places = sorted(_tensor(name, t) for name, t in header.items() if name != "__metadata__")
    except (TypeError, KeyError, ValueError):
        return [_broken("its header describes a tensor wrongly", "header")]
    position = 0
    for start, stop in places:
        if start != position:
            return [_broken("its tensors overlap or leave gaps that could hide data", "header")]
        position = stop
    if 8 + size + position != end:
        return [_broken("the file is longer or shorter than its header says", "header")]
    return []


def _tensor(name: str, tensor: dict[str, Any]) -> tuple[int, int]:
    start, stop = tensor["data_offsets"]
    shape = tensor["shape"]
    if not all(type(n) is int and n >= 0 for n in (start, stop, *shape)):
        raise ValueError(name)
    if stop - start != math.prod(shape) * _DTYPE_BYTES[tensor["dtype"]]:
        raise ValueError(name)
    return start, stop
