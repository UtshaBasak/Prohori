# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Makes small ``.evtx`` files with made-up records (audit C11), so that no test needs a real log.

Written after the public description of the format: a file header, chunks of 64 KiB, and in each
record the event as binary XML. Everything is text, without the templates Windows uses to save
room. Windows' own event viewer and the ``evtx`` package both read the result.
"""

import struct
import xml.etree.ElementTree as ET
import zlib
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path

CHUNK = 0x10000
HEADER = 4096
FIRST_RECORD = 512
EPOCH = datetime(1601, 1, 1, tzinfo=UTC)


def _name(text: str, at: int) -> bytes:
    """A name written where it is used first: its place, then the name itself."""
    number = 0
    for letter in text:
        number = (number * 65599 + ord(letter)) & 0xFFFFFFFF
    return (
        struct.pack("<IIHH", at + 4, 0, number & 0xFFFF, len(text))
        + text.encode("utf-16-le")
        + b"\0\0"
    )


def _text(text: str) -> bytes:
    return struct.pack("<BBH", 0x05, 0x01, len(text)) + text.encode("utf-16-le")


def _element(node: ET.Element, at: int) -> bytes:
    """``node`` as binary XML, when it begins at byte ``at`` of its chunk."""
    space, _, tag = node.tag.rpartition("}")
    attributes = list(node.attrib.items())
    if space and node.get("xmlns") is None and tag == "Event":
        attributes.insert(0, ("xmlns", space.removeprefix("{")))
    head = bytes([0x41 if attributes else 0x01])
    body = _name(tag, at + len(head) + 4)
    if attributes:
        listed = b""
        start = at + len(head) + 4 + len(body) + 4
        for index, (key, value) in enumerate(attributes):
            listed += bytes([0x46 if index < len(attributes) - 1 else 0x06])
            listed += _name(key, start + len(listed)) + _text(value)
        body += struct.pack("<I", len(listed)) + listed
    if len(node) or node.text:
        body += b"\x02"
        if node.text and node.text.strip():
            body += _text(node.text)
        for child in node:
            body += _element(child, at + len(head) + 4 + len(body))
        body += b"\x04"
    else:
        body += b"\x03"
    return head + struct.pack("<I", len(body)) + body


def _record(number: int, when: datetime, xml: str, at: int) -> bytes:
    ticks = int((when - EPOCH).total_seconds() * 10_000_000)
    event = b"\x0f\x01\x01\x00"
    event += _element(ET.fromstring(xml), at + 24 + len(event))  # noqa: S314 - made up here
    event += b"\x00"
    event += b"\0" * (-(len(event) + 28) % 8)
    size = 24 + len(event) + 4
    return (
        struct.pack("<4sIQQ", b"\x2a\x2a\0\0", size, number, ticks)
        + event
        + struct.pack("<I", size)
    )


def _chunk(records: list[bytes], first: int) -> bytes:
    data = b"".join(records)
    last = first + len(records) - 1
    end = FIRST_RECORD + len(data)
    head = struct.pack(
        "<8sQQQQIIII64s",
        b"ElfChnk\0",
        first,
        last,
        first,
        last,
        128,
        end - len(records[-1]),
        end,
        zlib.crc32(data),
        b"",
    )
    tables = b"\0" * (FIRST_RECORD - 128)
    head += struct.pack("<II", 0, zlib.crc32(head + tables))
    return (head + tables + data).ljust(CHUNK, b"\0")


def write_evtx(path: Path, events: Iterable[tuple[datetime, str]]) -> Path:
    """Write ``events`` (when, XML as Windows renders it) as one log file."""
    chunks: list[bytes] = []
    open_records: list[bytes] = []
    number = first = 1
    for when, xml in events:
        at = FIRST_RECORD + sum(map(len, open_records))
        record = _record(number, when, xml, at)
        if at + len(record) > CHUNK:
            chunks.append(_chunk(open_records, first))
            open_records, first = [], number
            record = _record(number, when, xml, FIRST_RECORD)
        open_records.append(record)
        number += 1
    if open_records:
        chunks.append(_chunk(open_records, first))
    head = struct.pack(
        "<8sQQQIHHHH76s",
        b"ElfFile\0",
        0,
        max(len(chunks) - 1, 0),
        number,
        128,
        1,
        3,
        HEADER,
        len(chunks),
        b"",
    )
    head += struct.pack("<II", 0, zlib.crc32(head))
    path.write_bytes(head.ljust(HEADER, b"\0") + b"".join(chunks))
    return path
