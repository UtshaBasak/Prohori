# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Renames of files, as NTFS itself writes them down (step 85b, ADR-0165). Read-only.

Sysmon has no event for a rename. The drive's change journal has: it names each file before and
after, though not the program that did it. The records are read from where the last look ended; a
journal that is off or was made anew only means that nothing is seen meanwhile.
"""

import struct
import sys
from collections import OrderedDict
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Protocol

OLD_NAME = 0x1000
NEW_NAME = 0x2000
#: The fixed part of a record of version 2.
_RECORD = struct.Struct("<IHHQQqqIIIIHH")
MAX_WAITING = 5000
#: Set by the tests: no unit test may read this PC (R8).
READ_BLOCKED = False


@dataclass(frozen=True)
class Rename:
    old: str
    new: str
    #: The folder the file is in now, as the drive numbers it.
    folder: int


@dataclass(frozen=True)
class Record:
    file: int
    folder: int
    reason: int
    name: str


class Journal(Protocol):
    def renames(self) -> list[Rename]:
        """What was renamed since the last call; raises ``OSError``."""

    def path_of(self, folder: int) -> str:
        """Where that folder is; empty when it is gone."""


def records(data: bytes) -> Iterator[Record]:
    """The records in one answer of the drive, without the position it begins with."""
    at = 0
    while at + _RECORD.size <= len(data):
        found = _RECORD.unpack_from(data, at)
        length, major = found[0], found[1]
        if length < _RECORD.size or at + length > len(data):
            return
        if major == 2:  # NTFS writes these unless a program asks for others
            size, start = found[11], found[12]
            name = data[at + start : at + min(start + size, length)]
            yield Record(found[3], found[4], found[7], name.decode("utf-16-le", "replace"))
        at += length


class Pairs:
    """Puts a file's old and new name together; the drive writes them as two records."""

    def __init__(self) -> None:
        self._old: OrderedDict[int, str] = OrderedDict()

    def add(self, found: Iterator[Record]) -> list[Rename]:
        renames = []
        for record in found:
            if record.reason & NEW_NAME:
                old = self._old.pop(record.file, None)
                if old is not None and old != record.name:
                    renames.append(Rename(old, record.name, record.folder))
            elif record.reason & OLD_NAME:
                self._old[record.file] = record.name
                while len(self._old) > MAX_WAITING:
                    self._old.popitem(last=False)
        return renames


def open_journal(drive: str = "C") -> Journal | None:
    """The change journal of a drive; ``None`` on another system."""
    if READ_BLOCKED:
        msg = "tests must not read this PC; pass a made-up journal"
        raise AssertionError(msg)
    if sys.platform != "win32":
        return None
    else:  # the type checker skips one branch on each platform
        from prohori.endpoint.journal_windows import DriveJournal

        return DriveJournal(drive)
