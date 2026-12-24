# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""What this PC starts from (step 72a, ADR-0135). Read-only.

- **the measured start** (:mod:`.bootlog`): what the firmware itself wrote down about the last one;
- **the programs on the EFI partition,** the small hidden part of the disk the PC starts from;
- **Windows' own copies** of its boot programs, which tell an update from something else.
"""

import hashlib
import struct
import sys
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

from prohori.endpoint.bootlog import BootLog

#: Set by the tests' autouse fixture: no test may read this PC (R8).
READ_BLOCKED = False
MAX_FILES = 200
MAX_DEPTH = 6
MAX_FILE = 32 * 1024 * 1024
MAX_PATH = 120


@dataclass(frozen=True)
class BootState:
    """One look. What could not be read is ``None``."""

    log: BootLog | None = None
    #: The version the firmware gives itself.
    firmware_version: str = ""
    #: The programs on the EFI partition: path below it -> hash, as the firmware measures it.
    files: dict[str, str] | None = None
    #: Where these files are, in front of their paths.
    folder: str = ""
    #: Hashes of Windows' own copies.
    copies: frozenset[str] = frozenset()


def program_hash(raw: bytes) -> str:
    """The hash of a program as firmware and signatures count it: without its checksum and its
    signature (Authenticode). For a file that is no program: the hash of the whole."""
    try:
        header = struct.unpack_from("<L", raw, 0x3C)[0]
        if raw[:2] != b"MZ" or raw[header : header + 4] != b"PE\0\0":
            return hashlib.sha256(raw).hexdigest()
        optional = header + 24
        wide = struct.unpack_from("<H", raw, optional)[0] == 0x20B
        entry = optional + (112 if wide else 96) + 4 * 8  # the fifth table is the signature's
        at, size = struct.unpack_from("<LL", raw, entry)
    except struct.error:
        return hashlib.sha256(raw).hexdigest()
    end = at or len(raw)
    counted = hashlib.sha256(raw[: optional + 64])
    counted.update(raw[optional + 68 : entry])
    counted.update(raw[entry + 8 : end])
    counted.update(raw[end + size :])
    return counted.hexdigest()


def _programs(folder: Path, depth: int = 0) -> Iterator[Path]:
    for entry in sorted(folder.iterdir()):
        if entry.is_symlink():
            continue
        if entry.is_dir():
            if depth < MAX_DEPTH:
                yield from _programs(entry, depth + 1)
        elif entry.suffix.casefold() == ".efi":
            yield entry


def hash_programs(folder: Path) -> dict[str, str]:
    """Every program for the firmware (``.efi``) below ``folder``. Windows' own data files beside
    them change with every start and are left out."""
    found: dict[str, str] = {}
    for path in _programs(folder):
        if len(found) >= MAX_FILES:
            break
        with path.open("rb") as file:
            raw = file.read(MAX_FILE + 1)
        name = str(path.relative_to(folder)).casefold()[-MAX_PATH:]
        found[name] = program_hash(raw)
    return found


def read() -> BootState:
    if READ_BLOCKED:
        msg = "tests must not read this PC; pass a made-up BootState"
        raise AssertionError(msg)
    if sys.platform != "win32":
        return BootState()
    else:  # the type checker skips one branch on each platform
        from prohori.endpoint import bootstate_windows

        return bootstate_windows.read()
