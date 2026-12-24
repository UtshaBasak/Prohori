# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Reads the log in which the PC measures its own start (step 72a, ADR-0135).

Before Windows runs, the firmware writes down a hash of everything it starts and of the settings
that decide what may start (TCG PC Client Platform Firmware Profile). Windows keeps that log. Here
it becomes a :class:`BootLog`, small enough to compare from start to start. The log is taken as it
is; that nobody rewrote it could only be shown with the TPM's own signature, which is not asked for.
"""

import hashlib
import struct
from dataclasses import dataclass, field

MAX_LOG = 4 * 1024 * 1024
MAX_EVENTS = 20_000
_SHA1, _SHA256 = 0x04, 0x0B
_SIGNATURE = b"Spec ID Event03\0"

_NO_ACTION, _SEPARATOR = 0x03, 0x04
_VARIABLE = 0x80000001
_APPLICATION, _BOOT_DRIVER, _RUNTIME_DRIVER = 0x80000003, 0x80000004, 0x80000005
#: The registers of the TPM the firmware measures into.
_FIRMWARE, _CARDS, _LOADER, _SECURE_BOOT = 0, 2, 4, 7


class BootLogError(ValueError):
    """Not a log of a measured start."""


@dataclass(frozen=True)
class BootLog:
    #: One hash over all parts of the firmware, in their order.
    firmware: str = ""
    #: The programs the firmware started: the boot manager, or that of a stick.
    loaders: tuple[str, ...] = ()
    #: The programs that came from cards and devices (option ROMs).
    cards: tuple[str, ...] = ()
    #: Secure Boot's settings and keys: name -> hash.
    variables: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class _Measured:
    register: int
    kind: int
    digest: bytes
    data: bytes


class _Cursor:
    def __init__(self, raw: bytes) -> None:
        self.raw, self.at = raw, 0

    def take(self, size: int) -> bytes:
        if size < 0 or self.at + size > len(self.raw):
            msg = "the log is cut off"
            raise BootLogError(msg)
        self.at += size
        return self.raw[self.at - size : self.at]

    def number(self, form: str = "<L") -> int:
        return int(struct.unpack(form, self.take(struct.calcsize(form)))[0])


def _sizes(data: bytes) -> dict[int, int]:
    """The kinds of hashes in the log, from its first entry: number -> length."""
    cursor = _Cursor(data)
    cursor.take(24)
    count = cursor.number()
    if not 0 < count <= 16:
        msg = "the log names no kind of hash"
        raise BootLogError(msg)
    return {cursor.number("<H"): cursor.number("<H") for _ in range(count)}


def _events(raw: bytes) -> list[_Measured]:
    cursor = _Cursor(raw)
    register, kind = cursor.number(), cursor.number()
    digest, data = cursor.take(20), cursor.take(cursor.number())
    sizes = _sizes(data) if kind == _NO_ACTION and data.startswith(_SIGNATURE) else None
    found = [] if sizes else [_Measured(register, kind, digest, data)]
    # Windows pads the log; a register that no TPM has is its end.
    while cursor.at + 8 <= len(raw) and len(found) < MAX_EVENTS:
        register, kind = cursor.number(), cursor.number()
        if (register > 23 and register != 0xFFFFFFFF) or kind in {0, 0xFFFFFFFF}:
            break
        if sizes is None:
            digest = cursor.take(20)
        else:
            digests = {}
            for _ in range(cursor.number()):
                number = cursor.number("<H")
                if number not in sizes:
                    msg = f"unknown kind of hash {number}"
                    raise BootLogError(msg)
                digests[number] = cursor.take(sizes[number])
            digest = digests.get(_SHA256) or digests.get(_SHA1) or next(iter(digests.values()), b"")
        found.append(_Measured(register, kind, digest, cursor.take(cursor.number())))
    return found


def _variable_name(data: bytes) -> str:
    cursor = _Cursor(data)
    cursor.take(16)
    length = cursor.number("<Q")
    cursor.take(8)
    name = cursor.take(length * 2).decode("utf-16-le", "replace") if length <= 100 else "?"
    return "".join(c if c.isalnum() or c in "-_" else "?" for c in name)


def parse(raw: bytes) -> BootLog:
    """The summary of one start. Raises :class:`BootLogError` for anything else than such a log."""
    if len(raw) > MAX_LOG:
        msg = "the log is too large"
        raise BootLogError(msg)
    firmware = hashlib.sha256()
    parts = 0
    loaders: list[str] = []
    cards: list[str] = []
    variables: dict[str, str] = {}
    for event in _events(raw):
        if event.kind in {_NO_ACTION, _SEPARATOR}:
            continue
        digest = event.digest.hex()
        if event.register == _FIRMWARE:
            firmware.update(event.digest)
            parts += 1
        elif event.register == _LOADER and event.kind == _APPLICATION:
            loaders.append(digest)
        elif event.register == _CARDS and event.kind in {_BOOT_DRIVER, _RUNTIME_DRIVER}:
            cards.append(digest)
        elif event.register == _SECURE_BOOT and event.kind == _VARIABLE:
            variables[_variable_name(event.data)] = digest
    if not parts and not variables:
        msg = "nothing in it was measured by the firmware"
        raise BootLogError(msg)
    return BootLog(
        firmware.hexdigest() if parts else "",
        tuple(dict.fromkeys(loaders)),
        tuple(sorted(set(cards))),
        variables,
    )
