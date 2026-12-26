# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Where a program came from and whether it is signed (step 59c, ADR-0110). Read-only.

Windows notes on a file that it came from the internet: the ``Zone.Identifier`` stream (the "Mark
of the Web") that browsers and mail programs write, and that Explorer passes on to what it unpacks
from a ZIP. The signature is checked with ``WinVerifyTrust``, as Explorer does, without the network.

Many of Windows' own programs are signed in a catalogue and not in the file; they count as unsigned
here. That does not matter, because only marked files are asked about, and those are not marked.
"""

import ctypes
import hashlib
import os
import re
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

#: Zones from which on a file counts as downloaded: the internet (3) and restricted sites (4).
INTERNET = 3
MAX_MARK = 64 * 1024
_LOCAL = re.compile(r"[A-Za-z]:\\[^:]+")


class Signature(StrEnum):
    VALID = "valid"
    NONE = "none"
    #: There is one, but it does not fit the file or has expired.
    BROKEN = "broken"
    #: It fits, but this Windows does not know who vouches for the signer. That can also be a
    #: well-known authority whose certificate Windows has not fetched yet.
    UNTRUSTED = "untrusted"
    #: It could not be checked.
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class Mark:
    """The Mark of the Web on a file."""

    zone: int
    #: The address it was downloaded from, when the browser wrote it down.
    address: str = ""
    referrer: str = ""

    @property
    def downloaded(self) -> bool:
        return self.zone >= INTERNET


@dataclass(frozen=True)
class Origin:
    """What is known about a downloaded program."""

    mark: Mark
    signature: Signature
    size: int = 0


def parse_mark(text: str) -> Mark | None:
    """The content of a ``Zone.Identifier`` stream."""
    fields = {
        key.strip().lower(): value.strip()
        for key, sep, value in (line.partition("=") for line in text.splitlines())
        if sep
    }
    zone = fields.get("zoneid", "")
    if not re.fullmatch(r"\d{1,3}", zone):
        return None
    return Mark(int(zone), fields.get("hosturl", "")[:2000], fields.get("referrerurl", "")[:2000])


def read_mark(path: str) -> Mark | None:
    """The mark on a file, or ``None`` when it has none (or this is not Windows)."""
    if os.name != "nt" or not _LOCAL.fullmatch(path):
        return None
    try:
        if Path(path).is_symlink():
            return None
        with Path(f"{path}:Zone.Identifier").open("rb") as stream:
            raw = stream.read(MAX_MARK)
    except OSError:
        return None
    return parse_mark(raw.decode("utf-8", errors="replace"))


def sha256_of(path: str) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def origin(path: str) -> Origin | None:
    """What is known about the program at ``path`` if it was downloaded, else ``None``."""
    mark = read_mark(path)
    if mark is None or not mark.downloaded:
        return None
    return Origin(mark, check_signature(path), Path(path).stat().st_size)


class Files:
    """Reads the programs on this PC."""

    def origin(self, path: str) -> Origin | None:
        return origin(path)

    def signature(self, path: str) -> Signature:
        return check_signature(path)

    def digest(self, path: str) -> str:
        try:
            return sha256_of(path)
        except OSError:
            return ""


# ---------------------------------------------------------------- the signature

_UI_NONE = 2
_REVOKE_NONE = 0
_CHOICE_FILE = 1
_STATE_VERIFY = 1
_STATE_CLOSE = 2
#: Use what Windows has at hand and ask no server.
_CACHE_ONLY = 0x1000
_NO_SIGNATURE = {0x800B0100, 0x800B0003, 0x800B0001}
#: CERT_E_UNTRUSTEDROOT, CERT_E_CHAINING
_UNKNOWN_ROOT = {0x800B0109, 0x800B010A}
_NOT_CHECKED = {0x80092003, 0x80070002, 0x80070005, 0x80070020}


class _Guid(ctypes.Structure):
    _fields_ = (
        ("data1", ctypes.c_uint32),
        ("data2", ctypes.c_uint16),
        ("data3", ctypes.c_uint16),
        ("data4", ctypes.c_uint8 * 8),
    )


class _FileInfo(ctypes.Structure):
    _fields_ = (
        ("size", ctypes.c_uint32),
        ("path", ctypes.c_wchar_p),
        ("handle", ctypes.c_void_p),
        ("subject", ctypes.c_void_p),
    )


class _TrustData(ctypes.Structure):
    _fields_ = (
        ("size", ctypes.c_uint32),
        ("policy", ctypes.c_void_p),
        ("sip", ctypes.c_void_p),
        ("ui", ctypes.c_uint32),
        ("revocation", ctypes.c_uint32),
        ("choice", ctypes.c_uint32),
        ("file", ctypes.POINTER(_FileInfo)),
        ("state_action", ctypes.c_uint32),
        ("state", ctypes.c_void_p),
        ("url", ctypes.c_void_p),
        ("flags", ctypes.c_uint32),
        ("context", ctypes.c_uint32),
        ("settings", ctypes.c_void_p),
    )


#: WINTRUST_ACTION_GENERIC_VERIFY_V2
_GENERIC = _Guid(
    0x00AAC56B, 0xCD44, 0x11D0, (ctypes.c_uint8 * 8)(0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE)
)


def meaning(status: int) -> Signature:
    """What an answer of ``WinVerifyTrust`` says."""
    code = status & 0xFFFFFFFF
    if code == 0:
        return Signature.VALID
    if code in _NO_SIGNATURE:
        return Signature.NONE
    if code in _UNKNOWN_ROOT:
        return Signature.UNTRUSTED
    return Signature.UNKNOWN if code in _NOT_CHECKED else Signature.BROKEN


def local_signature(path: str) -> Signature:
    """For the service: a program on another computer is not opened with the rights of SYSTEM."""
    return check_signature(path) if _LOCAL.fullmatch(path) else Signature.UNKNOWN


def stamp(path: str) -> tuple[int, int] | None:
    """Size and time of a file on this PC: when they differ, it is another file now."""
    if not _LOCAL.fullmatch(path):
        return None
    try:
        facts = Path(path).stat()
    except OSError:
        return None
    return facts.st_size, facts.st_mtime_ns


def check_signature(path: str) -> Signature:
    """Whether the file itself carries a signature that Windows trusts."""
    if os.name != "nt":
        return Signature.UNKNOWN
    try:
        wintrust = ctypes.WinDLL("wintrust")  # type: ignore[attr-defined,unused-ignore]
        verify = wintrust.WinVerifyTrust
    except OSError:
        return Signature.UNKNOWN
    verify.argtypes = [ctypes.c_void_p, ctypes.POINTER(_Guid), ctypes.POINTER(_TrustData)]
    verify.restype = ctypes.c_long
    file = _FileInfo(ctypes.sizeof(_FileInfo), path, None, None)
    data = _TrustData(
        size=ctypes.sizeof(_TrustData),
        ui=_UI_NONE,
        revocation=_REVOKE_NONE,
        choice=_CHOICE_FILE,
        file=ctypes.pointer(file),
        state_action=_STATE_VERIFY,
        flags=_CACHE_ONLY,
    )
    nobody = ctypes.c_void_p(-1)  # INVALID_HANDLE_VALUE: no window to ask in
    status = verify(nobody, ctypes.byref(_GENERIC), ctypes.byref(data))
    data.state_action = _STATE_CLOSE
    verify(nobody, ctypes.byref(_GENERIC), ctypes.byref(data))
    return meaning(status)
