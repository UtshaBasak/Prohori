# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""What the PC knows about the network it is in (step 71a, ADR-0133). Read-only; sends nothing.

- **the router:** its address, and the hardware address the PC reaches it by (Windows' own table);
- **the Wi-Fi:** its name and how it is protected;
- **the authorities** whose certificates this PC trusts: added ones, not those Windows brings along.
"""

import hashlib
import re
import sys
from dataclasses import dataclass, field

#: Set by the tests' autouse fixture: no test may read this PC (R8).
READ_BLOCKED = False


@dataclass(frozen=True)
class Wifi:
    name: str
    #: Higher is better protected, see :data:`PROTECTION`.
    protection: int


#: Windows' numbers for how a Wi-Fi is protected -> (rank, words).
PROTECTION = {
    1: (0, "none"),
    2: (1, "WEP"),
    3: (2, "WPA"),
    4: (2, "WPA"),
    6: (3, "WPA2"),
    7: (3, "WPA2"),
    8: (4, "WPA3"),
    9: (4, "WPA3"),
    11: (4, "WPA3"),
}
RANK_WORDS = dict(PROTECTION.values())


@dataclass
class NetState:
    """One look. What could not be read is ``None``."""

    router: str | None = None
    router_hardware: str | None = None
    #: Other addresses that the same hardware answers for.
    shared_with: tuple[str, ...] = ()
    wifi: Wifi | None = None
    #: SHA-1 of a certificate, as Windows names it -> the authority's name.
    authorities: dict[str, str] | None = field(default=None)

    @property
    def network(self) -> str:
        """What tells this network from another one."""
        return f"wifi:{self.wifi.name}" if self.wifi else "cable"


_COMMON_NAME = b"\x06\x03\x55\x04\x03"
_ORGANISATION = b"\x06\x03\x55\x04\x0a"


def authority_name(certificate: bytes) -> str:
    """The name in a certificate, found by the marks of its fields; for people to read only."""
    for mark in (_COMMON_NAME, _ORGANISATION):
        at = certificate.rfind(mark)
        if at < 0 or at + 7 > len(certificate):
            continue
        kind, length = certificate[at + 5], certificate[at + 6]
        raw = certificate[at + 7 : at + 7 + length]
        if length < 128 and len(raw) == length:
            text = raw.decode("utf-16-be" if kind == 0x1E else "utf-8", "replace")
            return re.sub(r"[^\w .,&()'/-]", "?", text)[:120]
    return "no name"


def thumbprint(certificate: bytes) -> str:
    return hashlib.sha1(certificate, usedforsecurity=False).hexdigest().upper()


def read(sid: str | None = None) -> NetState:
    """The network and the added authorities, for the PC and the user with this SID."""
    if READ_BLOCKED:
        msg = "tests must not read this PC; pass a made-up NetState"
        raise AssertionError(msg)
    if sys.platform != "win32":
        return NetState()
    else:  # the type checker skips one branch on each platform
        from prohori.endpoint import netstate_windows

        return netstate_windows.read(sid)
