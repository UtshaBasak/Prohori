# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The drivers this PC has, and who vouches for them (step 72b, ADR-0136). Read-only.

A driver runs in the core of Windows. Its signature is either in the file or in a catalogue, a
signed list of hashes that came with it; both count here.
"""

import sys
from dataclasses import dataclass

#: Set by the tests' autouse fixture: no test may read this PC (R8).
READ_BLOCKED = False
MAX_DRIVERS = 5000


@dataclass(frozen=True)
class Driver:
    #: The name Windows starts it by.
    name: str
    path: str
    #: Who signed it; empty when nobody whom Windows trusts did.
    signer: str = ""
    #: The hash of a file nobody vouches for, to know it again.
    digest: str = ""


def driver_path(name: str, image: str, windows: str) -> str:
    """The file of a driver, from the ways Windows writes it down."""
    path = image.strip().strip('"')
    if not path:
        return f"{windows}\\System32\\drivers\\{name}.sys"
    path = path.removeprefix("\\??\\")
    lower = path.casefold()
    for start in ("\\systemroot\\", "%systemroot%\\"):
        if lower.startswith(start):
            return f"{windows}\\{path[len(start) :]}"
    if (len(path) > 1 and path[1] == ":") or path.startswith("\\\\"):
        return path
    return f"{windows}\\{path.lstrip(chr(92))}"


def read() -> list[Driver] | None:
    if READ_BLOCKED:
        msg = "tests must not read this PC; pass made-up drivers"
        raise AssertionError(msg)
    if sys.platform != "win32":
        return None
    else:  # the type checker skips one branch on each platform
        from prohori.endpoint import drivers_windows

        return drivers_windows.read()
