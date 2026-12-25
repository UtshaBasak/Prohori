# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Which drive letters are sticks, cards and mounted disk images (step 85b). Read-only.

Windows calls many disks on a USB cable "fixed", so the bus a drive hangs on is asked as well. A
mounted image (``.iso``, ``.vhd``) is a drive like any other to a program; mail with malware uses
them, since what lies in an image long carried no mark of the internet.
"""

import sys
from collections.abc import Mapping
from enum import StrEnum

#: Set by the tests: no unit test may read this PC (R8).
READ_BLOCKED = False


class DriveKind(StrEnum):
    STICK = "stick"
    IMAGE = "image"


WORDS = {DriveKind.STICK: "a stick, card or USB disk", DriveKind.IMAGE: "a mounted disk image"}

_REMOVABLE, _FIXED, _CDROM = 2, 3, 5
#: FireWire, USB, SD and MMC in Windows' list of buses, and drives made of a file.
_CABLES = frozenset({4, 7, 12, 13})
_MADE_OF_A_FILE = frozenset({14, 15})


def kind_of(drive_type: int, bus: int | None) -> DriveKind | None:
    """What a drive is, by Windows' type of it and the number of its bus."""
    if drive_type not in {_REMOVABLE, _FIXED, _CDROM}:
        return None
    if bus in _MADE_OF_A_FILE:
        return DriveKind.IMAGE
    if bus in _CABLES or (drive_type == _REMOVABLE and bus is not None):
        return DriveKind.STICK
    return None


def letters() -> int:
    """The drive letters in use, one bit each; cheap enough for every second."""
    if READ_BLOCKED:
        msg = "tests must not read this PC; pass made-up drives"
        raise AssertionError(msg)
    if sys.platform != "win32":
        return 0
    else:  # the type checker skips one branch on each platform
        import ctypes

        return int(ctypes.WinDLL("kernel32").GetLogicalDrives())


def read() -> Mapping[str, DriveKind]:
    """The sticks and images among the drives, by their letter."""
    if READ_BLOCKED:
        msg = "tests must not read this PC; pass made-up drives"
        raise AssertionError(msg)
    if sys.platform != "win32":
        return {}
    else:
        from prohori.endpoint import drives_windows

        return drives_windows.read()
