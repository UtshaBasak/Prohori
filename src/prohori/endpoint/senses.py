# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Who used the camera and the microphone, from Windows' own notes (step 70, ADR-0132). Read-only.

For its privacy settings Windows writes down, for each program, when it last began and stopped using
the camera or microphone. Prohori reads these notes. **It opens neither device, and records no
picture, sound or key** (rule R11).
"""

import sys
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum

STORE = r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore"
_EPOCH = datetime(1601, 1, 1, tzinfo=UTC)
#: Set by the tests' autouse fixture: no test may read this PC (R8).
READ_BLOCKED = False


class Sense(StrEnum):
    CAMERA = "camera"
    MICROPHONE = "microphone"


KEYS = {Sense.CAMERA: "webcam", Sense.MICROPHONE: "microphone"}


@dataclass(frozen=True)
class Use:
    """The last time a program used a device."""

    sense: Sense
    #: The path of a desktop program, or the name of an app from the Store.
    program: str
    began: datetime
    #: ``None`` while it is using it.
    ended: datetime | None

    @property
    def desktop(self) -> bool:
        return "\\" in self.program


def moment(ticks: object) -> datetime | None:
    """Windows' count of 100-nanosecond steps since 1601; ``None`` for zero or nonsense."""
    if not isinstance(ticks, int) or ticks <= 0:
        return None
    try:
        return _EPOCH + timedelta(microseconds=ticks // 10)
    except OverflowError:
        return None


def use_of(sense: Sense, key: str, values: dict[str, object]) -> Use | None:
    """One program's note; ``None`` when it never used the device."""
    began = moment(values.get("LastUsedTimeStart"))
    if began is None:
        return None
    program = key.replace("#", "\\")
    return Use(sense, program, began, moment(values.get("LastUsedTimeStop")))


def read(sid: str | None = None) -> list[Use]:
    """The notes about the user with this SID, or about whoever runs this; newest first."""
    if READ_BLOCKED:
        msg = "tests must not read this PC; pass made-up uses"
        raise AssertionError(msg)
    if sys.platform != "win32":
        return []
    else:  # the type checker skips one branch on each platform
        found = [u for sense in Sense for u in _read(sense, sid)]
        return newest_first(found)


def newest_first(uses: Iterable[Use]) -> list[Use]:
    return sorted(uses, key=lambda u: (u.ended is None, u.began), reverse=True)


if sys.platform == "win32":
    import winreg

    def _read(sense: Sense, sid: str | None) -> Iterator[Use]:
        hive = winreg.HKEY_USERS if sid else winreg.HKEY_CURRENT_USER
        root = (f"{sid}\\" if sid else "") + rf"{STORE}\{KEYS[sense]}"
        for path in (root, rf"{root}\NonPackaged"):
            for name in _subkeys(hive, path):
                if name == "NonPackaged":
                    continue
                use = use_of(sense, name, _values(hive, rf"{path}\{name}"))
                if use is not None:
                    yield use

    def _subkeys(hive: int, path: str) -> list[str]:
        try:
            with winreg.OpenKey(hive, path) as key:
                return [winreg.EnumKey(key, i) for i in range(winreg.QueryInfoKey(key)[0])]
        except OSError:
            return []

    def _values(hive: int, path: str) -> dict[str, object]:
        try:
            with winreg.OpenKey(hive, path) as key:
                return {
                    winreg.EnumValue(key, i)[0]: winreg.EnumValue(key, i)[1]
                    for i in range(winreg.QueryInfoKey(key)[1])
                }
        except OSError:
            return {}
