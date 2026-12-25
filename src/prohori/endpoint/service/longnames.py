# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Programs under their full path (step 86a).

Windows keeps a second, short name for many folders (``RUNNER~1``, ``PROGRA~1``), and a program
that was started by it is reported by it. Programs on some drives are even reported by the name of
the device (``HarddiskVolume5``). The firewall refuses such paths, and lists of paths, such as the
one of what is never touched, do not know them. So the path is written out before any rule sees it.
"""

import re
import string
import sys
from collections.abc import Callable, Iterable
from typing import Any

from prohori.endpoint.pathstyle import SHORT_NAME
from prohori.schema import Event

_DEVICE = re.compile(r"(\\Device\\HarddiskVolume\d{1,4})\\", re.IGNORECASE)


def long_path(path: str) -> str:
    """``path`` with every folder's full name; as it is when Windows does not know it."""
    if sys.platform != "win32":
        return path
    else:
        import ctypes

        room = ctypes.create_unicode_buffer(32_768)
        found = ctypes.windll.kernel32.GetLongPathNameW(path, room, len(room))
        return room.value if 0 < found < len(room) else path


def _devices() -> dict[str, str]:
    """The letter of each drive, by the name of its device in lower case."""
    if sys.platform != "win32":
        return {}
    else:
        import ctypes

        found, room = {}, ctypes.create_unicode_buffer(1024)
        for letter in string.ascii_uppercase:
            if ctypes.windll.kernel32.QueryDosDeviceW(f"{letter}:", room, len(room)):
                found[room.value.casefold()] = f"{letter}:"
        return found


class Drives:
    """Paths by the name of a device, written with the letter of the drive."""

    def __init__(self, ask: Callable[[], dict[str, str]] = _devices) -> None:
        self._ask = ask
        self._known: dict[str, str] = {}

    def __call__(self, path: str) -> str:
        device = _DEVICE.match(path)
        if device is None:
            return path
        name = device[1].casefold()
        if name not in self._known:  # a stick has come, or it has no letter
            self._known = self._ask()
        return self._known.get(name, device[1]) + path[device.end(1) :]


_letter = Drives()


def full_names(
    events: Iterable[Event],
    look: Callable[[str], str] = long_path,
    letter: Callable[[str], str] = _letter,
) -> list[Event]:
    """The events with the full path of the program each one names and the one that started it."""

    def full(path: str | None) -> str | None:
        if not path:
            return path
        long = letter(path)
        return look(long) if SHORT_NAME.match(long) else long

    out = []
    for event in events:
        process = event.process
        if process is not None:
            changed: dict[str, Any] = {}
            if (path := full(process.executable)) != process.executable:
                changed["executable"] = path
            parent = process.parent
            if parent is not None and (path := full(parent.executable)) != parent.executable:
                changed["parent"] = parent.model_copy(update={"executable": path})
            if changed:
                event = event.model_copy(update={"process": process.model_copy(update=changed)})
        out.append(event)
    return out
