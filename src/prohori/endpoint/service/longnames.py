# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Programs under their full path (step 86a).

Windows keeps a second, short name for many folders (``RUNNER~1``, ``PROGRA~1``), and a program
that was started by it is reported by it. The firewall refuses such a path, and lists of paths, such
as the one of what is never touched, do not know it. So the path is written out before any rule
sees it.
"""

import re
import sys
from collections.abc import Callable, Iterable

from prohori.schema import Event

#: On a drive of this PC only: looking up a path on another computer would sign in to it.
_SHORT = re.compile(r"[A-Za-z]:\\.*~\d")


def long_path(path: str) -> str:
    """``path`` with every folder's full name; as it is when Windows does not know it."""
    if sys.platform != "win32":
        return path
    else:
        import ctypes

        room = ctypes.create_unicode_buffer(32_768)
        found = ctypes.windll.kernel32.GetLongPathNameW(path, room, len(room))
        return room.value if 0 < found < len(room) else path


def full_names(events: Iterable[Event], look: Callable[[str], str] = long_path) -> list[Event]:
    """The events with the full path of the program each one names."""
    out = []
    for event in events:
        process = event.process
        path = process.executable if process is not None else None
        if process is not None and path and _SHORT.match(path):
            long = look(path)
            if long != path:
                known = process.model_copy(update={"executable": long})
                event = event.model_copy(update={"process": known})
        out.append(event)
    return out
