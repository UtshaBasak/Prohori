# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Whether somebody sits at the other end (step 93)."""

import sys
from typing import Any


def asks_somebody(stream: Any = None) -> bool:  # noqa: ANN401 - a stream, or a stand-in
    """Whether ``stream`` (what is typed, unless told otherwise) is a real terminal. Windows calls
    its empty device a terminal as well: a command started without any input would then wait for
    keys that never come."""
    stream = sys.stdin if stream is None else stream
    if stream is None or not stream.isatty():
        return False
    return _has_console(stream) if sys.platform == "win32" else True


def _has_console(stream: Any) -> bool:  # noqa: ANN401
    if sys.platform != "win32":
        return True
    else:
        import ctypes
        import ctypes.wintypes
        import msvcrt

        try:
            handle = msvcrt.get_osfhandle(stream.fileno())
        except (OSError, ValueError, AttributeError):
            return True  # a stand-in without a file; its own word counts
        mode = ctypes.wintypes.DWORD()
        get = ctypes.windll.kernel32.GetConsoleMode
        get.argtypes = [ctypes.wintypes.HANDLE, ctypes.POINTER(ctypes.wintypes.DWORD)]
        return bool(get(handle, ctypes.byref(mode)))
