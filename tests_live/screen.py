# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Finds and closes Prohori's message windows on the machine the live tests run on."""

import contextlib
import ctypes
import os
import sys
import time

assert sys.platform == "win32"  # mypy: Windows only

import pywintypes
import win32api
import win32con
import win32gui
import win32ts


def _own_session() -> int:
    number = ctypes.c_ulong()
    ctypes.WinDLL("kernel32").ProcessIdToSessionId(os.getpid(), ctypes.byref(number))
    return number.value


def sessions() -> str:
    """Who is signed in, for the log of a run."""
    here = _own_session()
    found = []
    for session in win32ts.WTSEnumerateSessions(win32ts.WTS_CURRENT_SERVER_HANDLE, 1, 0):
        try:
            user = win32ts.WTSQuerySessionInformation(
                win32ts.WTS_CURRENT_SERVER_HANDLE, int(session["SessionId"]), win32ts.WTSUserName
            )
        except pywintypes.error:
            user = "?"
        found.append(f"{session['SessionId']} state {session['State']} user {user!r}")
    return f"this process is in session {here}; {'; '.join(found)}; user {win32api.GetUserName()}"


def windows(title: str = "Prohori") -> list[int]:
    found: list[int] = []

    def look(window: int, _extra: object) -> bool:
        if win32gui.GetWindowText(window) == title and win32gui.IsWindowVisible(window):
            found.append(window)
        return True

    win32gui.EnumWindows(look, None)
    return found


def text_of(window: int) -> str:
    parts: list[str] = []

    def look(child: int, _extra: object) -> bool:
        # GetWindowText stops at 512 characters; a window with several messages has more.
        room = ctypes.create_unicode_buffer(8192)
        ctypes.WinDLL("user32").SendMessageW(child, win32con.WM_GETTEXT, len(room), room)
        parts.append(room.value)
        return True

    win32gui.EnumChildWindows(window, look, None)
    return "\n".join(parts)


def close(window: int) -> None:
    """Close this one window; the next one may open at once."""
    with contextlib.suppress(pywintypes.error):  # its time was up meanwhile
        win32gui.PostMessage(window, win32con.WM_CLOSE, 0, 0)


def close_all(title: str = "Prohori") -> int:
    closed = 0
    deadline = time.monotonic() + 10
    while (open_now := windows(title)) and time.monotonic() < deadline:
        for window in open_now:
            win32gui.PostMessage(window, win32con.WM_CLOSE, 0, 0)
            closed += 1
        time.sleep(0.3)
    return closed
