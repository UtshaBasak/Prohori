# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""A window on the installing user's screen, opened by the service (step 80a).

A service has no screen. ``WTSSendMessage`` asks Windows itself to open a message window in a
user's session, so no program of Prohori runs there and nothing of the user's is touched. Only the
session of the user who installed Prohori gets one, and only while they are at the screen: what
happened on this PC is not for whoever is signed in just then.
"""

import ctypes
import ctypes.wintypes
import sys
import time

assert sys.platform == "win32"  # noqa: S101 - mypy and imports: this module is Windows only

import pywintypes
import win32security
import win32ts

from prohori.endpoint.service.messages import Show, Shown, Telling

wintypes = ctypes.wintypes
MB_ICONWARNING = 0x30
MB_SETFOREGROUND = 0x10000
MB_TOPMOST = 0x40000
STYLE = MB_ICONWARNING | MB_SETFOREGROUND | MB_TOPMOST  # one button: OK
IDTIMEOUT = 32000
#: This PC's own sessions.
HERE = win32ts.WTS_CURRENT_SERVER_HANDLE


def sessions_of(sid: str) -> list[int]:
    """The sessions in which the user ``sid`` is at the screen."""
    try:
        name, domain, _kind = win32security.LookupAccountSid(
            None, win32security.ConvertStringSidToSid(sid)
        )
    except pywintypes.error:
        return []
    found = []
    for session in win32ts.WTSEnumerateSessions(HERE, 1, 0):
        if session["State"] != win32ts.WTSActive:
            continue
        number = int(session["SessionId"])
        try:
            who = win32ts.WTSQuerySessionInformation(HERE, number, win32ts.WTSUserName)
            where = win32ts.WTSQuerySessionInformation(HERE, number, win32ts.WTSDomainName)
        except pywintypes.error:
            continue
        if (who.casefold(), where.casefold()) == (name.casefold(), domain.casefold()):
            found.append(number)
    return found


def send(session: int, title: str, text: str, seconds: int) -> Shown:
    """Open the window and wait until it is closed or ``seconds`` have passed."""
    library = ctypes.WinDLL("wtsapi32", use_last_error=True)
    call = library.WTSSendMessageW
    call.argtypes = (
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        wintypes.BOOL,
    )
    call.restype = wintypes.BOOL
    answer = wintypes.DWORD()

    def size(value: str) -> int:
        return len(value.encode("utf-16-le"))

    began = time.monotonic()
    # ctypes gives other threads the interpreter while Windows waits for the user.
    sent = call(None, session, title, size(title), text, size(text), STYLE, seconds, answer, True)
    if not sent:
        return Shown.FAILED
    # With OK as the only button Windows answers "OK" when the time is up, so the clock decides
    # (measured on GitHub's Windows, 2026-12-25).
    in_time = time.monotonic() - began < seconds - 0.1
    return Shown.READ if in_time and answer.value != IDTIMEOUT else Shown.UNREAD


def for_user(sid: str | None) -> Show:
    """Shows messages to the user ``sid`` alone."""

    def show(telling: Telling) -> Shown:
        sessions = sessions_of(sid) if sid is not None else []
        if not sessions:
            return Shown.NOBODY
        return send(sessions[0], telling.title, telling.text, telling.seconds)

    return show
