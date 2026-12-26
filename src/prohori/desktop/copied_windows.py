# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The clipboard of Windows, for :mod:`.copied`, and a window that tells about an exchange."""

import contextlib
import ctypes
import ctypes.wintypes
import sys
import threading
from pathlib import PureWindowsPath

from prohori.desktop.copied import MAX_LENGTH, Copied, Swap

assert sys.platform == "win32"  # noqa: S101 - mypy and imports: this module is Windows only

_TEXT = 13  # CF_UNICODETEXT
_WARNING, _FOREGROUND, _TOPMOST = 0x30, 0x10000, 0x40000
_LIMITED = 0x1000  # PROCESS_QUERY_LIMITED_INFORMATION
#: Password managers mark what they copy with this; such a text is never read.
_PRIVATE = "ExcludeClipboardContentFromMonitorProcessing"

_user = ctypes.WinDLL("user32", use_last_error=True)
_kernel = ctypes.WinDLL("kernel32", use_last_error=True)
_user.GetClipboardData.restype = ctypes.c_void_p
_user.GetClipboardData.argtypes = [ctypes.c_uint]
_user.GetClipboardOwner.restype = ctypes.wintypes.HWND
_user.OpenClipboard.argtypes = [ctypes.wintypes.HWND]
_user.GetWindowThreadProcessId.argtypes = [ctypes.wintypes.HWND, ctypes.wintypes.LPDWORD]
_kernel.GlobalLock.restype = ctypes.c_void_p
_kernel.GlobalLock.argtypes = _kernel.GlobalUnlock.argtypes = [ctypes.c_void_p]
_kernel.GlobalSize.restype = ctypes.c_size_t
_kernel.GlobalSize.argtypes = [ctypes.c_void_p]
_kernel.OpenProcess.restype = ctypes.wintypes.HANDLE
_kernel.CloseHandle.argtypes = [ctypes.wintypes.HANDLE]


class WindowsClipboard:
    def __init__(self) -> None:
        self._private = _user.RegisterClipboardFormatW(_PRIVATE)

    def number(self) -> int:
        return int(_user.GetClipboardSequenceNumber())

    def read(self) -> Copied | None:
        if _user.IsClipboardFormatAvailable(self._private):
            return None
        if not _user.IsClipboardFormatAvailable(_TEXT):
            return None
        owner = _owner()
        if not _user.OpenClipboard(None):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            handle = _user.GetClipboardData(_TEXT)
            place = _kernel.GlobalLock(handle) if handle else None
            if not place:
                return None
            try:
                room = _kernel.GlobalSize(handle) // 2
                # No more than an address can have: a long text is none of our business.
                text = ctypes.wstring_at(place, min(room, MAX_LENGTH + 2)).partition("\0")[0]
            finally:
                _kernel.GlobalUnlock(handle)
        finally:
            _user.CloseClipboard()
        return Copied(text, owner)


def _owner() -> str:
    """The program whose window filled the clipboard, if it can be told."""
    window = _user.GetClipboardOwner()
    if not window:
        return ""
    number = ctypes.wintypes.DWORD()
    _user.GetWindowThreadProcessId(window, ctypes.byref(number))
    process = _kernel.OpenProcess(_LIMITED, False, number.value)
    if not process:
        return ""
    try:
        name = ctypes.create_unicode_buffer(1024)
        length = ctypes.wintypes.DWORD(len(name))
        good = _kernel.QueryFullProcessImageNameW(process, 0, name, ctypes.byref(length))
        return PureWindowsPath(name.value).name if good else ""
    finally:
        _kernel.CloseHandle(process)


def tell(swap: Swap) -> None:
    """A window over all others. It waits in a thread of its own."""
    who = f" by {swap.program}" if swap.program else ""
    text = (
        f"Do not paste it. The {swap.kind} address you copied was exchanged{who} a moment later."
        f"\n\nYou copied: {swap.before}\nNow there is: {swap.after}\n\n"
        "A harmful program may do this so that your money goes to somebody else. Type the address "
        "by hand, or pay from another device, and open Help in Prohori."
    )
    flags = _WARNING | _FOREGROUND | _TOPMOST
    with contextlib.suppress(RuntimeError):  # the app is ending
        threading.Thread(
            target=_user.MessageBoxW, args=(None, text, "Prohori", flags), daemon=True
        ).start()
