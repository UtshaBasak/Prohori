# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Reads the change journal of an NTFS drive (:mod:`prohori.endpoint.journal`). Needs the rights
of an administrator or of the service. Only reads: the journal is neither made nor changed."""

import ctypes
import ctypes.wintypes
import struct
import sys

assert sys.platform == "win32"  # noqa: S101 - mypy and imports: this module is Windows only

from prohori.endpoint.journal import NEW_NAME, OLD_NAME, Pairs, Rename, records  # noqa: E402

_QUERY = 0x000900F4
_READ = 0x000900BB
_BUFFER = 256 * 1024
#: Reads in one look; a burst longer than this is read on at the next.
_ROUNDS = 40
_GENERIC_READ = 0x80000000
_SHARE_ALL = 7
_OPEN_EXISTING = 3
_FOLDERS_TOO = 0x02000000
_INVALID = ctypes.wintypes.HANDLE(-1).value

_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
_kernel32.CreateFileW.restype = ctypes.wintypes.HANDLE
_kernel32.CreateFileW.argtypes = [
    ctypes.wintypes.LPCWSTR,
    ctypes.wintypes.DWORD,
    ctypes.wintypes.DWORD,
    ctypes.c_void_p,
    ctypes.wintypes.DWORD,
    ctypes.wintypes.DWORD,
    ctypes.wintypes.HANDLE,
]
_kernel32.DeviceIoControl.argtypes = [
    ctypes.wintypes.HANDLE,
    ctypes.wintypes.DWORD,
    ctypes.c_void_p,
    ctypes.wintypes.DWORD,
    ctypes.c_void_p,
    ctypes.wintypes.DWORD,
    ctypes.POINTER(ctypes.wintypes.DWORD),
    ctypes.c_void_p,
]
_kernel32.OpenFileById.restype = ctypes.wintypes.HANDLE
_kernel32.OpenFileById.argtypes = [
    ctypes.wintypes.HANDLE,
    ctypes.c_void_p,
    ctypes.wintypes.DWORD,
    ctypes.wintypes.DWORD,
    ctypes.c_void_p,
    ctypes.wintypes.DWORD,
]
_kernel32.GetFinalPathNameByHandleW.argtypes = [
    ctypes.wintypes.HANDLE,
    ctypes.wintypes.LPWSTR,
    ctypes.wintypes.DWORD,
    ctypes.wintypes.DWORD,
]
_kernel32.CloseHandle.argtypes = [ctypes.wintypes.HANDLE]


class DriveJournal:
    def __init__(self, drive: str) -> None:
        self._name = f"\\\\.\\{drive}:"
        self._handle: int | None = None
        self._id = 0
        self._next: int | None = None
        self._pairs = Pairs()

    def _ask(self, code: int, question: bytes, room: int) -> bytes:
        answer = ctypes.create_string_buffer(room)
        size = ctypes.wintypes.DWORD()
        done = _kernel32.DeviceIoControl(
            self._handle, code, question, len(question), answer, room, ctypes.byref(size), None
        )
        if not done:
            raise ctypes.WinError(ctypes.get_last_error())
        return answer.raw[: size.value]

    def _open(self) -> None:
        if self._handle is None:
            handle = _kernel32.CreateFileW(
                self._name, _GENERIC_READ, _SHARE_ALL, None, _OPEN_EXISTING, 0, None
            )
            if handle in (None, _INVALID):
                raise ctypes.WinError(ctypes.get_last_error())
            self._handle = handle
        if self._next is None:  # begin with what happens from now on
            about = struct.unpack_from("<Qqq", self._ask(_QUERY, b"", 80))
            self._id, self._next = about[0], about[2]

    def renames(self) -> list[Rename]:
        found: list[Rename] = []
        self._open()
        for _ in range(_ROUNDS):
            start = self._next or 0
            question = struct.pack("<qIIQQQ", start, OLD_NAME | NEW_NAME, 0, 0, 0, self._id)
            try:
                answer = self._ask(_READ, question, _BUFFER)
            except OSError:
                self._next = None  # deleted, made anew or overwritten: begin again next time
                raise
            if len(answer) < 8:
                break
            (self._next,) = struct.unpack_from("<q", answer)
            if len(answer) == 8:  # nothing more
                break
            found += self._pairs.add(records(answer[8:]))
        return found

    def path_of(self, folder: int) -> str:
        which = struct.pack("<IIQ8x", 24, 0, folder)
        handle = _kernel32.OpenFileById(self._handle, which, 0, _SHARE_ALL, None, _FOLDERS_TOO)
        if handle in (None, _INVALID):
            return ""
        try:
            text = ctypes.create_unicode_buffer(4096)
            length = _kernel32.GetFinalPathNameByHandleW(handle, text, len(text), 0)
            return text.value.removeprefix("\\\\?\\") if 0 < length < len(text) else ""
        finally:
            _kernel32.CloseHandle(handle)
