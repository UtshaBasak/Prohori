# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Asks Windows what each drive letter is (:mod:`prohori.endpoint.drives`). A drive is opened
without any right to its content, which needs no administrator."""

import ctypes
import ctypes.wintypes
import string
import sys

assert sys.platform == "win32"  # noqa: S101 - mypy and imports: this module is Windows only

from prohori.endpoint.drives import DriveKind, kind_of  # noqa: E402

_QUERY_PROPERTY = 0x002D1400
_OPEN_EXISTING = 3
_SHARE_ALL = 7
_INVALID = ctypes.wintypes.HANDLE(-1).value
#: Where the number of the bus stands in Windows' answer.
_BUS_AT = 28

_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
_kernel32.GetDriveTypeW.argtypes = [ctypes.wintypes.LPCWSTR]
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
_kernel32.CloseHandle.argtypes = [ctypes.wintypes.HANDLE]


def _bus(letter: str) -> int | None:
    handle = _kernel32.CreateFileW(
        f"\\\\.\\{letter}:", 0, _SHARE_ALL, None, _OPEN_EXISTING, 0, None
    )
    if handle in (None, _INVALID):
        return None
    try:
        question = (ctypes.c_uint32 * 3)(0, 0, 0)
        answer = ctypes.create_string_buffer(1024)
        size = ctypes.wintypes.DWORD()
        done = _kernel32.DeviceIoControl(
            handle, _QUERY_PROPERTY, question, 12, answer, 1024, ctypes.byref(size), None
        )
        if not done or size.value < _BUS_AT + 4:
            return None
        return int.from_bytes(answer.raw[_BUS_AT : _BUS_AT + 4], "little")
    finally:
        _kernel32.CloseHandle(handle)


def read() -> dict[str, DriveKind]:
    used = _kernel32.GetLogicalDrives()
    found: dict[str, DriveKind] = {}
    for index, letter in enumerate(string.ascii_uppercase):
        if used >> index & 1:
            kind = kind_of(_kernel32.GetDriveTypeW(f"{letter}:\\"), _bus(letter))
            if kind is not None:
                found[letter] = kind
    return found
