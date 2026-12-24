# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Reads :class:`.devices.DeviceState` on Windows, through ``cfgmgr32``, the registry and
``wtsapi32``: fast enough to be asked every second."""

import contextlib
import ctypes.wintypes
import struct
import sys
import winreg

from prohori.endpoint.devices import DeviceState, Plugged, kind_of, model_of, shown_name

assert sys.platform == "win32"  # noqa: S101 - mypy and imports: this module is Windows only

wintypes = ctypes.wintypes
_ENUM = r"SYSTEM\CurrentControlSet\Enum"
_READ = winreg.KEY_READ | winreg.KEY_WOW64_64KEY
#: ``CM_GETIDLIST_FILTER_PRESENT``: only what is there now.
_PRESENT = 0x100
_MAX_LIST = 4 * 1024 * 1024
_NO_SESSION = 0xFFFFFFFF
#: ``WTSSessionInfoEx``
_SESSION_INFO = 25
#: What was read of a device; its entry does not change while the device has the same id.
_seen: dict[str, Plugged | None] = {}


def _present() -> list[str]:
    api = ctypes.WinDLL("cfgmgr32")
    size = wintypes.ULONG()
    if api.CM_Get_Device_ID_List_SizeW(ctypes.byref(size), None, _PRESENT) != 0:
        msg = "Windows does not tell which devices there are"
        raise OSError(msg)
    length = min(size.value + 4096, _MAX_LIST)  # one may be plugged in meanwhile
    buffer = ctypes.create_unicode_buffer(length)
    if api.CM_Get_Device_ID_ListW(None, buffer, length, _PRESENT) != 0:
        msg = "Windows does not tell which devices there are"
        raise OSError(msg)
    return [text for text in ctypes.wstring_at(buffer, length).split("\0") if text]


def _text(key: winreg.HKEYType, name: str) -> str:
    with contextlib.suppress(OSError):
        value = winreg.QueryValueEx(key, name)[0]
        return value if isinstance(value, str) else ""
    return ""


def _describe(device_id: str) -> Plugged | None:
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, f"{_ENUM}\\{device_id}", 0, _READ) as key:
        kind = kind_of(device_id, _text(key, "ClassGUID"))
        if kind is None:
            return None
        name = _text(key, "FriendlyName") or _text(key, "DeviceDesc")
        return Plugged(kind, model_of(device_id), shown_name(name))


def screen_locked() -> bool | None:
    """Whether the session at the PC's own screen is locked."""
    session = ctypes.windll.kernel32.WTSGetActiveConsoleSessionId() & 0xFFFFFFFF
    if session == _NO_SESSION:
        return None
    api = ctypes.WinDLL("wtsapi32")
    api.WTSFreeMemory.argtypes = [ctypes.c_void_p]
    data, size = ctypes.c_void_p(), wintypes.DWORD()
    if not api.WTSQuerySessionInformationW(
        None, session, _SESSION_INFO, ctypes.byref(data), ctypes.byref(size)
    ):
        return None
    try:
        if not data.value or size.value < 20:
            return None
        level, flags = struct.unpack("<L12xl", ctypes.string_at(data.value, 20))
        return {0: True, 1: False}.get(flags) if level == 1 else None
    finally:
        api.WTSFreeMemory(data)


def read() -> DeviceState:
    present = _present()
    for gone in _seen.keys() - set(present):
        del _seen[gone]
    for device_id in present:
        if device_id not in _seen:
            try:
                _seen[device_id] = _describe(device_id)
            except OSError:
                continue  # its entry is not written yet; the next look finds it
    found = dict.fromkeys(plugged for plugged in _seen.values() if plugged is not None)
    return DeviceState(tuple(found), screen_locked())
