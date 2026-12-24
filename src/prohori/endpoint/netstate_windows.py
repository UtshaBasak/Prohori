# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Reads :class:`.netstate.NetState` on Windows, through ``iphlpapi``, ``wlanapi`` and the registry:
no program is started and nothing is sent, so it can be done every few seconds."""

import contextlib
import ctypes.wintypes
import socket
import struct
import sys
import winreg

from prohori.endpoint.netstate import PROTECTION, NetState, Wifi, authority_name

assert sys.platform == "win32"  # noqa: S101 - mypy and imports: this module is Windows only

wintypes = ctypes.wintypes

_ROOTS = r"SOFTWARE\Microsoft\SystemCertificates\{store}\Certificates"
_MAX_TABLE = 4 * 1024 * 1024
#: ``wlan_intf_opcode_current_connection``
_CURRENT = 7
#: The property of a stored certificate that holds the certificate itself.
_CERTIFICATE = 32


class _NetRow(ctypes.Structure):
    _fields_ = (
        ("index", wintypes.DWORD),
        ("length", wintypes.DWORD),
        ("hardware", ctypes.c_ubyte * 8),
        ("address", wintypes.DWORD),
        ("kind", wintypes.DWORD),
    )


class _Route(ctypes.Structure):
    _fields_ = tuple((f"f{n}", wintypes.DWORD) for n in range(14))


class _Guid(ctypes.Structure):
    _fields_ = (("data", ctypes.c_ubyte * 16),)


class _Interface(ctypes.Structure):
    _fields_ = (
        ("guid", _Guid),
        ("description", ctypes.c_wchar * 256),
        ("state", wintypes.DWORD),
    )


class _Connection(ctypes.Structure):
    """``WLAN_CONNECTION_ATTRIBUTES``."""

    _fields_ = (
        ("state", wintypes.DWORD),
        ("mode", wintypes.DWORD),
        ("profile", ctypes.c_wchar * 256),
        ("name_length", wintypes.ULONG),
        ("name", ctypes.c_ubyte * 32),
        ("bss_type", wintypes.DWORD),
        ("bssid", ctypes.c_ubyte * 6),
        ("phy_type", wintypes.DWORD),
        ("phy_index", wintypes.ULONG),
        ("quality", wintypes.ULONG),
        ("rx", wintypes.ULONG),
        ("tx", wintypes.ULONG),
        ("secured", wintypes.BOOL),
        ("one_x", wintypes.BOOL),
        ("auth", wintypes.DWORD),
        ("cipher", wintypes.DWORD),
    )


def _address(number: int) -> str:
    return socket.inet_ntoa(struct.pack("<L", number))


def _router() -> str | None:
    route = _Route()
    # The way to the internet: where a packet to 0.0.0.0 would go. Nothing is sent.
    if ctypes.windll.iphlpapi.GetBestRoute(0, 0, ctypes.byref(route)) != 0:
        return None
    hop = int(route.f3)
    return _address(hop) if hop else None


def _neighbours() -> dict[str, str]:
    """Address -> hardware address, from Windows' table."""
    size = wintypes.ULONG(0)
    call = ctypes.windll.iphlpapi.GetIpNetTable
    call(None, ctypes.byref(size), False)
    if not 0 < size.value <= _MAX_TABLE:
        return {}
    buffer = ctypes.create_string_buffer(size.value + 4096)
    size.value += 4096
    if call(buffer, ctypes.byref(size), False) != 0:
        return {}
    count = struct.unpack_from("<L", buffer.raw)[0]
    rows = (_NetRow * count).from_buffer_copy(buffer.raw, 4)
    return {
        _address(row.address): ":".join(f"{b:02x}" for b in row.hardware[:6])
        for row in rows
        if row.length == 6 and row.kind != 2 and any(row.hardware[:6])
    }


def _wifi() -> Wifi | None:
    try:
        api = ctypes.WinDLL("wlanapi")
    except OSError:
        return None  # a Windows without Wi-Fi
    handle, version = wintypes.HANDLE(), wintypes.DWORD()
    if api.WlanOpenHandle(2, None, ctypes.byref(version), ctypes.byref(handle)) != 0:
        return None
    try:
        listed = ctypes.c_void_p()
        if api.WlanEnumInterfaces(handle, None, ctypes.byref(listed)) != 0 or not listed.value:
            return None
        try:
            count = ctypes.cast(listed, ctypes.POINTER(wintypes.DWORD))[0]
            cards = (_Interface * min(count, 16)).from_address(listed.value + 8)
            for card in cards:
                found = _connection(api, handle, card.guid)
                if found is not None:
                    return found
        finally:
            api.WlanFreeMemory(listed)
    finally:
        api.WlanCloseHandle(handle, None)
    return None


def _connection(api: ctypes.WinDLL, handle: wintypes.HANDLE, guid: _Guid) -> Wifi | None:
    size, data = wintypes.DWORD(), ctypes.c_void_p()
    code = api.WlanQueryInterface(
        handle,
        ctypes.byref(guid),
        _CURRENT,
        None,
        ctypes.byref(size),
        ctypes.byref(data),
        None,
    )
    if code != 0 or not data.value:
        return None
    try:
        if size.value < ctypes.sizeof(_Connection):
            return None
        found = _Connection.from_address(data.value)
        name = bytes(found.name[: min(found.name_length, 32)]).decode("utf-8", "replace")
        rank = PROTECTION.get(found.auth, (3, ""))[0]
        return Wifi(name, rank) if name else None
    finally:
        api.WlanFreeMemory(data)


def _authorities(sid: str | None) -> dict[str, str]:
    """The authorities somebody added: the PC's own list and the user's. Those that Windows brings
    along are in another list (``AuthRoot``) that changes by itself."""
    user = (winreg.HKEY_USERS, f"{sid}\\") if sid else (winreg.HKEY_CURRENT_USER, "")
    found: dict[str, str] = {}
    for (hive, before), store in (((winreg.HKEY_LOCAL_MACHINE, ""), "ROOT"), (user, "Root")):
        path = before + _ROOTS.format(store=store)
        with contextlib.suppress(FileNotFoundError), winreg.OpenKey(hive, path) as key:
            for index in range(winreg.QueryInfoKey(key)[0]):
                name = winreg.EnumKey(key, index)
                with contextlib.suppress(OSError), winreg.OpenKey(key, name) as entry:
                    blob = winreg.QueryValueEx(entry, "Blob")[0]
                    found[name.upper()] = authority_name(_certificate(blob))
    return found


def _certificate(blob: object) -> bytes:
    """The certificate in a stored entry: a row of (kind, 1, length, content)."""
    if not isinstance(blob, bytes):
        return b""
    at = 0
    while at + 12 <= len(blob):
        kind, _one, length = struct.unpack_from("<LLL", blob, at)
        if kind == _CERTIFICATE:
            return blob[at + 12 : at + 12 + length]
        at += 12 + length
    return b""


def read(sid: str | None) -> NetState:
    state = NetState(wifi=_wifi())
    state.router = _router()
    if state.router is not None:
        table = _neighbours()
        state.router_hardware = table.get(state.router)
        if state.router_hardware:
            same = [a for a, h in table.items() if h == state.router_hardware and a != state.router]
            state.shared_with = tuple(sorted(same)[:5])
    with contextlib.suppress(OSError):
        state.authorities = _authorities(sid)
    return state
