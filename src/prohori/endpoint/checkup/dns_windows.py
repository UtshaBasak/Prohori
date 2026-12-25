# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The DNS servers of a network adapter, read and set through Windows' own interface (step 86c).

``GetInterfaceDnsSettings`` and ``SetInterfaceDnsSettings`` of iphlpapi.dll know, for each server,
whether Windows asks it encrypted and at which address. Where Windows keeps that in the registry is
not documented and has moved between builds, so the registry is left alone.
"""

import ctypes
import ctypes.wintypes
import sys
import uuid
from typing import Any

assert sys.platform == "win32"  # noqa: S101 - mypy and imports: this module is Windows only

_VERSION = 3
_IPV6, _NAMESERVER, _DOH = 0x0001, 0x0002, 0x1000
_IS_DOH = 1
#: Encrypted at the address Windows knows for the server, or at one that was entered.
ENCRYPTED = 0x1 | 0x2


class _Doh(ctypes.Structure):
    _fields_ = (("Template", ctypes.wintypes.LPWSTR), ("Flags", ctypes.c_ulonglong))


class _Property(ctypes.Structure):
    _fields_ = (
        ("Version", ctypes.wintypes.ULONG),
        ("ServerIndex", ctypes.wintypes.ULONG),
        ("Type", ctypes.c_int),
        ("Doh", ctypes.POINTER(_Doh)),
    )


class _Settings(ctypes.Structure):
    """``DNS_INTERFACE_SETTINGS3``."""

    _fields_ = (
        ("Version", ctypes.wintypes.ULONG),
        ("Flags", ctypes.c_ulonglong),
        ("Domain", ctypes.wintypes.LPWSTR),
        ("NameServer", ctypes.wintypes.LPWSTR),
        ("SearchList", ctypes.wintypes.LPWSTR),
        ("RegistrationEnabled", ctypes.wintypes.ULONG),
        ("RegisterAdapterName", ctypes.wintypes.ULONG),
        ("EnableLLMNR", ctypes.wintypes.ULONG),
        ("QueryAdapterName", ctypes.wintypes.ULONG),
        ("ProfileNameServer", ctypes.wintypes.LPWSTR),
        ("DisableUnconstrainedQueries", ctypes.wintypes.ULONG),
        ("SupplementalSearchList", ctypes.wintypes.LPWSTR),
        ("cServerProperties", ctypes.wintypes.ULONG),
        ("ServerProperties", ctypes.POINTER(_Property)),
        ("cProfileServerProperties", ctypes.wintypes.ULONG),
        ("ProfileServerProperties", ctypes.POINTER(_Property)),
    )


class _Guid(ctypes.Structure):
    _fields_ = (("bytes", ctypes.c_ubyte * 16),)


_api = ctypes.WinDLL("iphlpapi.dll")
for _name in ("GetInterfaceDnsSettings", "SetInterfaceDnsSettings"):
    _function = getattr(_api, _name)
    _function.argtypes = (_Guid, ctypes.POINTER(_Settings))
    _function.restype = ctypes.wintypes.DWORD
_api.FreeInterfaceDnsSettings.argtypes = (ctypes.POINTER(_Settings),)
_api.FreeInterfaceDnsSettings.restype = None


def _guid(text: str) -> _Guid:
    return _Guid.from_buffer_copy(uuid.UUID(text).bytes_le)


def encrypted(guid: str) -> int:
    """How many servers of the adapter are asked encrypted, those set for one network included."""
    count = 0
    for family in (0, _IPV6):
        settings = _Settings(Version=_VERSION, Flags=family)
        if _api.GetInterfaceDnsSettings(_guid(guid), ctypes.byref(settings)):
            continue
        try:
            for number, rows in (
                (settings.cServerProperties, settings.ServerProperties),
                (settings.cProfileServerProperties, settings.ProfileServerProperties),
            ):
                for row in (rows[n] for n in range(number)):
                    if row.Type == _IS_DOH and row.Doh and row.Doh.contents.Flags & ENCRYPTED:
                        count += 1
        finally:
            _api.FreeInterfaceDnsSettings(ctypes.byref(settings))
    return count


def read(guid: str, *, v6: bool) -> dict[str, Any] | None:
    """The servers set by hand for one family, and how each is asked. ``None`` when the adapter
    does not have that family. Servers that the network gave are not named.

    Raises:
        OSError: when Windows refuses.
    """
    settings = _Settings(Version=_VERSION, Flags=_IPV6 if v6 else 0)
    error = _api.GetInterfaceDnsSettings(_guid(guid), ctypes.byref(settings))
    if error in (2, 1168):  # there is no such interface
        return None
    if error:
        raise ctypes.WinError(error)
    try:
        servers = str(settings.NameServer or "").replace(" ", ",").split(",")
        servers = [s for s in servers if s]
        doh = {}
        for number in range(settings.cServerProperties):
            row = settings.ServerProperties[number]
            if row.Type == _IS_DOH and row.Doh and row.ServerIndex < len(servers):
                how = row.Doh.contents
                doh[servers[row.ServerIndex]] = {
                    "flags": int(how.Flags),
                    "template": str(how.Template or ""),
                }
        return {"servers": servers, "doh": doh}
    finally:
        _api.FreeInterfaceDnsSettings(ctypes.byref(settings))


def write(guid: str, wanted: dict[str, Any], *, v6: bool) -> None:
    """Sets the servers of one family; none means those that the network gives.

    Raises:
        OSError: when Windows refuses.
    """
    servers = list(wanted["servers"])
    known = [(n, wanted["doh"][s]) for n, s in enumerate(servers) if s in wanted["doh"]]
    how = [_Doh(row["template"] or None, row["flags"]) for _, row in known]
    rows = (_Property * max(len(known), 1))()
    for place, ((number, _), doh) in enumerate(zip(known, how, strict=True)):
        rows[place] = _Property(1, number, _IS_DOH, ctypes.pointer(doh))
    settings = _Settings(
        Version=_VERSION,
        Flags=_NAMESERVER | _DOH | (_IPV6 if v6 else 0),
        NameServer=",".join(servers),
        cServerProperties=len(known),
        ServerProperties=rows if known else None,
    )
    error = _api.SetInterfaceDnsSettings(_guid(guid), ctypes.byref(settings))
    if error:
        raise ctypes.WinError(error)
