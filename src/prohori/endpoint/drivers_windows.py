# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Reads the drivers on Windows: the registry names them, ``wintrust`` tells who vouches for each.

Checking them all takes some seconds once; after that only files whose size or times changed are
checked again, as long as the service runs."""

import contextlib
import ctypes.wintypes
import sys
import winreg
from pathlib import Path

import win32api

from prohori.endpoint.drivers import MAX_DRIVERS, Driver, driver_path
from prohori.endpoint.os.provenance import Signature, check_signature, sha256_of

assert sys.platform == "win32"  # noqa: S101 - mypy and imports: this module is Windows only

wintypes = ctypes.wintypes
_SERVICES = r"SYSTEM\CurrentControlSet\Services"
#: Service types: drivers of devices, of file systems, and their recognisers.
_DRIVERS = 0x1 | 0x2 | 0x8
_READ = winreg.KEY_READ | winreg.KEY_WOW64_64KEY
_INVALID = wintypes.HANDLE(-1).value
_GENERIC_READ, _SHARE_ALL, _OPEN_EXISTING = 0x80000000, 7, 3
#: ``CryptQueryObject``: a file; signed itself, or with a signature in it.
_IS_FILE, _SIGNED, _BINARY = 1, (1 << 8) | (1 << 10), 2
_SIGNER_CERTIFICATE = 7
_FIND_SUBJECT = 0x000B0000
_ENCODING = 0x00010001
_DISPLAY_NAME = 4


class _CatalogInfo(ctypes.Structure):
    _fields_ = (("size", wintypes.DWORD), ("file", ctypes.c_wchar * 260))


class _Libraries:
    """The calls that are used, with their types."""

    def __init__(self) -> None:
        void, handle, dword = ctypes.c_void_p, wintypes.HANDLE, wintypes.DWORD
        self.kernel = ctypes.WinDLL("kernel32")
        self.trust = ctypes.WinDLL("wintrust")
        self.crypt = ctypes.WinDLL("crypt32")
        self.kernel.CreateFileW.restype = handle
        self.kernel.CreateFileW.argtypes = [
            wintypes.LPCWSTR, dword, dword, void, dword, dword, handle,
        ]  # fmt: skip
        self.kernel.CloseHandle.argtypes = [handle]
        trust = self.trust
        trust.CryptCATAdminAcquireContext2.argtypes = [
            ctypes.POINTER(handle), void, wintypes.LPCWSTR, void, dword,
        ]  # fmt: skip
        trust.CryptCATAdminReleaseContext.argtypes = [handle, dword]
        trust.CryptCATAdminCalcHashFromFileHandle2.argtypes = [
            handle, handle, ctypes.POINTER(dword), void, dword,
        ]  # fmt: skip
        trust.CryptCATAdminEnumCatalogFromHash.argtypes = [handle, void, dword, dword, void]
        trust.CryptCATAdminEnumCatalogFromHash.restype = handle
        trust.CryptCATAdminReleaseCatalogContext.argtypes = [handle, handle, dword]
        trust.CryptCATCatalogInfoFromContext.argtypes = [
            handle, ctypes.POINTER(_CatalogInfo), dword,
        ]  # fmt: skip
        crypt = self.crypt
        crypt.CryptQueryObject.argtypes = [
            dword, void, dword, dword, dword, void, void, void,
            ctypes.POINTER(handle), ctypes.POINTER(handle), void,
        ]  # fmt: skip
        crypt.CryptMsgGetParam.argtypes = [handle, dword, dword, void, ctypes.POINTER(dword)]
        crypt.CertFindCertificateInStore.argtypes = [handle, dword, dword, dword, void, void]
        crypt.CertFindCertificateInStore.restype = void
        crypt.CertGetNameStringW.argtypes = [void, dword, dword, void, wintypes.LPWSTR, dword]
        crypt.CertFreeCertificateContext.argtypes = [void]
        crypt.CertCloseStore.argtypes = [handle, dword]
        crypt.CryptMsgClose.argtypes = [handle]


def signer_name(path: str, libraries: _Libraries | None = None) -> str:
    """The name in the first signature of a file or catalogue. Whether it holds is not asked."""
    crypt = (libraries or _Libraries()).crypt
    store, message = wintypes.HANDLE(), wintypes.HANDLE()
    if not crypt.CryptQueryObject(
        _IS_FILE,
        ctypes.c_wchar_p(path),
        _SIGNED,
        _BINARY,
        0,
        None,
        None,
        None,
        ctypes.byref(store),
        ctypes.byref(message),
        None,
    ):
        return ""
    try:
        size = wintypes.DWORD()
        if not crypt.CryptMsgGetParam(message, _SIGNER_CERTIFICATE, 0, None, ctypes.byref(size)):
            return ""
        info = ctypes.create_string_buffer(size.value)
        if not crypt.CryptMsgGetParam(message, _SIGNER_CERTIFICATE, 0, info, ctypes.byref(size)):
            return ""
        found = crypt.CertFindCertificateInStore(store, _ENCODING, 0, _FIND_SUBJECT, info, None)
        if not found:
            return ""
        try:
            name = ctypes.create_unicode_buffer(200)
            crypt.CertGetNameStringW(found, _DISPLAY_NAME, 0, None, name, len(name))
            return "".join(c if c.isprintable() else "?" for c in name.value)
        finally:
            crypt.CertFreeCertificateContext(found)
    finally:
        crypt.CryptMsgClose(message)
        crypt.CertCloseStore(store, 0)


class DriverReader:
    """Remembers what it checked, by the file's size and times."""

    def __init__(self) -> None:
        self._known: dict[str, tuple[tuple[int, int, int], str, str]] = {}
        self._catalogues: dict[str, str] = {}
        self._libraries = _Libraries()

    def read(self) -> list[Driver]:
        windows = win32api.GetWindowsDirectory()
        found = []
        for name, image in _registered():
            path = driver_path(name, image, windows)
            checked = self._check(path)
            if checked is not None:
                found.append(Driver(name, path, *checked))
        return found

    def _check(self, path: str) -> tuple[str, str] | None:
        """(signer, hash if nobody vouches for it); ``None`` when that cannot be told."""
        try:
            seen = Path(path).stat()
        except (OSError, ValueError):
            return None  # Windows has entries for drivers that are not there
        state = (seen.st_size, seen.st_mtime_ns, seen.st_ctime_ns)
        known = self._known.get(path)
        if known is not None and known[0] == state:
            return known[1:]
        signature = check_signature(path)
        signer = signer_name(path, self._libraries) if signature is Signature.VALID else ""
        if not signer:
            catalogued = self._catalogue_signer(path)
            if catalogued is None or (not catalogued and signature is Signature.UNKNOWN):
                return None
            signer = catalogued or ("unnamed" if signature is Signature.VALID else "")
        digest = ""
        if not signer:
            try:
                digest = sha256_of(path)
            except OSError:
                return None
        self._known[path] = (state, signer, digest)
        return signer, digest

    def _catalogue_signer(self, path: str) -> str | None:
        """Who signed the catalogue that lists this file; ``""`` for none, ``None`` if the file
        cannot be read."""
        kernel, trust = self._libraries.kernel, self._libraries.trust
        file = kernel.CreateFileW(path, _GENERIC_READ, _SHARE_ALL, None, _OPEN_EXISTING, 0, None)
        if file in {None, _INVALID}:
            return None
        try:
            for kind in ("SHA256", "SHA1"):
                admin = wintypes.HANDLE()
                if not trust.CryptCATAdminAcquireContext2(ctypes.byref(admin), None, kind, None, 0):
                    return None
                try:
                    signer = self._listed(admin, file)
                finally:
                    trust.CryptCATAdminReleaseContext(admin, 0)
                if signer:
                    return signer
        finally:
            kernel.CloseHandle(file)
        return ""

    def _listed(self, admin: wintypes.HANDLE, file: int) -> str:
        trust = self._libraries.trust
        size = wintypes.DWORD(64)
        digest = ctypes.create_string_buffer(64)
        if not trust.CryptCATAdminCalcHashFromFileHandle2(
            admin, file, ctypes.byref(size), digest, 0
        ):
            return ""
        entry = trust.CryptCATAdminEnumCatalogFromHash(admin, digest, size.value, 0, None)
        if not entry:
            return ""
        info = _CatalogInfo(ctypes.sizeof(_CatalogInfo))
        told = trust.CryptCATCatalogInfoFromContext(entry, ctypes.byref(info), 0)
        trust.CryptCATAdminReleaseCatalogContext(admin, entry, 0)
        if not told:
            return ""
        catalogue = str(info.file)
        if catalogue not in self._catalogues:
            valid = check_signature(catalogue) is Signature.VALID
            name = signer_name(catalogue, self._libraries) or "unnamed"
            self._catalogues[catalogue] = name if valid else ""
        return self._catalogues[catalogue]


def _registered() -> list[tuple[str, str]]:
    """(name, path as written) of every driver Windows knows."""
    found: list[tuple[str, str]] = []
    root = winreg.HKEY_LOCAL_MACHINE
    with winreg.OpenKey(root, _SERVICES, 0, _READ) as key:
        names = [winreg.EnumKey(key, i) for i in range(winreg.QueryInfoKey(key)[0])]
        for name in names:
            with contextlib.suppress(OSError), winreg.OpenKey(key, name, 0, _READ) as entry:
                kind = winreg.QueryValueEx(entry, "Type")[0]
                if not isinstance(kind, int) or not kind & _DRIVERS:
                    continue
                image: object = ""
                with contextlib.suppress(FileNotFoundError):
                    image = winreg.QueryValueEx(entry, "ImagePath")[0]
                if isinstance(image, str) and len(found) < MAX_DRIVERS:
                    found.append((name, image))
    return found


_reader: DriverReader | None = None


def read() -> list[Driver]:
    global _reader
    if _reader is None:
        _reader = DriverReader()
    return _reader.read()
