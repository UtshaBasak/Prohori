# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The AI setup checkup's Windows parts: a file's access list and environment values saved in the
registry (step 51a), and the fix that takes away other users' right to change a file (step 89b).
Imported only on Windows."""

import sys

assert sys.platform == "win32"  # noqa: S101 - mypy and imports: this module is Windows only

import contextlib
import winreg
from collections.abc import Iterator
from typing import Any

import pywintypes
import win32security

from prohori.endpoint.agents.exposure import (
    ACCESS_ALLOWED,
    ACCESS_DENIED,
    OTHERS,
    PC_ENVIRONMENT,
    USER_ENVIRONMENT,
    WRITE_BITS,
    Ace,
)


def aces(path: str) -> list[Ace] | None:
    """The allow and deny entries of ``path``'s access list; ``None`` for no list at all."""
    descriptor = win32security.GetFileSecurity(path, win32security.DACL_SECURITY_INFORMATION)
    dacl = descriptor.GetSecurityDescriptorDacl()
    if dacl is None:  # a missing access list (pywin32's stubs say there always is one)
        return None  # type: ignore[unreachable]
    found = []
    for index in range(dacl.GetAceCount()):
        header, mask, sid = dacl.GetAce(index)[:3]
        kind, flags = header
        if kind not in (ACCESS_ALLOWED, ACCESS_DENIED):
            continue  # object and callback entries: not used on plain files
        found.append(Ace(kind, flags, mask & 0xFFFFFFFF, win32security.ConvertSidToStringSid(sid)))
    return found


class AccessLists:
    """Changes the access lists of the user's own files (:class:`.fixes.Access`)."""

    _PROTECTED = 0x1000
    _REVISION = 1

    def read(self, path: str) -> str:
        with _as_os_error():
            found = win32security.GetNamedSecurityInfo(
                path, win32security.SE_FILE_OBJECT, win32security.DACL_SECURITY_INFORMATION
            )
            return str(
                win32security.ConvertSecurityDescriptorToStringSecurityDescriptor(
                    found, self._REVISION, win32security.DACL_SECURITY_INFORMATION
                )
            )

    def restrict(self, path: str) -> None:
        """The entries stay as they are, but those of other people lose what changes the file. What
        came from the folder is written down for the file, so the folder no longer decides."""
        with _as_os_error():
            fresh = win32security.ACL()
            for ace in aces(path) or []:
                if ace.flags & 0x8:  # only for what is made inside a folder
                    continue
                mask = ace.mask
                if ace.kind == ACCESS_ALLOWED and ace.sid in OTHERS:
                    mask &= ~(WRITE_BITS | _MORE_WRITE)
                if not mask:
                    continue
                add = fresh.AddAccessAllowedAceEx
                if ace.kind == ACCESS_DENIED:
                    add = fresh.AddAccessDeniedAceEx
                # Large masks are signed numbers for pywin32.
                signed = mask - (1 << 32) if mask >> 31 else mask
                add(_ACL_REVISION, 0, signed, win32security.ConvertStringSidToSid(ace.sid))
            self._set(path, fresh, protected=True)

    def put_back(self, path: str, saved: str) -> None:
        with _as_os_error():
            old = win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(
                saved, self._REVISION
            )
            control = old.GetSecurityDescriptorControl()[0]
            self._set(path, old.GetSecurityDescriptorDacl(), bool(control & self._PROTECTED))

    def _set(self, path: str, acl: Any, protected: bool) -> None:  # noqa: ANN401
        how = win32security.DACL_SECURITY_INFORMATION | (
            win32security.PROTECTED_DACL_SECURITY_INFORMATION
            if protected
            else win32security.UNPROTECTED_DACL_SECURITY_INFORMATION
        )
        win32security.SetNamedSecurityInfo(
            path, win32security.SE_FILE_OBJECT, how, None, None, acl, None
        )


#: To change a file's marks and names; not among what is reported, but not needed to read it.
_MORE_WRITE = 0x10 | 0x100
_ACL_REVISION = 2


@contextlib.contextmanager
def _as_os_error() -> Iterator[None]:
    try:
        yield
    except pywintypes.error as error:
        raise OSError(error.winerror, error.strerror) from None


_ENVIRONMENTS = (
    (USER_ENVIRONMENT, winreg.HKEY_CURRENT_USER, "Environment"),
    (
        PC_ENVIRONMENT,
        winreg.HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
    ),
)


def saved_env(name: str) -> list[tuple[str, str]]:
    """``name`` as saved for this user and for the PC."""
    found = []
    for label, hive, key in _ENVIRONMENTS:
        try:
            with winreg.OpenKey(hive, key) as handle:
                value, _kind = winreg.QueryValueEx(handle, name)
        except OSError:
            continue
        if isinstance(value, str):
            found.append((label, value))
    return found
