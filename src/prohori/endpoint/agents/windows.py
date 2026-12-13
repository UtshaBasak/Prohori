# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The AI setup checkup's Windows readings (step 51a): a file's access list and environment
values saved in the registry. Read-only; imported only on Windows."""

import sys

assert sys.platform == "win32"  # noqa: S101 - mypy and imports: this module is Windows only

import winreg

import win32security

from prohori.endpoint.agents.exposure import (
    ACCESS_ALLOWED,
    ACCESS_DENIED,
    PC_ENVIRONMENT,
    USER_ENVIRONMENT,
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
