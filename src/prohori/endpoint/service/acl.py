# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Apply the installed folders' access lists (Windows only; run as SYSTEM or an administrator).

Any user may create folders in ``C:\\ProgramData``, so ``C:\\ProgramData\\Prohori`` may already
exist when Prohori is installed, made by someone else, with their own access list, a junction
pointing somewhere they can write, or a planted file. So each folder is not trusted, it is
taken over:

- the owner becomes Administrators (with the take-ownership and restore privileges, which also
  work on a folder whose access list shuts SYSTEM out);
- the folder gets its protected access list from :mod:`~prohori.endpoint.service.layout`;
- everything inside it is reset to inherit only that list, owner Administrators;
- what an ordinary user made inside it (owned by anyone but SYSTEM or Administrators) is
  deleted, not adopted: a planted policy or audit key must never be used;
- a junction or symbolic link is removed rather than followed, and a file with more than one
  hard link is deleted, so nothing outside the folder is ever changed or written through.
"""

import contextlib
import os
import stat
import sys
from pathlib import Path
from typing import Any

assert sys.platform == "win32"  # noqa: S101 - mypy and imports: this module is Windows only

import ntsecuritycon
import win32api
import win32security

from prohori.endpoint.service.layout import Layout

_PRIVILEGES = (
    ntsecuritycon.SE_TAKE_OWNERSHIP_NAME,
    ntsecuritycon.SE_RESTORE_NAME,
    ntsecuritycon.SE_BACKUP_NAME,
)
_SET = win32security.OWNER_SECURITY_INFORMATION | win32security.DACL_SECURITY_INFORMATION


def enable_privileges() -> None:
    """Turn on the privileges that let an administrator take over a folder it cannot open."""
    token = win32security.OpenProcessToken(
        win32api.GetCurrentProcess(),
        win32security.TOKEN_ADJUST_PRIVILEGES | win32security.TOKEN_QUERY,
    )
    wanted = [
        (
            win32security.LookupPrivilegeValue(None, name),  # type: ignore[arg-type]  # local
            win32security.SE_PRIVILEGE_ENABLED,
        )
        for name in _PRIVILEGES
    ]
    win32security.AdjustTokenPrivileges(token, False, wanted)  # type: ignore[arg-type]


def own_as_administrators() -> bool:
    """Let Administrators own what this process creates from now on; whether that worked.

    Windows does so for an administrator's programs by itself, but a program started from Git
    Bash or Cygwin creates files that belong to the user, and :func:`reset_children` deletes
    those: the installer once removed its own fresh copy that way. Without administrator rights
    nothing changes.
    """
    token = win32security.OpenProcessToken(
        win32api.GetCurrentProcess(),
        win32security.TOKEN_ADJUST_DEFAULT | win32security.TOKEN_QUERY,
    )
    try:
        win32security.SetTokenInformation(token, win32security.TokenOwner, _administrators())
    except win32security.error:
        return False
    return True


def is_link(path: Path) -> bool:
    """A junction, symbolic link or other reparse point (never followed)."""
    try:
        attributes = os.lstat(path).st_file_attributes
    except FileNotFoundError:
        return False
    return bool(attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def _remove_link(path: Path) -> None:
    # rmdir removes a directory junction or link itself, never what it points to.
    if os.lstat(path).st_file_attributes & stat.FILE_ATTRIBUTE_DIRECTORY:
        path.rmdir()
    else:
        path.unlink()


def _administrators() -> Any:  # noqa: ANN401 - a PySID
    return win32security.ConvertStringSidToSid("S-1-5-32-544")


def apply(path: Path, sddl: str) -> None:
    """Give ``path`` the owner and protected access list in ``sddl``."""
    descriptor = win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(
        sddl, win32security.SDDL_REVISION_1
    )
    win32security.SetNamedSecurityInfo(
        str(path),
        win32security.SE_FILE_OBJECT,
        _SET | win32security.PROTECTED_DACL_SECURITY_INFORMATION,
        descriptor.GetSecurityDescriptorOwner(),
        None,
        descriptor.GetSecurityDescriptorDacl(),
        None,
    )


def _inherit_only(path: Path) -> None:
    """Owner Administrators, no access entries of its own: only what the parent passes down."""
    win32security.SetNamedSecurityInfo(
        str(path),
        win32security.SE_FILE_OBJECT,
        _SET | win32security.UNPROTECTED_DACL_SECURITY_INFORMATION,
        _administrators(),
        None,
        win32security.ACL(),
        None,
    )


_TRUSTED_OWNERS = frozenset({"S-1-5-18", "S-1-5-32-544"})  # SYSTEM, Administrators


def trusted_owner(path: Path) -> bool:
    """Whether SYSTEM or Administrators own ``path``: an ordinary user cannot make either the
    owner, so anything else was put there by someone who is not an administrator."""
    try:
        descriptor = win32security.GetNamedSecurityInfo(
            str(path), win32security.SE_FILE_OBJECT, win32security.OWNER_SECURITY_INFORMATION
        )
    except win32security.error:
        return False
    owner = descriptor.GetSecurityDescriptorOwner()
    return str(win32security.ConvertSidToStringSid(owner)) in _TRUSTED_OWNERS


def delete_tree(path: Path) -> None:
    """Delete ``path`` and what is inside it, removing links instead of following them."""
    if is_link(path):
        _remove_link(path)
        return
    if not path.is_dir() and os.lstat(path).st_nlink > 1:
        path.unlink()  # taking it over would change the rights of its other name too
        return
    _inherit_only(path)  # take it over first, in case its access list shuts SYSTEM out
    if not path.is_dir():
        path.unlink()
        return
    with os.scandir(path) as entries:
        children = [Path(entry.path) for entry in entries]
    for child in children:
        delete_tree(child)
    path.rmdir()


def reset_children(root: Path, *, skip: frozenset[str] = frozenset()) -> None:
    """Reset everything under ``root`` to inherit from it, owner Administrators.

    What was not made by SYSTEM or an administrator (a planted policy, a planted key) is
    deleted, not adopted; links and hard-linked files are removed. ``skip`` names direct
    children (lower case) that are secured on their own.
    """
    pending = [root]
    while pending:
        folder = pending.pop()
        with os.scandir(folder) as entries:
            children = [Path(entry.path) for entry in entries]
        for child in children:
            if folder == root and child.name.casefold() in skip:
                continue
            if is_link(child):
                _remove_link(child)
            elif not trusted_owner(child):
                delete_tree(child)
            elif child.is_dir():
                _inherit_only(child)
                pending.append(child)
            elif os.lstat(child).st_nlink > 1:
                child.unlink()  # changing its access list would change the other name's too
            else:
                _inherit_only(child)


def _real_folder(path: Path, *, adopt: bool) -> None:
    """``path`` as a real folder. Unless ``adopt``, a folder someone else made is replaced."""
    if is_link(path):
        _remove_link(path)
    elif path.exists() and (not path.is_dir() or not (adopt or trusted_owner(path))):
        delete_tree(path)
    path.mkdir(parents=True, exist_ok=True)


def secure_folder(path: Path, sddl: str) -> None:
    """Make ``path`` a real folder with the access list ``sddl`` over everything inside it."""
    _real_folder(path, adopt=False)
    apply(path, sddl)
    reset_children(path)


def secure_data(layout: Layout) -> None:
    """Take over the data folder and its subfolders (called at every service start).

    The root's own list is set first, then each subfolder is secured on its own, then the rest
    of the root is reset. The private folders are never reset to the root's list, not even for
    a moment, so the audit key is never readable by users.
    """
    with contextlib.suppress(win32security.error):
        enable_privileges()
    (root, root_sddl), *subfolders = layout.folders()
    _real_folder(root, adopt=True)  # taken over; its contents are checked one by one
    apply(root, root_sddl)
    for folder, sddl in subfolders:
        secure_folder(folder, sddl)
    reset_children(root, skip=frozenset(folder.name.casefold() for folder, _ in subfolders))
