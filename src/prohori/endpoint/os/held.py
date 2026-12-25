# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Holding the folders on the way to a file while it is moved with administrator rights (Windows).

A program of the user can replace a folder of its own by a junction to a system folder between the
check and the move. So each folder on the way is opened without following links and without letting
others rename or delete it, is checked by its handle, and stays open until the file has arrived.
An empty folder can still be turned into a junction where it stands; that is why the file's real
place is looked at afterwards, and a file that went elsewhere is taken away again.
"""

import contextlib
import os
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from prohori.endpoint.os.base import NotPermittedError, PathError

LIST_FOLDER = 0x1
SHARE_READ_AND_WRITE = 0x3
OPEN_EXISTING = 3
BACKUP_SEMANTICS_NO_FOLLOWING = 0x02200000
REPARSE_POINT = 0x400


@contextlib.contextmanager
def folders(path: str) -> Iterator[str]:
    """The real path of ``path``'s folder, with every folder on the way held open."""
    if sys.platform != "win32":
        yield str(Path(path).parent.resolve())
        return
    else:  # the type checker skips one branch on each platform
        import pywintypes
        import win32api
        import win32file

        # Not resolve(), which follows the links this looks for.
        folder = Path(os.path.abspath(path)).parent  # noqa: PTH100
        handles: list[Any] = []
        current = Path(folder.anchor)
        try:
            for part in ("", *folder.parts[1:]):
                current = current / part
                try:
                    handle: Any = win32file.CreateFile(
                        str(current),
                        LIST_FOLDER,
                        SHARE_READ_AND_WRITE if part else 0x7,  # the drive itself stays anyway
                        None,
                        OPEN_EXISTING,
                        BACKUP_SEMANTICS_NO_FOLLOWING,
                        None,
                    )
                except pywintypes.error as error:
                    msg = f"{current} cannot be held while the file is moved ({error.strerror})"
                    raise PathError(msg) from None
                handles.append(handle)
                if win32file.GetFileInformationByHandle(handle)[0] & REPARSE_POINT:
                    msg = f"{current} on the way to {path} is a link"
                    raise NotPermittedError(msg)
            real = str(win32file.GetFinalPathNameByHandle(handles[-1], 0))
            yield real.removeprefix("\\\\?\\")
        finally:
            for handle in handles:
                win32api.CloseHandle(handle)


def verify(path: str, folder: str) -> None:
    """Take the file away again when it did not arrive in ``folder``."""
    from prohori.endpoint.os.local import handle_path

    fd = os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0))
    try:
        real = handle_path(fd, path)
    finally:
        os.close(fd)
    if os.path.normcase(Path(real).parent) != os.path.normcase(folder):
        Path(real).unlink()
        msg = f"{path} led to {real}; the file was taken away from there again"
        raise NotPermittedError(msg)
