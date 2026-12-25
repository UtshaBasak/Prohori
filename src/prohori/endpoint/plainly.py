# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Opening a file that lies where a user's programs may write (ADR-0189).

The service has more rights than those programs. So a file is opened first and looked at then, by
its handle: a named pipe or a device cannot hold the service up, a link leads it nowhere, and what
was swapped between the look and the opening is noticed.
"""

import os
import stat
from collections.abc import Iterator

#: Links of the system itself are followed (``/home`` is one on some Linux systems), up to these.
MAX_LINKS = 20
_BLOCK = 1 << 20


class NotPlainError(OSError):
    """The path leads to something else than a plain file, or by a link of somebody's."""


def open_plain(path: str) -> int:
    """A descriptor of the plain file ``path``, for reading."""
    fd = _open_posix(path) if os.name == "posix" else _open_windows(path)
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise NotPlainError(0, f"{path} is not a plain file")
    return fd


def _open_posix(path: str) -> int:
    if not path.startswith("/") or ".." in path.split("/"):
        raise NotPlainError(0, f"{path} is not a full path")
    base = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    as_folder = base | getattr(os, "O_DIRECTORY", 0)
    waiting = [part for part in path.split("/") if part and part != "."]
    if not waiting:
        raise NotPlainError(0, f"{path} names no file")
    links, fd = 0, os.open("/", as_folder)
    try:
        while len(waiting) > 1:
            part = waiting.pop(0)
            info = os.stat(part, dir_fd=fd, follow_symlinks=False)
            if stat.S_ISLNK(info.st_mode):
                links += 1
                if info.st_uid != 0 or links > MAX_LINKS:
                    raise NotPlainError(0, f"{part} on the way to {path} is somebody's link")
                target = os.readlink(part, dir_fd=fd)
                if ".." in target.split("/"):
                    raise NotPlainError(0, f"{part} on the way to {path} leads upwards")
                if target.startswith("/"):
                    os.close(fd)
                    fd = os.open("/", as_folder)
                waiting = [p for p in target.split("/") if p and p != "."] + waiting
                continue
            inner = os.open(part, as_folder, dir_fd=fd)
            os.close(fd)
            fd = inner
        return os.open(waiting[0], base | getattr(os, "O_NONBLOCK", 0), dir_fd=fd)
    finally:
        os.close(fd)


def _open_windows(path: str) -> int:
    from prohori.endpoint.os.local import handle_path

    fd = os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOINHERIT", 0))
    try:
        real, meant = handle_path(fd, path), long_path(path)
        if os.path.normcase(real) != os.path.normcase(meant):
            raise NotPlainError(0, f"{path} leads to {real}")
    except BaseException:
        os.close(fd)
        raise
    return fd


def long_path(path: str) -> str:
    """``path`` with its long names (``RUNNER~1``), without following links."""
    full = os.path.abspath(path)  # noqa: PTH100 - resolve() would follow links
    try:
        import win32api
    except ImportError:
        return full
    try:
        return str(win32api.GetLongPathName(full))
    except Exception:  # pywintypes.error: a part of it is gone
        return full


def read_plain(path: str, limit: int) -> bytes:
    """What is in the plain file ``path``; an error when it holds more than ``limit`` bytes."""
    data = b"".join(blocks(path, limit))
    return data


def blocks(path: str, limit: int) -> Iterator[bytes]:
    """The content in pieces, never more than ``limit`` bytes, however the file grows."""
    fd = open_plain(path)
    try:
        left = limit
        while block := os.read(fd, min(_BLOCK, left + 1)):
            left -= len(block)
            if left < 0:
                raise NotPlainError(0, f"{path} holds more than {limit} bytes")
            yield block
    finally:
        os.close(fd)
