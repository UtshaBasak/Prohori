# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Paths as text, in Windows' style or in the style of Linux and macOS.

An alert, a policy or a journal can come from another PC, so the path itself tells its style, not
the system Prohori runs on: a path that starts with ``/`` is a POSIX path. Letter case counts there
and a backslash is an ordinary letter; in Windows' style neither is so.
"""

import ntpath
import posixpath
import re

#: A path with a short name (``RUNNER~1``) in it, on a drive of this PC only: looking up a path on
#: another computer would sign in to it.
SHORT_NAME = re.compile(r"[A-Za-z]:\\.*~\d")
_PREFIXES = ("\\\\?\\", "\\??\\", "\\\\.\\")


def is_posix(path: str) -> bool:
    return path.lstrip().startswith("/")


def separator(path: str) -> str:
    return "/" if is_posix(path) else "\\"


def path_key(path: str) -> str:
    """The form paths are compared in. Windows: lower case, backslashes, no prefix. POSIX: without
    ``.``, ``..`` and double slashes. Neither ends with a separator."""
    text = path.strip()
    if is_posix(text):
        return "/" + posixpath.normpath(text).strip("/")
    text = text.replace("/", "\\").casefold()
    for prefix in _PREFIXES:
        text = text.removeprefix(prefix)
    return text.rstrip("\\")


def join(folder: str, *names: str) -> str:
    return separator(folder).join((folder.rstrip(separator(folder)), *names))


def basename(path: str) -> str:
    return posixpath.basename(path) if is_posix(path) else ntpath.basename(path)


def dirname(path: str) -> str:
    return posixpath.dirname(path) if is_posix(path) else ntpath.dirname(path)


def root(path: str) -> str:
    """The drive (or share) a path lies on, or ``/``."""
    return "/" if is_posix(path) else ntpath.splitdrive(path)[0] + "\\"


def is_under(key: str, folder: str) -> bool:
    """Whether a path is ``folder`` or inside it (both as :func:`path_key` gives them)."""
    return key == folder or key.startswith(folder.rstrip(separator(folder)) + separator(folder))
