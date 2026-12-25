# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The programs in Windows' own list of installed ones (step 88a). Read-only.

Programs from the Microsoft Store are not in it; Windows keeps those up to date by itself.
"""

import contextlib
import functools
import re
import sys
from pathlib import Path
from typing import Any

from prohori.endpoint.holes import Installed

#: Set by the tests: no unit test may read this PC (R8).
READ_BLOCKED = False


def read() -> list[Installed]:
    if READ_BLOCKED:
        msg = "tests must not read this PC; pass made-up programs"
        raise AssertionError(msg)
    if sys.platform != "win32":
        return []
    else:  # the type checker skips one branch on each platform
        import winreg

        place = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
        found: list[Installed] = []
        for root, view in (
            (winreg.HKEY_LOCAL_MACHINE, winreg.KEY_WOW64_64KEY),
            (winreg.HKEY_LOCAL_MACHINE, winreg.KEY_WOW64_32KEY),
            (winreg.HKEY_CURRENT_USER, 0),
        ):
            with (
                contextlib.suppress(FileNotFoundError),
                winreg.OpenKey(root, place, 0, winreg.KEY_READ | view) as key,
            ):
                names = [winreg.EnumKey(key, n) for n in range(winreg.QueryInfoKey(key)[0])]
                for name in names:
                    with contextlib.suppress(OSError), winreg.OpenKey(key, name) as entry:
                        program = _program(entry)
                        if program is not None:
                            found.append(program)
        return list(dict.fromkeys(found))


def _program(entry: object) -> Installed | None:
    if sys.platform != "win32":
        return None
    else:
        import winreg

        def value(name: str) -> str:
            try:
                return str(winreg.QueryValueEx(entry, name)[0]).strip()  # type: ignore[arg-type]
            except OSError:
                return ""

        name = value("DisplayName")
        if not name or value("SystemComponent") == "1" or value("ParentKeyName"):
            return None
        version = value("DisplayVersion") or _file_version(value("DisplayIcon"))
        return Installed(name[:200], version[:60], value("Publisher")[:100])


def _file_version(icon: str) -> str:
    """The version of the program a list entry takes its picture from (WinRAR gives no other)."""
    if sys.platform != "win32":
        return ""
    else:
        path = re.sub(r",-?\d+$", "", icon.strip('"')).strip('"')
        if not path.lower().endswith(".exe"):
            return ""
        try:
            import pywintypes
            import win32api
        except ImportError:  # without the endpoint extra
            return ""
        try:
            info = win32api.GetFileVersionInfo(path, "\\")
        except pywintypes.error:
            return ""
        high, low = info["FileVersionMS"], info["FileVersionLS"]
        return f"{high >> 16}.{high & 0xFFFF}.{low >> 16}.{low & 0xFFFF}"


#: Only a file on a drive of this PC: a look at another computer's would sign in there.
_ON_A_DRIVE = re.compile(r"^[A-Za-z]:\\")
_NAMES = ("ProductName", "OriginalFilename", "InternalName", "FileDescription")


def made_as(path: str) -> tuple[str, ...]:
    """The names its maker wrote into a program. They stay when somebody renames the file."""
    if not _ON_A_DRIVE.match(path):
        return ()
    try:
        facts = Path(path).stat()
    except OSError:
        return ()
    return _names_in(path, facts.st_mtime_ns, facts.st_size)


@functools.lru_cache(maxsize=1024)
def _names_in(path: str, _changed: int, _size: int) -> tuple[str, ...]:
    if sys.platform != "win32":
        return ()
    else:
        try:
            import pywintypes
            import win32api
        except ImportError:  # without the endpoint extra
            return ()
        found: list[str] = []
        with contextlib.suppress(pywintypes.error):
            tables: Any = win32api.GetFileVersionInfo(path, "\\VarFileInfo\\Translation")
            for language, page in tables:
                for name in _NAMES:
                    place = f"\\StringFileInfo\\{language:04X}{page:04X}\\{name}"
                    with contextlib.suppress(pywintypes.error):
                        text: Any = win32api.GetFileVersionInfo(path, place)
                        found.append(str(text or "").strip())
        return tuple(dict.fromkeys(name[:200] for name in found if name))
