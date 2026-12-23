# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Reads the places :mod:`.places` judges, on Windows. Read-only, and without administrator rights
where Windows allows it. Scheduled tasks come from ``schtasks.exe /query /xml``, whose XML is the
same in every language of Windows."""

import contextlib
import os
import re
import subprocess
import sys
import winreg
from collections.abc import Callable, Iterator
from pathlib import Path
from xml.sax.saxutils import unescape

assert sys.platform == "win32"  # noqa: S101 - mypy and imports: this module is Windows only

import win32api

from prohori.endpoint.lookback.places import Autostart, Place, Places

#: Set by the tests' autouse fixture: no test may read this PC (R8).
READ_BLOCKED = False
_RUN = r"SOFTWARE\Microsoft\Windows\CurrentVersion"
_RUN_KEYS = tuple(
    (hive, rf"{root}\{name}")
    for hive in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE)
    for root in (_RUN, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion")
    for name in ("Run", "RunOnce")
)
_SERVICES = r"SYSTEM\CurrentControlSet\Services"
_TERMINAL = r"SYSTEM\CurrentControlSet\Control\Terminal Server"
_EXCLUSIONS = r"SOFTWARE\Microsoft\Windows Defender\Exclusions"
_NEEDS_ADMIN = "needs administrator rights"
#: Service types: programs (own and shared process), not drivers.
_PROGRAMS = 0x30
_DISABLED = 4
_READ = winreg.KEY_READ | winreg.KEY_WOW64_64KEY
MAX_HOSTS = 16 * 1024 * 1024


def read() -> Places:
    """Everything :func:`.places.judge` looks at."""
    if READ_BLOCKED:
        msg = "tests must not read this PC; pass made-up Places"
        raise AssertionError(msg)
    places = Places()
    readers: tuple[tuple[str, Callable[[], Iterator[Autostart]]], ...] = (
        ("Run keys", _run_keys),
        ("Startup folders", _startup),
        ("Scheduled tasks", _tasks),
        ("Services", _services),
    )
    for name, reader in readers:
        try:
            places.autostarts += list(reader())
        except (OSError, subprocess.SubprocessError, ValueError) as error:
            places.not_read[name] = _why(error)
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, _TERMINAL, 0, _READ) as key:
            places.remote_desktop = winreg.QueryValueEx(key, "fDenyTSConnections")[0] == 0
    except FileNotFoundError:
        places.remote_desktop = False
    except OSError as error:
        places.not_read["Remote Desktop"] = _why(error)
    try:
        with (_system32() / "drivers" / "etc" / "hosts").open("rb") as file:
            places.hosts = file.read(MAX_HOSTS).decode("utf-8", errors="replace")
    except FileNotFoundError:
        places.hosts = ""
    except OSError as error:
        places.not_read["Hosts file"] = _why(error)
    try:
        places.exclusions = [
            name
            for kind in ("Paths", "Processes", "Extensions")
            for name, _data in _values(winreg.HKEY_LOCAL_MACHINE, rf"{_EXCLUSIONS}\{kind}")
        ]
    except OSError as error:
        places.not_read["Defender's exclusions"] = _why(error)
    return places


def _why(error: Exception) -> str:
    return _NEEDS_ADMIN if isinstance(error, PermissionError) else "could not be read"


def _system32() -> Path:
    return Path(win32api.GetSystemDirectory())


def _values(hive: int, path: str) -> list[tuple[str, object]]:
    """A key's values; none when there is no such key."""
    try:
        with winreg.OpenKey(hive, path, 0, _READ) as key:
            return [winreg.EnumValue(key, i)[:2] for i in range(winreg.QueryInfoKey(key)[1])]
    except FileNotFoundError:
        return []


def _run_keys() -> Iterator[Autostart]:
    for hive, path in _RUN_KEYS:
        for name, data in _values(hive, path):
            if isinstance(data, str) and data.strip():
                yield Autostart(Place.RUN_KEY, name, os.path.expandvars(data))


def _startup() -> Iterator[Autostart]:
    folders = [
        Path(root) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"
        for name in ("APPDATA", "PROGRAMDATA")
        if (root := os.environ.get(name))
    ]
    for folder in folders:
        if not folder.is_dir():
            continue
        for file in sorted(folder.iterdir()):
            # What a shortcut starts is not read; a program or script put here directly is.
            if file.is_file() and file.suffix.lower() not in {".ini", ".lnk", ".url"}:
                yield Autostart(Place.STARTUP, file.name, f'"{file}"')


_EXEC = re.compile(r"<Exec>(.*?)</Exec>", re.DOTALL)


def _tasks() -> Iterator[Autostart]:
    done = subprocess.run(  # noqa: S603 - Windows' own tool from System32, fixed arguments
        [str(_system32() / "schtasks.exe"), "/query", "/xml", "ONE"],
        capture_output=True,
        timeout=120,
        check=False,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    if done.returncode != 0:
        msg = "schtasks failed"
        raise OSError(msg)
    text = done.stdout.decode("oem", errors="replace")
    yield from tasks_in(text)


def tasks_in(text: str) -> Iterator[Autostart]:
    """The enabled tasks that start a program, from the XML of ``schtasks``."""
    # Each task follows a comment with its name. Cut at fixed marks: a pattern over the whole text
    # could take very long on an odd one.
    for part in text.split("<!--")[1:]:
        name, _, rest = part.partition("-->")
        body, closed, _ = rest.partition("</Task>")
        if not closed or not body.lstrip().startswith("<Task "):
            continue
        settings = body.partition("<Settings>")[2].partition("</Settings>")[0]
        if re.search(r"<Enabled>\s*false\s*</Enabled>", settings):
            continue
        for action in _EXEC.findall(body):
            command, arguments = (_element(action, tag) for tag in ("Command", "Arguments"))
            if not command:
                continue
            program = os.path.expandvars(command.strip('"'))
            words = f'"{program}" {os.path.expandvars(arguments)}'.strip()
            yield Autostart(Place.TASK, name.strip().rsplit("\\", 1)[-1], words)


def _element(text: str, tag: str) -> str:
    found = re.search(rf"<{tag}>(.*?)</{tag}>", text, re.DOTALL)
    return unescape(found.group(1), {"&quot;": '"', "&apos;": "'"}).strip() if found else ""


def _services() -> Iterator[Autostart]:
    root = winreg.HKEY_LOCAL_MACHINE
    with winreg.OpenKey(root, _SERVICES, 0, _READ) as key:
        names = [winreg.EnumKey(key, i) for i in range(winreg.QueryInfoKey(key)[0])]
    for name in names:
        with contextlib.suppress(OSError):  # a service that hides its own key is left out
            values = dict(_values(root, rf"{_SERVICES}\{name}"))
            image, kind = values.get("ImagePath"), values.get("Type")
            if not isinstance(image, str) or not isinstance(kind, int) or not kind & _PROGRAMS:
                continue
            if values.get("Start") == _DISABLED:
                continue
            path = os.path.expandvars(image).removeprefix("\\??\\")
            yield Autostart(Place.SERVICE, name, path)
