# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Reads the places :mod:`.places` judges, on Windows. Read-only, and without administrator rights
where Windows allows it. Scheduled tasks come from ``schtasks.exe /query /xml``, whose XML is the
same in every language of Windows."""

import base64
import contextlib
import json
import os
import re
import subprocess
import sys
import winreg
from collections.abc import Callable, Iterator
from pathlib import Path
from xml.sax.saxutils import unescape

assert sys.platform == "win32"  # noqa: S101 - mypy and imports: this module is Windows only

import pywintypes
import win32api
import win32net
import win32security

from prohori.endpoint.lookback.places import Autostart, Place, Places, moved_sites

#: Set by the tests' autouse fixture: no test may read this PC (R8).
READ_BLOCKED = False
_RUN = r"SOFTWARE\Microsoft\Windows\CurrentVersion"
_RUN_KEYS = tuple(
    rf"{root}\{name}"
    for root in (_RUN, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion")
    for name in ("Run", "RunOnce")
)
_LOGON = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
_IN_FRONT = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
_INJECT = (
    r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows",
    r"SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows",
)
#: Where Windows keeps the definition of each task.
TASKS = r"C:\Windows\System32\Tasks"
_SERVICES = r"SYSTEM\CurrentControlSet\Services"
_TERMINAL = r"SYSTEM\CurrentControlSet\Control\Terminal Server"
_EXCLUSIONS = r"SOFTWARE\Microsoft\Windows Defender\Exclusions"
_NEEDS_ADMIN = "needs administrator rights"
#: Service types: programs (own and shared process), not drivers.
_PROGRAMS = 0x30
_DISABLED = 4
_READ = winreg.KEY_READ | winreg.KEY_WOW64_64KEY
MAX_HOSTS = 16 * 1024 * 1024


def read(sid: str | None = None, home: str = "") -> Places:
    """Everything :func:`.places.judge` looks at: for whoever runs this, or, when the service asks,
    for the user with this SID and profile folder."""
    if READ_BLOCKED:
        msg = "tests must not read this PC; pass made-up Places"
        raise AssertionError(msg)
    places = Places()
    readers: tuple[tuple[str, Callable[[], Iterator[Autostart]]], ...] = (
        ("Run keys", lambda: _run_keys(sid, home)),
        ("Startup folders", lambda: _startup(home)),
        ("Scheduled tasks", _tasks),
        ("Services", _services),
        ("Sign-in programs", _logon),
        ("Programs put in front of others", _in_front),
        ("Libraries in every program", _injected),
        ("WMI subscriptions", _subscriptions),
    )
    for name, reader in readers:
        try:
            places.autostarts += list(reader())
        except (OSError, subprocess.SubprocessError, ValueError) as error:
            places.not_read[name] = _why(error)
    try:
        places.admins = list(_administrators())
    except (OSError, pywintypes.error) as error:
        places.not_read["Administrators"] = _why(error)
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
        places.settings = [*_browsing(sid), *moved_sites(places.hosts or "")]
    except OSError as error:
        places.not_read["Browsing settings"] = _why(error)
    if places.hosts is None:  # half of them is not all of them
        places.not_read["Browsing settings"] = places.not_read["Hosts file"]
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


def _expand(text: str, home: str) -> str:
    """Replace ``%VARIABLES%``; the service has other values for the user's own."""
    if home:
        for name, value in (
            ("USERPROFILE", home),
            ("APPDATA", rf"{home}\AppData\Roaming"),
            ("LOCALAPPDATA", rf"{home}\AppData\Local"),
            ("TEMP", rf"{home}\AppData\Local\Temp"),
            ("TMP", rf"{home}\AppData\Local\Temp"),
        ):
            text = re.sub(f"%{name}%", lambda _m, v=value: v, text, flags=re.IGNORECASE)  # type: ignore[misc]
    return os.path.expandvars(text)


def _run_keys(sid: str | None = None, home: str = "") -> Iterator[Autostart]:
    user = (winreg.HKEY_USERS, "HKU", f"{sid}\\") if sid else (winreg.HKEY_CURRENT_USER, "HKCU", "")
    for hive, short, before in (user, (winreg.HKEY_LOCAL_MACHINE, "HKLM", "")):
        for path in _RUN_KEYS:
            for name, data in _values(hive, before + path):
                if isinstance(data, str) and data.strip():
                    item = rf"{short}\{before}{path}\{name}"
                    yield Autostart(Place.RUN_KEY, name, _expand(data, home), item)


def _logon() -> Iterator[Autostart]:
    """The programs of Windows' sign-in, when they are not the usual ones."""
    values = {n.lower(): d for n, d in _values(winreg.HKEY_LOCAL_MACHINE, _LOGON)}
    shell, init = str(values.get("shell") or ""), str(values.get("userinit") or "")
    if shell and shell.strip().lower() not in {"explorer.exe", r"c:\windows\explorer.exe"}:
        yield Autostart(Place.WINLOGON, "Shell", os.path.expandvars(shell), rf"HKLM\{_LOGON}\Shell")
    started = [part.strip().lower() for part in os.path.expandvars(init).split(",") if part.strip()]
    if any(part.rsplit("\\", 1)[-1] != "userinit.exe" for part in started):
        yield Autostart(
            Place.WINLOGON, "Userinit", os.path.expandvars(init), rf"HKLM\{_LOGON}\Userinit"
        )


def _in_front() -> Iterator[Autostart]:
    """Programs that start in place of another one (``Debugger``)."""
    root = winreg.HKEY_LOCAL_MACHINE
    with winreg.OpenKey(root, _IN_FRONT, 0, _READ) as key:
        names = [winreg.EnumKey(key, i) for i in range(winreg.QueryInfoKey(key)[0])]
    for name in names:
        with contextlib.suppress(OSError):
            values = {n.lower(): d for n, d in _values(root, rf"{_IN_FRONT}\{name}")}
            if isinstance(instead := values.get("debugger"), str) and instead.strip():
                item = rf"HKLM\{_IN_FRONT}\{name}\Debugger"
                yield Autostart(Place.DEBUGGER, name, os.path.expandvars(instead), item)


def _injected() -> Iterator[Autostart]:
    """``AppInit_DLLs``: loaded into every program with a window, while that is switched on."""
    for key in _INJECT:
        values = {n.lower(): d for n, d in _values(winreg.HKEY_LOCAL_MACHINE, key)}
        libraries = values.get("appinit_dlls")
        if values.get("loadappinit_dlls") and isinstance(libraries, str) and libraries.strip():
            item = rf"HKLM\{key}\AppInit_DLLs"
            yield Autostart(Place.INJECTED, "AppInit_DLLs", libraries.strip(), item)


#: What is bound to an event and runs something; Windows' own subscription only writes to a log.
_WMI = """
$ErrorActionPreference = 'Stop'
$ns = 'root/subscription'
$bound = @(Get-CimInstance -Namespace $ns -ClassName __FilterToConsumerBinding |
    ForEach-Object { $_.Consumer.Name })
$found = foreach ($kind in 'CommandLineEventConsumer', 'ActiveScriptEventConsumer') {
    Get-CimInstance -Namespace $ns -ClassName $kind | Where-Object { $bound -contains $_.Name } |
        ForEach-Object { @{ name = [string]$_.Name; command = -join @(
            $_.ExecutablePath, ' ', $_.CommandLineTemplate, $_.ScriptFileName, $_.ScriptText) } }
}
[Console]::OutputEncoding = [Text.Encoding]::UTF8
ConvertTo-Json -Compress -InputObject @($found)
"""


def _subscriptions() -> Iterator[Autostart]:
    done = subprocess.run(  # noqa: S603 - Windows' own PowerShell, a fixed script
        [
            str(_system32() / "WindowsPowerShell" / "v1.0" / "powershell.exe"),
            *("-NoProfile", "-NonInteractive", "-EncodedCommand"),
            base64.b64encode(_WMI.encode("utf-16-le")).decode("ascii"),
        ],
        capture_output=True,
        timeout=60,
        check=False,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    if done.returncode != 0:
        msg = "WMI could not be asked"
        raise OSError(msg)
    yield from subscriptions_in(done.stdout.decode("utf-8", errors="replace"))


def subscriptions_in(text: str) -> Iterator[Autostart]:
    """The subscriptions from the answer of the script above."""
    for item in json.loads(text.strip() or "[]"):
        if isinstance(item, dict) and item.get("name"):
            command = " ".join(str(item.get("command") or "").split())
            yield Autostart(Place.WMI, str(item["name"]), command)


def _administrators() -> Iterator[Autostart]:
    """The members of the local administrators group, by name with their SID."""
    group = win32security.CreateWellKnownSid(win32security.WinBuiltinAdministratorsSid, None)
    name, _domain, _kind = win32security.LookupAccountSid(None, group)
    resume = 0
    while True:
        members, _total, resume = win32net.NetLocalGroupGetMembers(None, name, 2, resume)
        for member in members:
            sid = str(win32security.ConvertSidToStringSid(member["sid"]))
            yield Autostart(Place.ADMIN, str(member["domainandname"]), sid, sid)
        if not resume:
            return


_INTERNET = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings"
_INTERFACES = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces"
_BROWSERS = {
    "Chrome": r"SOFTWARE\Policies\Google\Chrome",
    "Edge": r"SOFTWARE\Policies\Microsoft\Edge",
    "Brave": r"SOFTWARE\Policies\BraveSoftware\Brave",
}
_POLICIES = (
    "HomepageLocation", "NewTabPageLocation", "DefaultSearchProviderSearchURL", "ProxyServer",
    "ProxyPacUrl", "ProxySettings",
)  # fmt: skip
_POLICY_LISTS = ("ExtensionInstallForcelist", "RestoreOnStartupURLs")


def _browsing(sid: str | None = None) -> Iterator[Autostart]:
    """The settings that decide where the browser goes and what it shows first."""
    user = (winreg.HKEY_USERS, f"{sid}\\") if sid else (winreg.HKEY_CURRENT_USER, "")
    machine = (winreg.HKEY_LOCAL_MACHINE, "")
    values = dict(_values(user[0], user[1] + _INTERNET))
    if values.get("ProxyEnable") == 1 and values.get("ProxyServer"):
        yield Autostart(Place.BROWSING, "proxy", str(values["ProxyServer"]))
    if values.get("AutoConfigURL"):
        yield Autostart(Place.BROWSING, "proxy script", str(values["AutoConfigURL"]))
    root = winreg.HKEY_LOCAL_MACHINE
    with winreg.OpenKey(root, _INTERFACES, 0, _READ) as key:
        cards = [winreg.EnumKey(key, i) for i in range(winreg.QueryInfoKey(key)[0])]
    for card in cards:  # only servers somebody set; those of the network are DhcpNameServer
        servers = dict(_values(root, rf"{_INTERFACES}\{card}")).get("NameServer")
        if isinstance(servers, str) and servers.strip():
            yield Autostart(Place.BROWSING, f"DNS servers {card}", servers.strip())
    for browser, path in _BROWSERS.items():
        for hive, before in (user, machine):
            found = dict(_values(hive, before + path))
            for name in _POLICIES:
                if found.get(name):
                    yield Autostart(Place.BROWSING, f"{browser} policy {name}", str(found[name]))
            for name in _POLICY_LISTS:
                for _number, value in _values(hive, rf"{before}{path}\{name}"):
                    yield Autostart(Place.BROWSING, f"{browser} policy {name}: {value}", str(value))


def _startup(home: str = "") -> Iterator[Autostart]:
    roots = [rf"{home}\AppData\Roaming" if home else os.environ.get("APPDATA")]
    folders = [
        Path(root) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"
        for root in (*roots, os.environ.get("PROGRAMDATA"))
        if root
    ]
    for folder in folders:
        if not folder.is_dir():
            continue
        for file in sorted(folder.iterdir()):
            # What a shortcut starts is not read; a program or script put here directly is.
            if file.is_file() and file.suffix.lower() not in {".ini", ".lnk", ".url"}:
                yield Autostart(Place.STARTUP, file.name, f'"{file}"', str(file))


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
            whole = name.strip()
            item = f"{TASKS}{whole}" if whole.startswith("\\") else ""
            short = whole.rsplit("\\", 1)[-1]
            yield Autostart(Place.TASK, short, words, item, trigger=_waits(body))


def _waits(body: str) -> str:
    """Whether a task waits for one date, or for nobody to be at the PC."""
    triggers = body.partition("<Triggers>")[2].partition("</Triggers>")[0]
    if "<IdleTrigger" in triggers:
        return "idle"
    once = triggers.partition("<TimeTrigger")[2].partition("</TimeTrigger>")[0]
    return "once" if once and "<Repetition>" not in once else ""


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
            yield Autostart(Place.SERVICE, name, path, rf"HKLM\{_SERVICES}\{name}")
