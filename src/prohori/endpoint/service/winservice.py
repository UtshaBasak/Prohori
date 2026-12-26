# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The Windows service around the core (Windows only), and the frozen executable's entry point.

``prohori-service.exe`` (built by ``scripts/build_service.py``) runs :func:`main`:

- with no arguments, as Windows starts it, it hosts :class:`ProhoriService`;
- ``--self-check`` prints, as JSON, where every loaded module came from, so a test can prove the
  installed service loads no code from a folder a user can write to;
- ``--version`` prints the version;
- ``--admin ACTION ...`` installs, starts, stops or removes the service, behind the administrator
  prompt that ``prohori service`` raises (:mod:`~prohori.endpoint.service.admin`).

The service class only passes controls to :class:`~prohori.endpoint.service.runner.ServiceRunner`
and runs it. At start it re-applies the data folders' access lists, reads the installing user's
SID from its own registry key (``HKLM\\SYSTEM\\CurrentControlSet\\Services\\Prohori\\Parameters``,
which only administrators can change) for the pipe's access list, opens the core, and starts
reading the Windows event channels (:mod:`~prohori.endpoint.sensors`).
"""

import contextlib
import json
import os
import re
import subprocess
import sys
import winreg
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

assert sys.platform == "win32"  # noqa: S101 - mypy and imports: this module is Windows only

import psutil
import servicemanager
import win32api
import win32evtlog
import win32evtlogutil
import win32service
import win32serviceutil

from prohori.endpoint import (
    bootstate,
    connections,
    decoys,
    devices,
    drivers,
    drives,
    keys_windows,
    netstate,
    senses,
)
from prohori.endpoint.checkup import Facts, Status, run_checks
from prohori.endpoint.checkup.harden_windows import WindowsHardener
from prohori.endpoint.checkup.windows import collect
from prohori.endpoint.extensions.read import Inventory
from prohori.endpoint.journal import open_journal
from prohori.endpoint.lookback import places_windows
from prohori.endpoint.os import provenance
from prohori.endpoint.os.live import live_processes
from prohori.endpoint.os.windows import WindowsOS
from prohori.endpoint.sensors import BookmarkStore, SensorHub
from prohori.endpoint.sensors.poller import ProcessPoller
from prohori.endpoint.sensors.winevent import WinEventSource, WinProbe
from prohori.endpoint.service import (
    acl,
    extensionwatch,
    screen_windows,
    shadowwatch,
    startupwatch,
)
from prohori.endpoint.service.agentwatch import Profile, Reading, read_profile
from prohori.endpoint.service.core import ServiceCore
from prohori.endpoint.service.layout import (
    DEFAULT_LAYOUT,
    DESCRIPTION,
    DISPLAY_NAME,
    PARAMETERS_KEY,
    SERVICE_NAME,
    USER_SID_VALUE,
    Layout,
    outside,
    valid_user_sid,
)
from prohori.endpoint.service.pipe import PipeServer
from prohori.endpoint.service.runner import ServiceRunner, open_core
from prohori.version import __version__


def installing_user() -> str | None:
    """The SID the installer stored for the pipe's access list, if it is a user's SID."""
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, PARAMETERS_KEY) as key:
            value, _kind = winreg.QueryValueEx(key, USER_SID_VALUE)
    except OSError:
        return None
    return valid_user_sid(value)


def code_origins() -> list[str]:
    """Every file a loaded module came from, and every ``sys.path`` entry.

    PyInstaller's bootstrap modules carry a bare file name: they are embedded in the executable
    itself, so they are counted as the executable.
    """
    origins: set[str] = {entry for entry in sys.path if entry}
    for module in list(sys.modules.values()):
        value = getattr(module, "__file__", None)
        if isinstance(value, str):
            origins.add(value if Path(value).is_absolute() else sys.executable)
    return sorted(origins)


def log_error(text: str) -> None:
    """Write ``text`` to standard error and the Windows Application event log (source
    ``Prohori``). The modules are imported when the executable starts: by the time an uninstall
    fails, its own files may already be gone."""
    with contextlib.suppress(Exception):  # the log is a courtesy; never fail because of it
        print(text, file=sys.stderr)  # noqa: T201 - the executable's own output
        win32evtlogutil.ReportEvent(
            SERVICE_NAME, 1, eventType=win32evtlog.EVENTLOG_ERROR_TYPE, strings=[text[:30000]]
        )


def install_root() -> Path:
    """The folder the running executable is in (the frozen build), or the package's root."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).parent
    return Path(__file__).resolve().parents[3]


def self_check() -> dict[str, Any]:
    root = install_root()
    origins = code_origins()
    return {
        "version": __version__,
        "frozen": bool(getattr(sys, "frozen", False)),
        "executable": sys.executable,
        "root": str(root),
        "sys_path": list(sys.path),
        "ignore_environment": bool(sys.flags.ignore_environment),
        "no_site": bool(sys.flags.no_site),
        "modules": len(origins),
        "outside": outside(origins, root),
    }


def read_checkup() -> Facts:
    """The checkup's facts as the service reads them: as SYSTEM, with the installing user's own
    settings (``HKU\\<sid>``) instead of SYSTEM's."""
    return collect(user_sid=installing_user())


#: Where Windows keeps each user's profile folder, by SID.
PROFILE_LIST_KEY = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList"


def installing_profile() -> Profile | None:
    """The installing user's profile folder (read from ``ProfileList``, never written)."""
    sid = installing_user()
    if sid is None:
        return None
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, rf"{PROFILE_LIST_KEY}\{sid}") as key:
            value, _kind = winreg.QueryValueEx(key, "ProfileImagePath")
    except OSError:
        return None
    if not isinstance(value, str) or not value:
        return None
    return Profile(os.path.expandvars(value), sid)


def read_agent_files() -> Reading:
    """The installing user's agent files, as the service reads them (read-only, as SYSTEM)."""
    profile = installing_profile()
    if profile is None:
        return Reading({}, [], "no installing user's profile to look at")
    return read_profile(profile)


def read_extensions() -> extensionwatch.Look:
    """The installing user's browser extensions, as the service reads them (read-only)."""
    profile = installing_profile()
    if profile is None:
        return extensionwatch.Look(Inventory(), "no installing user's profile to look at")
    return extensionwatch.read_profile(profile)


def read_startup() -> startupwatch.Look:
    """What starts by itself, for the PC and the installing user (read-only)."""
    profile = installing_profile()
    if profile is None:
        return startupwatch.Look(error="no installing user's profile to look at")
    return startupwatch.Look(places_windows.read(profile.sid, profile.home))


#: The user's own folders that hold decoys, as Windows names them in the user's registry.
_SHELL_FOLDERS = r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders"


def find_decoys() -> dict[str, decoys.Kind]:
    """The installing user's decoy files and false passwords (read-only)."""
    profile = installing_profile()
    if profile is None or not profile.sid:
        return {}
    folders, home = [], profile.home
    with winreg.OpenKey(winreg.HKEY_USERS, rf"{profile.sid}\{_SHELL_FOLDERS}") as key:
        for name in decoys.FOLDERS:
            with contextlib.suppress(OSError):
                value, _kind = winreg.QueryValueEx(key, name)
                text = re.sub("%USERPROFILE%", lambda _m: home, str(value), flags=re.IGNORECASE)
                # A user may name a folder of another computer; this account would sign in there.
                if re.match(r"[A-Za-z]:\\", text) and ".." not in text:
                    folders.append(Path(text))
    return decoys.find(Path(profile.home), folders)


#: What was typed into the Run window, and into the address bar of Explorer.
_TYPED = r"Software\Microsoft\Windows\CurrentVersion\Explorer"


def read_typed() -> dict[str, str]:
    """Both lists of the installing user, by place and slot (read-only)."""
    profile = installing_profile()
    if profile is None or not profile.sid:
        return {}
    found: dict[str, str] = {}
    for name in ("RunMRU", "TypedPaths"):
        with (
            contextlib.suppress(FileNotFoundError),
            winreg.OpenKey(winreg.HKEY_USERS, rf"{profile.sid}\{_TYPED}\{name}") as key,
        ):
            for index in range(winreg.QueryInfoKey(key)[1]):
                slot, data, _kind = winreg.EnumValue(key, index)
                if slot != "MRUList" and isinstance(data, str):
                    found[f"{name}:{slot}"] = data.removesuffix("\\1")
    return found


def intel_folder() -> Path | None:
    """Where ``prohori intel update`` puts the installing user's lists, unless told otherwise."""
    profile = installing_profile()
    return Path(profile.home) / "AppData/Local/prohori/intel" if profile is not None else None


def read_written() -> dict[str, int]:
    """How much every running program has written so far, by its file."""
    found: dict[str, int] = {}
    for process in live_processes(psutil):
        try:
            info = process.as_dict(["exe", "io_counters"])
        except psutil.NoSuchProcess:
            continue
        name, counted = info["exe"], info["io_counters"]
        if name and counted is not None:
            found[name] = found.get(name, 0) + int(counted.write_bytes)
    return found


def read_windows_names() -> list[str]:
    """The libraries and programs in Windows' own folder, by name."""
    names = (file.name.lower() for file in Path(win32api.GetSystemDirectory()).iterdir())
    return [name for name in names if name.endswith((".dll", ".exe"))]


_SHADOWS = "Get-CimInstance Win32_ShadowCopy | ForEach-Object { $_.ID }"


def read_shadows() -> list[str] | None:
    """The ids of Windows' shadow copies (read-only), ``None`` when Windows could not be asked."""
    program = Path(win32api.GetSystemDirectory()) / "WindowsPowerShell/v1.0/powershell.exe"
    done = subprocess.run(  # noqa: S603 - Windows' own PowerShell, a fixed command
        [
            str(program),
            *("-NoProfile", "-NonInteractive", "-Command"),
            f"$ErrorActionPreference = 'Stop'; {_SHADOWS}",
        ],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    return shadowwatch.ids_in(done.stdout) if done.returncode == 0 else None


def read_senses() -> list[senses.Use]:
    """Who used the camera and microphone, for the installing user (read-only)."""
    profile = installing_profile()
    return senses.read(profile.sid) if profile is not None and profile.sid else []


def read_network() -> netstate.NetState:
    """The local network, and the authorities the PC and the installing user trust (read-only)."""
    profile = installing_profile()
    return netstate.read(profile.sid if profile is not None else None)


def pc_started() -> datetime:
    """When Windows was started."""
    return datetime.fromtimestamp(psutil.boot_time(), UTC)


def check_again(fix_id: str) -> Status | None:
    """Run one check of the checkup again, as the service sees it, after a fix."""
    try:
        (result,) = run_checks(read_checkup(), [fix_id])
    except Exception:
        return None
    return result.status


def make_runner(layout: Layout = DEFAULT_LAYOUT) -> ServiceRunner:
    def open_service_core() -> ServiceCore:
        acl.secure_data(layout)
        return open_core(
            WindowsOS(),
            layout,
            outside_code=outside(code_origins(), install_root()),
            hardener=WindowsHardener(),
            verify=check_again,
            checkup=read_checkup,
            agent_files=read_agent_files,
            extensions=read_extensions,
            programs=provenance.Files(),
            startup=read_startup,
            senses=read_senses,
            network=read_network,
            boot=bootstate.read,
            drivers=drivers.read,
            booted=pc_started,
            devices=devices.read,
            startup_signature=provenance.local_signature,
            decoys=find_decoys,
            shadows=read_shadows,
            pasted=read_typed,
            windows_names=read_windows_names,
            drives=drives,
            journal=open_journal(win32api.GetSystemDirectory()[:1]),
            written=read_written,
            keyboard=keys_windows.start(),
            blocklists=intel_folder,
            listeners=connections.read,
            blocked_log=Path(win32api.GetSystemDirectory()) / "LogFiles/Firewall/pfirewall.log",
            screen=screen_windows.for_user(installing_user()),
        )

    def open_server(core: ServiceCore) -> PipeServer:
        return PipeServer(core.handle, user_sid=installing_user())

    def open_sensors(core: ServiceCore) -> SensorHub:
        return SensorHub(
            WinEventSource(),
            bookmarks=BookmarkStore(layout.bookmark_file),
            probe=WinProbe(),
            own_pids={os.getpid()},
            now=core.machine.now,
            poller=ProcessPoller(),
        )

    return ServiceRunner(open_service_core, open_server, open_sensors=open_sensors)


class ProhoriService(win32serviceutil.ServiceFramework):
    _svc_name_ = SERVICE_NAME
    _svc_display_name_ = DISPLAY_NAME
    _svc_description_ = DESCRIPTION

    def __init__(self, args: list[str]) -> None:
        super().__init__(args)
        self.runner = make_runner()

    def GetAcceptedControls(self) -> int:  # noqa: N802 - pywin32's name
        accepted: int = super().GetAcceptedControls()  # type: ignore[no-untyped-call]
        return (
            accepted
            | win32service.SERVICE_ACCEPT_PRESHUTDOWN
            | win32service.SERVICE_ACCEPT_POWEREVENT
        )

    def SvcStop(self) -> None:  # noqa: N802
        self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
        self.runner.control(win32service.SERVICE_CONTROL_STOP)

    def SvcShutdown(self) -> None:  # noqa: N802
        self.runner.control(win32service.SERVICE_CONTROL_SHUTDOWN)

    def SvcOtherEx(self, control: int, event_type: int, _data: object) -> None:  # noqa: N802
        if control == win32service.SERVICE_CONTROL_PRESHUTDOWN:
            self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
        self.runner.control(control, event_type)

    def SvcDoRun(self) -> None:  # noqa: N802
        self.runner.run()


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if not args:
        servicemanager.Initialize()
        servicemanager.PrepareToHostSingle(ProhoriService)
        servicemanager.StartServiceCtrlDispatcher()  # type: ignore[no-untyped-call]
        return 0
    if args == ["--self-check"]:
        print(json.dumps(self_check(), indent=2))  # noqa: T201 - the executable's own output
        return 0
    if args[:1] == ["--admin"]:
        from prohori.endpoint.service import admin, installer

        return admin.run(args[1:], installer.SystemControl(), report=log_error)
    if args == ["--version"]:
        print(__version__)  # noqa: T201
        return 0
    print(  # noqa: T201
        "prohori-service.exe is started by Windows as the Prohori service.\n"
        "Install it with `prohori service install`. Options: --self-check, --version.",
        file=sys.stderr,
    )
    return 2
