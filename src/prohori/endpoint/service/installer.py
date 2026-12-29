# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Install, start, stop and remove the Prohori service (Windows only; needs an administrator).

``prohori service install|start|stop|uninstall`` reach these through the frozen executable's
``--admin`` step (:mod:`~prohori.endpoint.service.admin`), with the administrator prompt. Never
run on the owner's PC by a developer or a test (R12).

**Install:**

- copies the frozen build into a new folder, ``C:\\Program Files\\Prohori\\<install id>``, and
  locks it (users may read and run, never change);
- creates the service: own process, LocalSystem, automatic start, restarted by Windows after a
  failure, with its own access list (signed-in users may query it, only administrators may stop
  or change it);
- stores the installing user's SID as the service parameter ``UserSid``, for the pipe;
- the data folders are secured by the service itself at every start.

**Uninstall** stops and deletes the service and removes the install folder. The data folder (with
the audit log) is kept unless ``keep_data=False``. A file Windows still holds open is removed at
the next restart.
"""

import contextlib
import ctypes
import secrets
import shutil
import subprocess
import sys
import time
import winreg
from collections.abc import Iterator
from pathlib import Path

assert sys.platform == "win32"  # noqa: S101 - mypy and imports: this module is Windows only

import pywintypes
import win32api
import win32con
import win32event
import win32security
import win32service
import winerror

from prohori.endpoint.os import OperatingSystem
from prohori.endpoint.sensors.sysmon import SysmonState
from prohori.endpoint.service import acl
from prohori.endpoint.service.admin import BusyError
from prohori.endpoint.service.control import CommonControl, Sender
from prohori.endpoint.service.layout import (
    DEFAULT_LAYOUT,
    DESCRIPTION,
    DISPLAY_NAME,
    EXE_NAME,
    PARAMETERS_KEY,
    PRIVATE_SDDL,
    SERVICE_NAME,
    SERVICE_SDDL,
    SHARED_SDDL,
    USER_SID_VALUE,
    Layout,
    ServiceState,
    handed_sddl,
    same_path,
    valid_user_sid,
)

#: Set by the unit tests' autouse fixture: no test may create, start, stop or delete a real
#: Windows service (R8, R12).
SCM_BLOCKED = False
RESTART_AFTER_MS = 5000


class InstallError(Exception):
    """The service could not be installed, controlled or removed."""


class RealServiceManagerBlockedError(RuntimeError):
    """A unit test tried to use the real service control manager."""


_STATES = {
    win32service.SERVICE_STOPPED: "stopped",
    win32service.SERVICE_START_PENDING: "starting",
    win32service.SERVICE_STOP_PENDING: "stopping",
    win32service.SERVICE_RUNNING: "running",
    win32service.SERVICE_CONTINUE_PENDING: "continuing",
    win32service.SERVICE_PAUSE_PENDING: "pausing",
    win32service.SERVICE_PAUSED: "paused",
}


def _guard() -> None:
    if SCM_BLOCKED:
        msg = "tests may not use the real service control manager"
        raise RealServiceManagerBlockedError(msg)


@contextlib.contextmanager
def _manager(access: int):  # type: ignore[no-untyped-def]  # noqa: ANN202
    handle = win32service.OpenSCManager(None, None, access)
    try:
        yield handle
    finally:
        win32service.CloseServiceHandle(handle)


@contextlib.contextmanager
def _service(access: int):  # type: ignore[no-untyped-def]  # noqa: ANN202
    with _manager(win32service.SC_MANAGER_CONNECT) as manager:
        handle = win32service.OpenService(manager, SERVICE_NAME, access)
        try:
            yield handle
        finally:
            win32service.CloseServiceHandle(handle)


def query() -> ServiceState:
    """The service's state; works from an ordinary prompt."""
    try:
        with _service(
            win32service.SERVICE_QUERY_STATUS | win32service.SERVICE_QUERY_CONFIG
        ) as service:
            status = win32service.QueryServiceStatusEx(service)
            config = win32service.QueryServiceConfig(service)
    except pywintypes.error as error:
        if error.winerror == winerror.ERROR_SERVICE_DOES_NOT_EXIST:
            return ServiceState(installed=False)
        raise
    state = status["CurrentState"]
    return ServiceState(
        installed=True,
        state=_STATES.get(state, str(state)),
        pid=int(status["ProcessId"]),
        command_line=str(config[3]),
    )


def _wait(target: str, timeout: float) -> ServiceState:
    deadline = time.monotonic() + timeout
    while True:
        current = query()
        if current.state == target or (target == "gone" and not current.installed):
            return current
        if time.monotonic() > deadline:
            msg = f"the service did not reach {target!r} in {timeout:.0f} s (it is {current.state})"
            raise InstallError(msg)
        time.sleep(0.25)


def _copy_build(source: Path, layout: Layout, *, beside: bool = False) -> Path:
    """Copy the build into a new folder of its own; return its executable. ``beside``: another one
    is in use there and stays."""
    install_id = secrets.token_hex(4)
    acl.own_as_administrators()  # or the copy would be taken for somebody else's and deleted
    acl.secure_folder(layout.install_dir, SHARED_SDDL)  # takes over what is already there
    if not beside:
        for earlier in layout.install_dir.iterdir():  # what an earlier uninstall could not delete
            with contextlib.suppress(OSError):
                acl.delete_tree(earlier)
    try:
        shutil.copytree(source, layout.install_dir / install_id)
    except BaseException:  # half a build would only fill the disk
        with contextlib.suppress(OSError):
            acl.delete_tree(layout.install_dir / install_id)
        raise
    acl.reset_children(layout.install_dir)
    executable = layout.executable(install_id)
    if not executable.is_file():
        msg = f"{executable} is missing after the copy, so no service was created"
        raise InstallError(msg)
    return executable


def _set_user(user_sid: str | None) -> None:
    with winreg.CreateKeyEx(
        winreg.HKEY_LOCAL_MACHINE, PARAMETERS_KEY, 0, winreg.KEY_SET_VALUE
    ) as key:
        if user_sid is not None:
            winreg.SetValueEx(key, USER_SID_VALUE, 0, winreg.REG_SZ, user_sid)


def _create(executable: Path) -> None:
    with _manager(win32service.SC_MANAGER_CREATE_SERVICE) as manager:
        service = win32service.CreateService(
            manager,
            SERVICE_NAME,
            DISPLAY_NAME,
            win32service.SERVICE_ALL_ACCESS,
            win32service.SERVICE_WIN32_OWN_PROCESS,
            win32service.SERVICE_AUTO_START,
            win32service.SERVICE_ERROR_NORMAL,
            f'"{executable}"',
            None,
            False,
            None,
            None,  # LocalSystem
            None,
        )
        try:
            win32service.ChangeServiceConfig2(
                service, win32service.SERVICE_CONFIG_DESCRIPTION, DESCRIPTION
            )
            win32service.ChangeServiceConfig2(
                service,
                win32service.SERVICE_CONFIG_FAILURE_ACTIONS,
                {
                    "ResetPeriod": 24 * 3600,
                    "RebootMsg": None,
                    "Command": None,
                    "Actions": [(win32service.SC_ACTION_RESTART, RESTART_AFTER_MS)] * 3,
                },
            )
            # Without this Windows starts it again only after a crash, not when it reports that it
            # stopped because of an error.
            win32service.ChangeServiceConfig2(
                service, win32service.SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, True
            )
            descriptor = win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(
                SERVICE_SDDL, win32security.SDDL_REVISION_1
            )
            win32service.SetServiceObjectSecurity(
                service, win32security.DACL_SECURITY_INFORMATION, descriptor
            )
        finally:
            win32service.CloseServiceHandle(service)


def install(source: Path, user_sid: str | None, layout: Layout = DEFAULT_LAYOUT) -> None:
    """Install the frozen build in ``source`` as the Prohori service (not started)."""
    _guard()
    if not (source / EXE_NAME).is_file():
        msg = f"{source} is not a Prohori service build (no {EXE_NAME})"
        raise InstallError(msg)
    if user_sid is not None and valid_user_sid(user_sid) is None:
        msg = f"{user_sid!r} is not a user's SID"
        raise InstallError(msg)
    if query().installed:
        msg = "the Prohori service is already installed; uninstall it first"
        raise InstallError(msg)
    with contextlib.suppress(pywintypes.error):
        acl.enable_privileges()
    _create(_copy_build(source, layout))
    _set_user(user_sid)


def place(source: Path, layout: Layout = DEFAULT_LAYOUT) -> str:
    """Copy another build beside the installed one; the command line that would run it."""
    _guard()
    if not (source / EXE_NAME).is_file():
        msg = f"{source} is not a Prohori service build (no {EXE_NAME})"
        raise InstallError(msg)
    if layout.installed(query().command_line) is None:
        msg = "the installed service does not run Prohori's program, so it is not touched"
        raise InstallError(msg)
    with contextlib.suppress(pywintypes.error):
        acl.enable_privileges()
    return f'"{_copy_build(source, layout, beside=True)}"'


def point(command_line: str, layout: Layout = DEFAULT_LAYOUT) -> None:
    """Have the service run another build in the install folder; nothing else of it changes."""
    _guard()
    program = layout.installed(command_line)
    if program is None:
        msg = f"{command_line} is not Prohori's program in {layout.install_dir}"
        raise InstallError(msg)
    if not program.is_file():
        msg = f"{program} is not there, so the service is not pointed to it"
        raise InstallError(msg)
    keep = win32service.SERVICE_NO_CHANGE
    with _service(win32service.SERVICE_CHANGE_CONFIG) as service:
        win32service.ChangeServiceConfig(
            service, keep, keep, keep, command_line, None, False, None, None, None, None
        )


def clear(keep: str, layout: Layout = DEFAULT_LAYOUT) -> None:
    """Delete every build in the install folder but the one ``keep`` runs, and never the one the
    service runs."""
    _guard()
    used = layout.installed(keep)
    if used is None:
        return
    in_use = layout.installed(query().command_line)
    kept = [used.parent, *([in_use.parent] if in_use is not None else [])]
    for folder in layout.install_dir.iterdir():
        if not any(same_path(folder, other) for other in kept):
            _remove_later(folder)


def start(timeout: float = 60) -> ServiceState:
    _guard()
    with _service(win32service.SERVICE_START) as service:
        try:
            win32service.StartService(service, None)
        except pywintypes.error as error:  # after a crash Windows may have been faster
            if error.winerror != winerror.ERROR_SERVICE_ALREADY_RUNNING:
                raise
    return _wait("running", timeout)


def stop(timeout: float = 60) -> ServiceState:
    """Stop the service and wait until its process has exited, not only until Windows reports
    it stopped: until then the process still holds its files."""
    _guard()
    before = query()
    if before.state == "stopped":
        return before
    with _service(win32service.SERVICE_STOP) as service:
        win32service.ControlService(service, win32service.SERVICE_CONTROL_STOP)
    state = _wait("stopped", timeout)
    _wait_for_exit(before.pid, timeout)
    return state


def halt(timeout: float = 60) -> None:
    """Stop the service; if it refuses or hangs, end its process."""
    try:
        stop(timeout)
    except (pywintypes.error, InstallError):
        pid = query().pid
        if pid > 0:
            _end(pid)
            _wait_for_exit(pid, timeout)


def _end(pid: int) -> None:
    program = Path(win32api.GetSystemDirectory()) / "taskkill.exe"
    subprocess.run(  # noqa: S603 - Windows' own program, a number
        [str(program), "/F", "/PID", str(pid)], capture_output=True, timeout=60, check=False
    )


def _wait_for_exit(pid: int, timeout: float) -> None:
    if pid <= 0:
        return
    try:
        process = win32api.OpenProcess(win32con.SYNCHRONIZE, False, pid)
    except pywintypes.error:
        return  # already gone
    try:
        win32event.WaitForSingleObject(process, int(timeout * 1000))
    finally:
        win32api.CloseHandle(process)


def _delete_at_restart(path: Path) -> bool:
    """Ask Windows to delete ``path`` at the next restart. Called through ctypes, because the
    new name must be a real NULL, which pywin32's wrapper does not pass."""
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    move = kernel32.MoveFileExW
    move.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint32]
    move.restype = ctypes.c_int
    return bool(move(str(path), None, win32con.MOVEFILE_DELAY_UNTIL_REBOOT))


def _try_delete(items: list[Path]) -> tuple[list[Path], dict[str, int]]:
    """Delete ``items`` (deepest first); return those left and why, by Windows error."""
    left: list[Path] = []
    reasons: dict[str, int] = {}
    for item in sorted(items, key=lambda p: len(p.parts), reverse=True):
        if not item.exists():
            continue
        try:
            item.rmdir() if item.is_dir() else item.unlink()
        except OSError as error:
            left.append(item)
            key = str(getattr(error, "winerror", None) or error.errno)
            reasons[key] = reasons.get(key, 0) + 1
    return left, reasons


def _remove_later(path: Path, *, attempts: int = 20, pause: float = 0.5) -> None:
    """Delete ``path`` now, except what Windows still holds open.

    The uninstaller runs from its install folder, so its own executable and libraries are in
    use; and a scanner may hold a file for a moment after it is written or deleted. So what is
    left is tried again for a while, and only then deleted at the next restart. That is safe
    because a reinstall goes to a new folder (:meth:`Layout.executable`), and a folder is only
    deleted at a restart if it is empty by then.
    """
    if not path.exists():
        return
    with contextlib.suppress(OSError):
        acl.delete_tree(path)
    left = [*path.rglob("*"), path] if path.exists() else []
    reasons: dict[str, int] = {}
    for attempt in range(attempts):
        left, reasons = _try_delete(left)
        if not left:
            return
        if attempt < attempts - 1:
            time.sleep(pause)
    scheduled = sum(_delete_at_restart(item) for item in left)
    print(  # noqa: T201 - shown when the executable is run by hand; the prompt shows nothing
        f"{len(left)} item(s) in use, {scheduled} scheduled for deletion at the next restart; "
        f"Windows errors: {reasons}",
        file=sys.stderr,
    )


def uninstall(layout: Layout = DEFAULT_LAYOUT, *, keep_data: bool = True) -> None:
    """Stop and delete the service, remove its files; keep the data folder unless told not to."""
    _guard()
    if query().installed:
        stop()
        with _service(win32con.DELETE) as service:
            win32service.DeleteService(service)
        _wait("gone", 60)
    _remove_later(layout.install_dir)
    if not keep_data:
        _remove_later(layout.data_dir)


#: One name for the whole PC, and who may use it: administrators and Windows itself.
LOCK_NAME = "Global\\Prohori-service-setup"
LOCK_SDDL = "O:BAG:BAD:P(A;;GA;;;BA)(A;;GA;;;SY)"


@contextlib.contextmanager
def alone(name: str = LOCK_NAME, sddl: str = LOCK_SDDL) -> Iterator[None]:
    """Held while the service is installed, updated or removed. Two at once would delete each
    other's build (ADR-0212).

    Raises:
        BusyError: if somebody else holds it.
    """
    attributes = pywintypes.SECURITY_ATTRIBUTES()
    attributes.SECURITY_DESCRIPTOR = (
        win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(
            sddl, win32security.SDDL_REVISION_1
        )
    )
    try:
        lock = win32event.CreateMutex(attributes, False, name)
    except pywintypes.error:
        # Any program may take the name first. It must not be able to forbid an update that way;
        # without the lock it is as it was before there was one.
        yield
        return
    try:
        if win32event.WaitForSingleObject(int(lock), 0) == win32event.WAIT_TIMEOUT:
            raise BusyError
        try:
            yield
        finally:
            win32event.ReleaseMutex(int(lock))
    finally:
        lock.Close()


class SystemControl(CommonControl):
    """The real :class:`~prohori.endpoint.service.admin.Control`: this PC, as an administrator."""

    def alone(self) -> contextlib.AbstractContextManager[None]:
        return alone()

    def __init__(self, layout: Layout = DEFAULT_LAYOUT) -> None:
        self.layout = layout

    def client(self) -> Sender:
        from prohori.endpoint.service.pipe import PipeClient

        return PipeClient()

    def machine(self) -> OperatingSystem:
        from prohori.endpoint.os.windows import WindowsOS

        return WindowsOS()

    def query(self) -> ServiceState:
        return query()

    def install(self, source: Path, user_sid: str | None) -> None:
        install(source, user_sid, self.layout)

    def place(self, source: Path) -> str:
        return place(source, self.layout)

    def point(self, command_line: str) -> None:
        point(command_line, self.layout)

    def halt(self) -> None:
        halt()

    def clear(self, keep: str) -> None:
        clear(keep, self.layout)

    def start(self) -> None:
        start()

    def stop(self) -> None:
        stop()

    def remove(self, *, keep_data: bool) -> None:
        uninstall(self.layout, keep_data=keep_data)

    def hand_out(self, run_id: str, user_sid: str) -> int:
        from datetime import UTC, datetime

        from prohori.endpoint.vault import Vault

        def secure(folder: Path) -> None:
            acl.secure_folder(folder, handed_sddl(user_sid))

        with contextlib.suppress(win32security.error):
            acl.enable_privileges()
        acl.own_as_administrators()
        return Vault(self.layout.vault_dir, lambda: datetime.now(UTC)).hand_out(run_id, secure)

    # ------------------------------------------------------------------ Sysmon (step 46b)

    def sysmon_state(self) -> SysmonState:
        from prohori.endpoint.sensors import sysmon_windows

        return sysmon_windows.sysmon_state()

    def sysmon_config(self) -> Path | None:
        """Prohori's Sysmon configuration in the installed service's folder: an administrator
        may change it, a user may not (also when this runs in the user's own Python)."""
        from prohori.endpoint.sensors.sysmon import config_in

        executable = self.layout.installed(query().command_line)
        return config_in(Path(executable).parent) if executable is not None else None

    def backup_sysmon(self, state: SysmonState) -> Path | None:
        from prohori.endpoint.sensors import sysmon_windows
        from prohori.endpoint.sensors.sysmon import BACKUP_NAME

        if state.driver is None:
            return None
        acl.secure_folder(self.layout.state_dir, PRIVATE_SDDL)
        destination = self.layout.state_dir / BACKUP_NAME
        return destination if sysmon_windows.backup_config(state.driver, destination) else None

    def enable_sysmon(self) -> bool:
        from prohori.endpoint.sensors import sysmon_windows

        return sysmon_windows.enable_feature()

    def builtin_sysmon(self) -> Path | None:
        from prohori.endpoint.sensors import sysmon_windows

        return sysmon_windows.builtin_binary()

    def apply_sysmon(self, binary: Path, config: Path, *, install: bool, accept_eula: bool) -> None:
        from prohori.endpoint.sensors import sysmon_windows

        sysmon_windows.apply(binary, config, install=install, accept_eula=accept_eula)
