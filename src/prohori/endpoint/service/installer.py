# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Install, start, stop and remove the Prohori service (Windows only; needs an administrator).

The user-facing commands that call these (with the administrator prompt) come next, in
``prohori service install|start|stop|uninstall``; for now the live test on a disposable GitHub
runner is the only caller. Never run on the owner's PC by a developer or a test (R12).

**Install:**

- copies the frozen build into ``C:\\Program Files\\Prohori`` and locks it (users may read and
  run, never change);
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
import shutil
import sys
import time
import winreg
from dataclasses import dataclass
from pathlib import Path

assert sys.platform == "win32"  # noqa: S101 - mypy and imports: this module is Windows only

import pywintypes
import win32api
import win32con
import win32security
import win32service
import winerror

from prohori.endpoint.service import acl
from prohori.endpoint.service.layout import (
    DEFAULT_LAYOUT,
    DESCRIPTION,
    DISPLAY_NAME,
    EXE_NAME,
    SERVICE_NAME,
    SERVICE_SDDL,
    SHARED_SDDL,
    Layout,
    valid_user_sid,
)
from prohori.endpoint.service.winservice import PARAMETERS_KEY, USER_SID_VALUE

#: Set by the unit tests' autouse fixture: no test may create, start, stop or delete a real
#: Windows service (R8, R12).
SCM_BLOCKED = False
RESTART_AFTER_MS = 5000


class InstallError(Exception):
    """The service could not be installed, controlled or removed."""


class RealServiceManagerBlockedError(RuntimeError):
    """A unit test tried to use the real service control manager."""


@dataclass(frozen=True)
class ServiceState:
    installed: bool
    state: str = "not installed"
    pid: int = 0
    command_line: str = ""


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
    state = status["CurrentState"]  # type: ignore[index]  # a dict, typed as a tuple
    return ServiceState(
        installed=True,
        state=_STATES.get(state, str(state)),
        pid=int(status["ProcessId"]),  # type: ignore[index]  # a dict, typed as a tuple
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


def _copy_build(source: Path, layout: Layout) -> None:
    target = layout.install_dir
    if target.exists():
        acl.delete_tree(target)
    shutil.copytree(source, target)
    acl.secure_folder(target, SHARED_SDDL)


def _set_user(user_sid: str | None) -> None:
    with winreg.CreateKeyEx(
        winreg.HKEY_LOCAL_MACHINE, PARAMETERS_KEY, 0, winreg.KEY_SET_VALUE
    ) as key:
        if user_sid is not None:
            winreg.SetValueEx(key, USER_SID_VALUE, 0, winreg.REG_SZ, user_sid)


def _create(layout: Layout) -> None:
    with _manager(win32service.SC_MANAGER_CREATE_SERVICE) as manager:
        service = win32service.CreateService(
            manager,
            SERVICE_NAME,
            DISPLAY_NAME,
            win32service.SERVICE_ALL_ACCESS,
            win32service.SERVICE_WIN32_OWN_PROCESS,
            win32service.SERVICE_AUTO_START,
            win32service.SERVICE_ERROR_NORMAL,
            f'"{layout.executable}"',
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
    _copy_build(source, layout)
    _create(layout)
    _set_user(user_sid)


def start(timeout: float = 60) -> ServiceState:
    _guard()
    with _service(win32service.SERVICE_START) as service:
        win32service.StartService(service, None)
    return _wait("running", timeout)


def stop(timeout: float = 60) -> ServiceState:
    _guard()
    if query().state == "stopped":
        return query()
    with _service(win32service.SERVICE_STOP) as service:
        win32service.ControlService(service, win32service.SERVICE_CONTROL_STOP)
    return _wait("stopped", timeout)


def _remove_later(path: Path) -> None:
    """Delete ``path`` now, or at the next restart if Windows still holds it open."""
    if not path.exists():
        return
    try:
        acl.delete_tree(path)
    except OSError:
        deepest_first = sorted(path.rglob("*"), key=lambda p: len(p.parts), reverse=True)
        for item in [*deepest_first, path]:
            try:
                item.rmdir() if item.is_dir() else item.unlink()
            except OSError:
                win32api.MoveFileEx(
                    str(item),
                    None,  # type: ignore[arg-type]  # None: delete at the next restart
                    win32con.MOVEFILE_DELAY_UNTIL_REBOOT,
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
