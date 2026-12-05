# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Install, start, stop and remove the Prohori service (Windows only; needs an administrator).

``prohori service install|start|stop|uninstall`` reach these through the frozen executable's
``--admin`` step (:mod:`~prohori.endpoint.service.admin`), with the administrator prompt. Never
run on the owner's PC by a developer or a test (R12).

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
import secrets
import shutil
import sys
import time
import winreg
from pathlib import Path
from typing import Any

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
    PARAMETERS_KEY,
    SERVICE_NAME,
    SERVICE_SDDL,
    SHARED_SDDL,
    USER_SID_VALUE,
    Layout,
    ServiceState,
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
    if pending_in(layout.install_dir):
        msg = "files of an earlier Prohori are deleted at the next restart; restart Windows first"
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


SESSION_MANAGER = "SYSTEM\\CurrentControlSet\\Control\\Session Manager"


def _delete_at_restart(path: Path) -> None:
    win32api.MoveFileEx(
        str(path),
        None,  # type: ignore[arg-type]  # None: delete at the next restart
        win32con.MOVEFILE_DELAY_UNTIL_REBOOT,
    )


def pending_in(folder: Path) -> list[str]:
    """Files under ``folder`` that Windows will delete at the next restart."""
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, SESSION_MANAGER) as key:
            value = winreg.QueryValueEx(key, "PendingFileRenameOperations")[0]
    except OSError:
        return []
    prefix = f"\\??\\{folder}\\".casefold()
    return [str(v) for v in value if str(v).casefold().startswith(prefix)]


def _remove_later(path: Path) -> None:
    """Delete ``path`` now.

    Files Windows still holds open (the uninstaller's own executable and libraries, when it runs
    from the install folder) cannot be deleted but can be renamed. They are moved to a sibling
    folder, ``path`` itself is removed at once, and only that sibling folder is deleted at the
    next restart, so a reinstall before then is never touched.
    """
    if not path.exists():
        return
    try:
        acl.delete_tree(path)
    except OSError:
        pass
    else:
        return
    aside = path.with_name(f"{path.name}.removed-{secrets.token_hex(4)}")
    aside.mkdir()
    moved: list[Path] = []
    stuck: list[Path] = []
    for item in sorted(path.rglob("*"), key=lambda p: len(p.parts), reverse=True):
        if item.is_dir():
            item.rmdir()
            continue
        try:
            item.unlink()
        except OSError:
            target = aside / f"{len(moved)}-{item.name}"
            try:
                item.replace(target)
            except OSError:
                # Held without permission to rename: it can only go at the next restart, and
                # install refuses until then (see pending_in).
                stuck.append(item)
            else:
                moved.append(target)
    if stuck:
        for item in stuck:
            _delete_at_restart(item)
        return
    path.rmdir()
    for item in [*moved, aside]:
        _delete_at_restart(item)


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


class SystemControl:
    """The real :class:`~prohori.endpoint.service.admin.Control`: this PC, as an administrator."""

    def __init__(self, layout: Layout = DEFAULT_LAYOUT) -> None:
        self.layout = layout

    def query(self) -> ServiceState:
        return query()

    def install(self, source: Path, user_sid: str | None) -> None:
        install(source, user_sid, self.layout)

    def start(self) -> None:
        start()

    def stop(self) -> None:
        stop()

    def release_containment(self, *, running: bool) -> list[dict[str, Any]]:
        if running:
            from prohori.endpoint.service.pipe import PipeClient

            answer = PipeClient().send("release_all", only="containment")
            if not answer.ok:
                return [{"id": "service", "ok": False, "detail": answer.message}]
            return list(answer.result or [])
        return self._release_directly()

    def _release_directly(self) -> list[dict[str, Any]]:
        from prohori.endpoint.audit import AuditLog, FileKeyStore
        from prohori.endpoint.os.windows import WindowsOS
        from prohori.endpoint.response import ResponseEngine

        if not self.layout.audit_dir.is_dir():
            return []
        machine = WindowsOS()
        with AuditLog(
            self.layout.audit_dir,
            clock=machine.now,
            keys=FileKeyStore(self.layout.key_file),
            copy_dir=self.layout.checkpoint_dir,
        ) as audit:
            engine = ResponseEngine(
                machine,
                audit,
                quarantine_dir=str(self.layout.quarantine_dir),
                snapshot_dir=str(self.layout.snapshot_dir),
            )
            if engine.journal_problems:
                return [{"id": "journal", "ok": False, "detail": engine.journal_problems[0]}]
            return [
                {"id": r.record.id, "action": r.record.action, "ok": r.ok, "detail": r.detail}
                for r in engine.release_containment()
            ]

    def remediation_in_effect(self) -> list[dict[str, Any]]:
        from prohori.endpoint.response import CONTAINMENT, load_journal

        if not self.layout.audit_dir.is_dir():
            return []
        journal = load_journal(self.layout.audit_dir)
        return [
            a.as_dict()
            for a in journal.actions.values()
            if a.in_effect and a.action not in CONTAINMENT
        ]

    def remove(self, *, keep_data: bool) -> None:
        uninstall(self.layout, keep_data=keep_data)
