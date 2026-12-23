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
import sys
import time
import winreg
from collections.abc import Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any

assert sys.platform == "win32"  # noqa: S101 - mypy and imports: this module is Windows only

import pywintypes
import win32api
import win32con
import win32event
import win32security
import win32service
import winerror

from prohori.endpoint.os import ProcessRef
from prohori.endpoint.sensors.sysmon import SysmonState
from prohori.endpoint.service import acl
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
    valid_user_sid,
)

if TYPE_CHECKING:
    from prohori.endpoint.os import OperatingSystem

#: Set by the unit tests' autouse fixture: no test may create, start, stop or delete a real
#: Windows service (R8, R12).
SCM_BLOCKED = False
RESTART_AFTER_MS = 5000
#: How long the administrator step waits for a security fix to finish.
FIX_TIMEOUT = 15 * 60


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


def _copy_build(source: Path, layout: Layout) -> Path:
    """Copy the build into a new folder of its own; return its executable."""
    install_id = secrets.token_hex(4)
    acl.secure_folder(layout.install_dir, SHARED_SDDL)  # takes over what is already there
    for earlier in layout.install_dir.iterdir():  # what an earlier uninstall could not delete
        with contextlib.suppress(OSError):
            acl.delete_tree(earlier)
    shutil.copytree(source, layout.install_dir / install_id)
    acl.reset_children(layout.install_dir)
    return layout.executable(install_id)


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


def start(timeout: float = 60) -> ServiceState:
    _guard()
    with _service(win32service.SERVICE_START) as service:
        win32service.StartService(service, None)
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
            left = _agent_rules_removed(machine)
            if engine.journal_problems:
                return [{"id": "journal", "ok": False, "detail": engine.journal_problems[0]}, *left]
            return [
                {"id": r.record.id, "action": r.record.action, "ok": r.ok, "detail": r.detail}
                for r in engine.release_containment()
            ] + left

    def remediation_in_effect(self) -> list[dict[str, Any]]:
        from prohori.endpoint.response import CONTAINMENT, load_journal

        if not self.layout.audit_dir.is_dir():
            return []
        from prohori.endpoint.audit import read_records
        from prohori.endpoint.checkup.fixes import Journal

        journal = load_journal(self.layout.audit_dir)
        found = [
            a.as_dict()
            for a in journal.actions.values()
            if a.in_effect and a.action not in CONTAINMENT
        ]
        fixes = Journal.replay(read_records(self.layout.audit_dir))
        return found + [{**a.as_dict(), "action": f"fix {a.fix}"} for a in fixes.in_effect()]

    def remove(self, *, keep_data: bool) -> None:
        uninstall(self.layout, keep_data=keep_data)

    # ------------------------------------------------------------------ fixes (step 47b)

    def checkup_fix(self, fix_id: str, *, undo: bool) -> dict[str, Any]:
        from prohori.endpoint.service.pipe import PipeClient

        client = PipeClient()
        answer = client.send("checkup_fix", id=fix_id, undo=undo)
        if not answer.ok:
            return {"ok": False, "detail": answer.message}
        number = (answer.result or {}).get("job")
        deadline = time.monotonic() + FIX_TIMEOUT
        while time.monotonic() < deadline:
            time.sleep(0.5)
            status = client.send("checkup_fixes")
            if not status.ok:
                return {"ok": False, "detail": status.message}
            job = next((j for j in status.result["jobs"] if j["job"] == number), None)
            if job is None:
                return {"ok": False, "detail": "the service no longer knows the job"}
            if not job["running"]:
                return dict(job["result"] or {"ok": False, "detail": "no result"})
        return {"ok": False, "detail": "the fix did not finish in time"}

    # ------------------------------------------------------------------ acting at once (step 61b)

    def contain(self, what: str, processes: Sequence[ProcessRef]) -> list[dict[str, Any]]:
        named = [{"pid": p.pid, "started": p.started.isoformat()} for p in processes]
        return self._ask_service("contain", what=what, processes=named)

    def undo(self, action_id: str) -> list[dict[str, Any]]:
        return self._ask_service("undo", id=action_id)

    def _ask_service(self, cmd: str, **args: object) -> list[dict[str, Any]]:
        from prohori.endpoint.service.pipe import PipeClient

        answer = PipeClient().send(cmd, **args)
        if not answer.ok:
            return [{"ok": False, "detail": answer.message}]
        return list(answer.result or [])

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


def _agent_rules_removed(machine: "OperatingSystem") -> list[dict[str, Any]]:
    """Remove the agents' firewall rules (step 53d) the service would have removed, had it been
    running: they are not in the response journal."""
    from prohori.endpoint.attribution.firewall import remove_left_rules
    from prohori.endpoint.os import OSActionError

    try:
        removed = remove_left_rules(machine)
    except OSActionError as error:
        return [{"id": "agent-firewall", "ok": False, "detail": str(error)[:300]}]
    if not removed:
        return []
    return [{"id": "agent-firewall", "ok": True, "detail": f"removed {removed} agent rules"}]
