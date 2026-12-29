# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Installing, starting, stopping and removing the service: what runs with administrator rights.

``prohori service install|start|stop|uninstall`` (unelevated) asks Windows for an administrator
prompt and runs **only Prohori's frozen executable** with ``--admin ACTION``. It never runs the
user's own Python as administrator, because a program running as the user can change that
Python's files, and so would get administrator rights the moment the user approved the prompt.

- start, stop and uninstall run ``C:\\Program Files\\Prohori\\prohori-service.exe``, which only
  administrators can change;
- install runs the executable of the build being installed (there is no installed copy yet);
- from a prompt that is already elevated, the same steps run in the command itself.

The elevated side writes nothing to a path the unelevated side chose: it reports through its
exit code (:class:`AdminExit`), and the command line then reads the result itself (the service
control manager and the pipe answer ordinary users).

**Uninstall** first undoes temporary containment (frozen or slowed processes, network blocks,
isolation), through the service if it runs, else on its journal directly, and stops if any of
that fails: Prohori is never removed while it still holds the PC isolated. Quarantined files and
disabled startup entries stay as they are; the data folder, with the audit log, the quarantine
and the snapshots, is kept unless ``--remove-data``, which is refused while any of them is still
recorded.

**Sysmon** (step 46b): ``--admin sysmon`` installs Sysmon with Prohori's configuration, or
replaces the configuration of a Sysmon already installed after saving the previous one
(:mod:`prohori.endpoint.sensors.sysmon`). It needs the service installed, since the
configuration comes from its install folder, and ``--accept-eula`` to install (the user
accepted Microsoft's terms in the command before the prompt).

**Security fixes** (step 47b): ``--admin checkup-fix --fix ID [--undo]`` asks the running service,
over its pipe and as an administrator, to make (or undo) one fix of the checkup, waits for the
job and reports through the exit code; the command line then reads the outcome from the service.
Blocking a browser extension (step 58b) is such a fix too.

**Acting at once** (step 61b): ``--admin contain --what cut-off|freeze|set-aside``, with
``--process PID@TIME`` for each program, asks the running service to do what the user said yes to
in ``prohori help-me``. ``--admin undo --id ID`` takes one action back.

Everything here is plain logic over a :class:`Control`, so it is tested with a fake one; the real
one is :class:`prohori.endpoint.service.installer.SystemControl`.
"""

import argparse
import contextlib
import re
import subprocess
import traceback
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from enum import IntEnum
from pathlib import Path
from typing import Any, Protocol

from prohori.endpoint.extensions.block import find_fix
from prohori.endpoint.os import ProcessRef
from prohori.endpoint.policy.templates import Level
from prohori.endpoint.sensors.sysmon import Plan, SysmonState, plan, trusted_binary
from prohori.endpoint.service.contain import Contain
from prohori.endpoint.service.layout import ServiceState, valid_user_sid


class AdminExit(IntEnum):
    """The elevated step's exit code: the only thing it tells the command that started it."""

    OK = 0
    FAILED = 1
    USAGE = 2
    RELEASE_FAILED = 3
    DATA_IN_USE = 4
    ALREADY_INSTALLED = 5
    NOT_INSTALLED = 6
    #: Windows needs a restart before Sysmon can be installed.
    RESTART_NEEDED = 7
    #: No built-in Sysmon and none installed.
    SYSMON_UNAVAILABLE = 8
    #: The service is installed but not running.
    SERVICE_STOPPED = 9
    #: A security fix (or its undo) was refused, not accepted by Windows, or failed.
    FIX_NOT_MADE = 10
    #: The service could not do all of what was asked (or could not take it back).
    NOT_CONTAINED = 11
    #: The new version did not work, so the one before runs again.
    NOT_UPDATED = 12
    #: Another of these steps is going on.
    BUSY = 13
    #: Not an exit code of ours: Windows' ERROR_CANCELLED, when the prompt was declined.
    DECLINED = 1223


#: What the command line says for each exit code.
MESSAGES = {
    AdminExit.OK: "done",
    AdminExit.FAILED: (
        "it failed; `prohori service status` shows where things stand, and the Windows event "
        "log (Application, source Prohori) says why"
    ),
    AdminExit.USAGE: "the administrator step was started wrongly (a bug in Prohori)",
    AdminExit.RELEASE_FAILED: (
        "some containment could not be undone, so Prohori was not removed; see `prohori respond "
        "list`, or undo it without Prohori with `prohori respond recovery-script`"
    ),
    AdminExit.DATA_IN_USE: (
        "quarantined files, disabled startup entries or security fixes are still recorded; undo "
        "or keep them (`prohori respond undo ID`, `prohori checkup fix --undo ID`) before "
        "removing the data folder, which holds what they changed"
    ),
    AdminExit.ALREADY_INSTALLED: "the Prohori service is already installed",
    AdminExit.NOT_INSTALLED: "the Prohori service is not installed",
    AdminExit.RESTART_NEEDED: (
        "Windows turned Sysmon on but needs a restart; restart the PC, then run "
        "`prohori service sysmon --install` again"
    ),
    AdminExit.SYSMON_UNAVAILABLE: (
        "this Windows has no built-in Sysmon and none is installed; install the latest Windows "
        "updates, or Sysmon from Microsoft Sysinternals, then run the command again"
    ),
    AdminExit.SERVICE_STOPPED: (
        "the Prohori service is not running; start it with `prohori service start`"
    ),
    AdminExit.FIX_NOT_MADE: "the change was not made; `prohori checkup fix --list` says why",
    AdminExit.NOT_CONTAINED: "the Prohori service could not do all of it",
    AdminExit.NOT_UPDATED: (
        "the new version did not start as it should, so the one before was put back; the Windows "
        "event log (Application, source Prohori) says why"
    ),
    AdminExit.BUSY: (
        "another window is installing, updating or removing the service right now; wait until it "
        "is done, then look at `prohori service status`"
    ),
    AdminExit.DECLINED: "the administrator prompt was declined; nothing changed",
}


def message(code: int) -> str:
    try:
        return MESSAGES[AdminExit(code)]
    except ValueError:
        return f"the administrator step ended with code {code}"


class BusyError(Exception):
    """Somebody else installs, updates or removes the service at this moment."""


class Control(Protocol):
    """What the elevated step does to the machine."""

    def alone(self) -> contextlib.AbstractContextManager[None]:
        """Held while the service is installed, updated or removed; :class:`BusyError` if
        somebody else holds it."""

    def query(self) -> ServiceState:
        """The service's state."""

    def install(self, source: Path, user_sid: str | None) -> None:
        """Copy the build and create the service (not started)."""

    def place(self, source: Path) -> str:
        """Copy another build beside the one in use; the command line that would run it."""

    def point(self, command_line: str) -> None:
        """Have the service run this from its next start on."""

    def answers(self, *, any_version: bool = False) -> bool:
        """Whether the running service answers, and is of this program's own version or, with
        ``any_version``, of whichever."""

    def halt(self) -> None:
        """Stop the service, by force if it does not listen."""

    def clear(self, keep: str) -> None:
        """Delete every installed build but the one this command line runs."""

    def start(self) -> None:
        """Start the service and wait until it runs."""

    def stop(self) -> None:
        """Stop the service and wait until it has stopped."""

    def release_containment(self, *, running: bool) -> list[dict[str, Any]]:
        """Undo temporary containment (through the service when ``running``); one result each,
        with ``ok``."""

    def hand_out(self, run_id: str, user_sid: str) -> int:
        """Lay the files of a run of the vault out for this user to read; how many."""

    def remediation_in_effect(self) -> list[dict[str, Any]]:
        """Quarantined files and disabled startup entries still recorded."""

    def remove(self, *, keep_data: bool) -> None:
        """Delete the service and its files; the data folder too unless ``keep_data``."""

    def sysmon_state(self) -> SysmonState:
        """What this PC has of Sysmon."""

    def sysmon_config(self) -> Path | None:
        """Prohori's Sysmon configuration in the installed service's folder."""

    def backup_sysmon(self, state: SysmonState) -> Path | None:
        """Save the installed Sysmon's configuration; where it is, or ``None`` if it could not."""

    def enable_sysmon(self) -> bool:
        """Turn the built-in feature on; ``True`` when Windows needs a restart first."""

    def builtin_sysmon(self) -> Path | None:
        """The built-in Sysmon program, once the feature is on."""

    def apply_sysmon(self, binary: Path, config: Path, *, install: bool, accept_eula: bool) -> None:
        """Install Sysmon with ``config``, or replace its configuration."""

    def checkup_fix(self, fix_id: str, *, undo: bool) -> dict[str, Any]:
        """Ask the running service to make (or undo) a fix and wait; the job's result."""

    def contain(self, what: str, processes: Sequence[ProcessRef]) -> list[dict[str, Any]]:
        """Ask the running service to act at once; one result each, with ``ok``."""

    def undo(self, action_id: str) -> list[dict[str, Any]]:
        """Ask the running service to take one action back; its result, with ``ok``."""

    def request(self, cmd: str, **args: object) -> list[dict[str, Any]]:
        """Send the running service another request that needs these rights; its results."""


@dataclass
class Outcome:
    code: AdminExit
    notes: list[str] = field(default_factory=list)


def install(control: Control, source: Path, user_sid: str | None, *, start: bool) -> Outcome:
    if user_sid is not None and valid_user_sid(user_sid) is None:
        return Outcome(AdminExit.USAGE, [f"{user_sid!r} is not a user's SID"])
    if control.query().installed:
        return Outcome(AdminExit.ALREADY_INSTALLED)
    control.install(source, user_sid)
    if start:
        control.start()
    return Outcome(AdminExit.OK)


def update(control: Control, source: Path) -> Outcome:
    """Put another build in the place of the installed one; the data, the policy and what is in
    effect stay. The build before is deleted only when the new one has answered."""
    before = control.query()
    if not before.installed:
        return Outcome(AdminExit.NOT_INSTALLED)
    new = control.place(source)  # the PC is still watched meanwhile
    running = before.state != "stopped"
    try:
        if running:
            control.stop()
        control.point(new)
        if not running:  # it cannot be tried, so the build before stays until the next update
            return Outcome(AdminExit.OK)
        control.start()
        if not control.answers():
            raise RuntimeError("the new version runs but does not answer")
    except Exception:
        why = traceback.format_exc()
        # First of all: whatever starts the service from here on, Windows itself after a crash
        # too, starts the build before.
        control.point(before.command_line)
        control.halt()
        if running:
            control.start()
            # It needs a moment, and nobody may be told that it is back when it is not.
            if not control.answers(any_version=True):
                return Outcome(AdminExit.FAILED, [why, "the build before does not answer either"])
        _clear(control, before.command_line)
        return Outcome(AdminExit.NOT_UPDATED, [why])
    _clear(control, new)
    return Outcome(AdminExit.OK)


def _clear(control: Control, keep: str) -> None:
    """What cannot be deleted now is deleted at the next update; the update itself is done."""
    with contextlib.suppress(Exception):
        control.clear(keep)


def start(control: Control) -> Outcome:
    state = control.query()
    if not state.installed:
        return Outcome(AdminExit.NOT_INSTALLED)
    if state.state != "running":
        control.start()
    return Outcome(AdminExit.OK)


def stop(control: Control) -> Outcome:
    state = control.query()
    if not state.installed:
        return Outcome(AdminExit.NOT_INSTALLED)
    if state.state != "stopped":
        control.stop()
    return Outcome(AdminExit.OK)


def uninstall(control: Control, *, remove_data: bool) -> Outcome:
    state = control.query()
    if not state.installed:
        control.remove(keep_data=not remove_data)  # leftovers of an earlier, broken removal
        return Outcome(AdminExit.NOT_INSTALLED)
    if remove_data and control.remediation_in_effect():
        return Outcome(AdminExit.DATA_IN_USE)
    results = control.release_containment(running=state.state == "running")
    failed = [r for r in results if not r.get("ok")]
    if failed:
        return Outcome(AdminExit.RELEASE_FAILED, [str(r.get("id")) for r in failed])
    control.remove(keep_data=not remove_data)
    return Outcome(AdminExit.OK, [f"{len(results)} containment action(s) undone"])


def sysmon(control: Control, *, accept_eula: bool) -> Outcome:
    """Install Sysmon with Prohori's configuration, or reconfigure the one installed."""
    if not control.query().installed:
        return Outcome(AdminExit.NOT_INSTALLED)
    config = control.sysmon_config()
    if config is None:
        return Outcome(AdminExit.FAILED, ["no Sysmon configuration in the install folder"])
    state = control.sysmon_state()
    step = plan(state)
    if step is Plan.UNAVAILABLE:
        return Outcome(AdminExit.SYSMON_UNAVAILABLE)
    if step is Plan.RECONFIGURE:
        binary = trusted_binary(state.binary)
        if binary is None:
            return Outcome(AdminExit.FAILED, [f"Sysmon's program is not trusted: {state.binary}"])
        saved = control.backup_sysmon(state)
        if saved is None:
            return Outcome(AdminExit.FAILED, ["the previous Sysmon configuration was not saved"])
        control.apply_sysmon(Path(binary), config, install=False, accept_eula=False)
        return Outcome(AdminExit.OK, [f"previous configuration saved to {saved}"])
    if not accept_eula:
        return Outcome(AdminExit.USAGE, ["installing Sysmon needs --accept-eula"])
    if step is Plan.ENABLE_AND_INSTALL and control.enable_sysmon():
        return Outcome(AdminExit.RESTART_NEEDED)
    program = control.builtin_sysmon()
    if program is None:
        return Outcome(AdminExit.FAILED, ["the built-in Sysmon program was not found"])
    control.apply_sysmon(program, config, install=True, accept_eula=True)
    return Outcome(AdminExit.OK)


def checkup_fix(control: Control, fix_id: str | None, *, undo: bool) -> Outcome:
    """Make (or undo) one security fix through the running service."""
    if fix_id is None or find_fix(fix_id) is None:
        return Outcome(AdminExit.USAGE, [f"no fix {fix_id!r}"])
    state = control.query()
    if not state.installed:
        return Outcome(AdminExit.NOT_INSTALLED)
    if state.state != "running":
        return Outcome(AdminExit.SERVICE_STOPPED)
    result = control.checkup_fix(fix_id, undo=undo)
    if not result.get("ok"):
        return Outcome(AdminExit.FIX_NOT_MADE, [str(result.get("detail", ""))[:300]])
    return Outcome(AdminExit.OK)


def _through_service(control: Control, act: Callable[[], list[dict[str, Any]]]) -> Outcome:
    state = control.query()
    if not state.installed:
        return Outcome(AdminExit.NOT_INSTALLED)
    if state.state != "running":
        return Outcome(AdminExit.SERVICE_STOPPED)
    failed = [r for r in act() if not r.get("ok")]
    if failed:
        return Outcome(AdminExit.NOT_CONTAINED, [str(r.get("detail", ""))[:300] for r in failed])
    return Outcome(AdminExit.OK)


def contain(control: Control, what: str | None, processes: Sequence[ProcessRef]) -> Outcome:
    """Cut the PC off, freeze programs or set them aside, through the running service."""
    if what is None or (what == Contain.CUT_OFF) == bool(processes):
        return Outcome(AdminExit.USAGE, ["cutting off names no process; the others need one"])
    return _through_service(control, lambda: control.contain(what, processes))


def undo_action(control: Control, action_id: str | None) -> Outcome:
    """Take one action back, through the running service."""
    if action_id is None or not re.fullmatch(r"act-\d{1,12}", action_id):
        return Outcome(AdminExit.USAGE, [f"no action {action_id!r}"])
    return _through_service(control, lambda: control.undo(action_id))


def answer(control: Control, cmd: str, proposal_id: str | None) -> Outcome:
    """Say yes (``approve``) or no (``decline``) to a question of the service."""
    if proposal_id is None or not re.fullmatch(r"prop-\d{1,12}", proposal_id):
        return Outcome(AdminExit.USAGE, [f"no question {proposal_id!r}"])
    return _through_service(control, lambda: control.request(cmd, id=proposal_id))


def startup_disable(control: Control, entry: str | None) -> Outcome:
    """Switch off one thing that starts by itself, named as ``prohori startup list`` does."""
    if entry is None or not re.fullmatch(r"st-[0-9a-f]{8}", entry):
        return Outcome(AdminExit.USAGE, [f"no entry {entry!r}"])
    return _through_service(control, lambda: control.request("startup_disable", id=entry))


def mcp_approve(control: Control, seal: str | None, user: str | None) -> Outcome:
    """The user approved what an MCP server lists now: ``SERVER:TOOLS:INSTRUCTIONS``, as hashes."""
    part = r"[0-9a-f]{64}"
    if user is None or not re.fullmatch(rf"{part}:(?:{part})?:(?:{part})?", seal or ""):
        return Outcome(AdminExit.USAGE, ["no approval"])
    server, tools, instructions = str(seal).split(":")
    args = {"server": server, "tools": tools, "instructions": instructions, "user": user}
    return _through_service(control, lambda: control.request("mcp_seal_replace", **args))


def hand_out(control: Control, run_id: str | None, user: str | None) -> Outcome:
    """The copies of the user's folders, to be read by that user. No path crosses the prompt."""
    if run_id is None or user is None or valid_user_sid(user) is None:
        return Outcome(AdminExit.USAGE, ["no run, or no user"])
    if not control.query().installed:
        return Outcome(AdminExit.NOT_INSTALLED)
    return Outcome(AdminExit.OK, [f"{control.hand_out(run_id, user)} files"])


def policy_level(control: Control, level: str | None, *, replace: bool) -> Outcome:
    """Put one of the ready-made policies into force. Only its name crosses the prompt: the text
    comes from the installed service, never from the user's side."""
    if level is None:
        return Outcome(AdminExit.USAGE, ["no level"])
    return _through_service(
        control, lambda: control.request("policy_level", level=level, replace=replace)
    )


#: What needs nothing but the right to ask: the action's name -> the service's request.
SIMPLE = {
    "reset-limit": "reset_breaker",
    "reload-policy": "reload_policy",
    "test-message": "test_message",
    #: Everything Prohori did is taken back.
    "release-all": "release_all",
}


def _process(text: str) -> ProcessRef:
    """``PID@TIME``, as :func:`admin_arguments` writes it."""
    pid, _, started = text.partition("@")
    moment = datetime.fromisoformat(started)
    if moment.tzinfo is None:
        raise ValueError(text)
    return ProcessRef(int(pid), moment)


ACTIONS = (
    "install",
    "update",
    "start",
    "stop",
    "uninstall",
    "sysmon",
    "checkup-fix",
    "contain",
    "undo",
    "approve",
    "decline",
    "policy-level",
    "startup-disable",
    "mcp-approve",
    "hand-out",
    *SIMPLE,
)


def parse(argv: Sequence[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="prohori-service.exe --admin", add_help=False)
    parser.add_argument("action", choices=ACTIONS)
    parser.add_argument("--source", type=Path)
    parser.add_argument("--user-sid")
    parser.add_argument("--no-start", action="store_true")
    parser.add_argument("--remove-data", action="store_true")
    parser.add_argument("--accept-eula", action="store_true")
    parser.add_argument("--fix")
    parser.add_argument("--undo", action="store_true")
    parser.add_argument("--what", choices=[c.value for c in Contain])
    parser.add_argument("--process", type=_process, action="append", default=[])
    parser.add_argument("--id")
    parser.add_argument("--level", choices=[level.value for level in Level])
    parser.add_argument("--replace", action="store_true")
    args = parser.parse_args(list(argv))
    if (args.action in {"install", "update"}) != (args.source is not None):
        parser.error("--source is for install and update, and they need it")
    return args


def _ignore(_text: str) -> None:
    return None


def _whole(control: Control, args: argparse.Namespace) -> Outcome:
    """What puts a build in place or takes it away; never two of these at once."""
    if args.action == "install":
        return install(control, args.source, args.user_sid, start=not args.no_start)
    if args.action == "update":
        return update(control, args.source)
    return uninstall(control, remove_data=args.remove_data)


def run(argv: Sequence[str], control: Control, report: Callable[[str], None] = _ignore) -> int:
    """The elevated step: perform one action and return its :class:`AdminExit` code.

    ``report`` receives what went wrong (the executable writes it to the Windows Application
    event log, source ``Prohori``), since the elevated window shows nothing to the user.
    """
    try:
        args = parse(argv)
    except SystemExit:
        return AdminExit.USAGE
    try:
        if args.action in {"install", "update", "uninstall"}:
            with control.alone():
                outcome = _whole(control, args)
        elif args.action == "start":
            outcome = start(control)
        elif args.action == "stop":
            outcome = stop(control)
        elif args.action == "sysmon":
            outcome = sysmon(control, accept_eula=args.accept_eula)
        elif args.action == "checkup-fix":
            outcome = checkup_fix(control, args.fix, undo=args.undo)
        elif args.action == "contain":
            outcome = contain(control, args.what, args.process)
        elif args.action == "undo":
            outcome = undo_action(control, args.id)
        elif args.action in {"approve", "decline"}:
            outcome = answer(control, args.action, args.id)
        elif args.action == "startup-disable":
            outcome = startup_disable(control, args.id)
        elif args.action == "mcp-approve":
            outcome = mcp_approve(control, args.id, args.user_sid)
        elif args.action == "hand-out":
            outcome = hand_out(control, args.id, args.user_sid)
        elif args.action == "policy-level":
            outcome = policy_level(control, args.level, replace=args.replace)
        elif args.action in SIMPLE:
            wanted = SIMPLE[args.action]
            outcome = _through_service(control, lambda: control.request(wanted))
        else:  # pragma: no cover - the parser knows no other
            raise AssertionError(args.action)
    except BusyError:
        return AdminExit.BUSY
    except Exception:
        report(f"prohori-service.exe --admin {args.action} failed:\n{traceback.format_exc()}")
        return AdminExit.FAILED
    if outcome.code is not AdminExit.OK:
        report(f"prohori-service.exe --admin {args.action}: {outcome.code.name} {outcome.notes}")
    return outcome.code


def admin_arguments(
    action: str,
    *,
    source: Path | None = None,
    user_sid: str | None = None,
    start: bool = True,
    remove_data: bool = False,
    fix: str | None = None,
    undo: bool = False,
    what: str | None = None,
    processes: Sequence[ProcessRef] = (),
    action_id: str | None = None,
    level: str | None = None,
    replace: bool = False,
) -> list[str]:
    """The arguments of ``prohori-service.exe --admin ...`` for one action."""
    args = ["--admin", action]
    if source is not None:
        args += ["--source", str(source)]
    if user_sid is not None:
        args += ["--user-sid", user_sid]
    if not start:
        args.append("--no-start")
    if remove_data:
        args.append("--remove-data")
    if fix is not None:
        args += ["--fix", fix]
    if undo:
        args.append("--undo")
    if what is not None:
        args += ["--what", what]
    for ref in processes:
        args += ["--process", f"{ref.pid}@{ref.started.isoformat()}"]
    if action_id is not None:
        args += ["--id", action_id]
    if level is not None:
        args += ["--level", level]
    if replace:
        args.append("--replace")
    return args


def command_line(args: Sequence[str]) -> str:
    """One Windows command line from ``args`` (paths with spaces quoted)."""
    return subprocess.list2cmdline(list(args))
