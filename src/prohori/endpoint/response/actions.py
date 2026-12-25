# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Each response action, as a plan (checked, not yet carried out) and its undo.

A plan function looks at the alert and the machine, refuses with
:class:`~prohori.endpoint.response.targets.RefusedError` when a safety check fails, and returns a
:class:`Plan`: what will be touched, how to undo it, and a function that does it. The engine
writes the plan to the journal first and only then runs it, so the undo is on disk before
anything changes.

Every undo is safe to run whether or not the action happened, because the journal cannot always
tell (a crash between the action and its ``done`` record).
"""

import contextlib
import json
import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from prohori.endpoint.attribution import ROOT_FIELD, Attribution, Root
from prohori.endpoint.lookback.places import runs_others
from prohori.endpoint.os import (
    Direction,
    FirewallRule,
    NotPermittedError,
    OperatingSystem,
    PathError,
    Priority,
    ProcessChangedError,
    ProcessEntry,
    ProcessNotFoundError,
    ProcessRef,
)
from prohori.endpoint.pathstyle import basename, is_posix, join, path_key
from prohori.endpoint.policy import Action, Policy, never_touch_reason
from prohori.endpoint.response import startup, startup_linux
from prohori.endpoint.response.targets import (
    RefusedError,
    behind_link,
    check_process,
    protected_by,
    resolve_address,
    resolve_process,
)
from prohori.endpoint.stories import is_starter
from prohori.schema import Alert

DEFAULT_QUARANTINE_DIR = "C:\\ProgramData\\Prohori\\quarantine"
DEFAULT_SNAPSHOT_DIR = "C:\\ProgramData\\Prohori\\snapshots"

#: Every address except loopback, so the Prohori window (served on loopback) keeps working.
NOT_LOOPBACK = (
    "0.0.0.0-126.255.255.255,128.0.0.0-255.255.255.255,"
    "::,::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"
)

#: Actions whose effect ends when the playbook's ``ttl`` passes. The others stay until undone:
#: resuming a suspended process or restoring a quarantined file by timer would hand the threat
#: back, while a network block or isolation left on could lock the user out (R7).
#: Temporary containment: actions that keep the PC from working normally while they last
#: (a process frozen or slowed, traffic blocked, the PC cut off). Uninstalling Prohori undoes
#: these; quarantined files and disabled startup entries stay as they are, with their records.
CONTAINMENT = frozenset(
    {
        Action.SUSPEND_PROCESS,
        Action.SUSPEND_PROCESS_TREE,
        Action.SUSPEND_AGENT_TREE,
        Action.LOWER_PRIORITY,
        Action.BLOCK_PROCESS_NETWORK,
        Action.BLOCK_ADDRESS,
        Action.ISOLATE_HOST,
    }
)
TIMED = frozenset(
    {
        Action.LOWER_PRIORITY,
        Action.BLOCK_PROCESS_NETWORK,
        Action.BLOCK_ADDRESS,
        Action.ISOLATE_HOST,
    }
)

#: What starts by itself for one user of a Linux desktop. The system's own lie in protected folders.
_AUTOSTART_ITEM = re.compile(r"/.+/\.config/(?:autostart/[^/]+\.desktop|systemd/user/.+)")
_STARTUP_ITEM = re.compile(r".*\\microsoft\\windows\\start menu\\programs\\startup\\[^\\]+")


@dataclass(frozen=True)
class Context:
    machine: OperatingSystem
    policy: Policy
    quarantine_dir: str = DEFAULT_QUARANTINE_DIR
    snapshot_dir: str = DEFAULT_SNAPSHOT_DIR
    own_pids: frozenset[int] = frozenset()
    #: Which processes belong to an AI agent (``None``: attribution is off).
    attribution: Attribution | None = None


@dataclass(frozen=True)
class Plan:
    """A checked action, not yet carried out."""

    #: What is touched, for people.
    target: str
    #: How to undo it (JSON), or ``None`` when there is nothing to undo.
    undo: dict[str, Any] | None
    run: Callable[[], None]


#: (context, alert, journal id, when a timed action ends) -> plan
PlanFunction = Callable[[Context, Alert, str, datetime], Plan]


def _ref(entry_pid: int, started: datetime) -> dict[str, Any]:
    return {"pid": entry_pid, "started": started.isoformat()}


def _ref_from(undo: dict[str, Any]) -> ProcessRef:
    return ProcessRef(int(undo["pid"]), datetime.fromisoformat(str(undo["started"])))


def _describe(name: str, pid: int) -> str:
    return f"{name} (pid {pid})"


# ---------------------------------------------------------------------- processes


def plan_suspend(ctx: Context, alert: Alert, _id: str, _expires: datetime) -> Plan:
    entry = resolve_process(ctx.machine, alert, ctx.own_pids)
    return Plan(
        _describe(entry.name, entry.pid),
        {"kind": "resume", **_ref(entry.pid, entry.ref.started)},
        lambda: ctx.machine.suspend_process(entry.ref),
    )


#: Most processes frozen with the one an alert names.
MAX_TREE = 200
#: How often a tree is looked at while it is frozen.
MAX_LOOKS = 3


def _folder(path: str) -> str:
    return path_key(path).rpartition("\\")[0]


#: Asks the system for one process.
AskFor = Callable[[int], ProcessEntry | None]


def _climb(
    entry: ProcessEntry, by_pid: dict[int, ProcessEntry], ask: AskFor = lambda _pid: None
) -> ProcessEntry:
    """The highest program above ``entry`` that belongs to the same work: a script host, or a
    program from the same folder. What the user works with (the desktop, a browser, an editor) and
    Windows' own programs are left alone."""
    top = entry
    for _ in range(16):
        above = top.parent_pid or -1
        parent = by_pid.get(above)
        if parent is None or parent.executable is None:  # refused for a moment, perhaps
            parent = ask(above) or parent
        if parent is None or parent.ref.started > top.ref.started or parent.pid == top.pid:
            break
        program = parent.executable or parent.name
        if parent.executable is None or top.executable is None:
            same = parent.name.casefold() == top.name.casefold()  # nothing more is known of it
        else:
            same = "\\" in program and _folder(program) == _folder(top.executable)
        if is_starter(program) or not (runs_others(program) or same):
            break
        top = parent
    return top


def _spared(process: ProcessEntry) -> bool:
    named = {"process.name": process.name, "process.executable": process.executable or ""}
    return never_touch_reason(named) is not None


def tree_of(
    entry: ProcessEntry, running: list[ProcessEntry], ask: AskFor = lambda _pid: None
) -> list[ProcessEntry]:
    """Everything that belongs to the work of ``entry``, itself left out, the highest first."""
    by_pid = {p.pid: p for p in running}
    children: dict[int, list[ProcessEntry]] = {}
    for process in running:
        children.setdefault(process.parent_pid or -1, []).append(process)
    waiting, found = [_climb(entry, by_pid, ask)], list[ProcessEntry]()
    seen: set[int] = set()
    while waiting and len(found) < MAX_TREE:
        process = waiting.pop(0)
        if process.pid in seen:
            continue
        seen.add(process.pid)
        if process.ref != entry.ref:
            program = process.executable or process.name
            # What the user started from the desktop is no part of the work. The console host only
            # draws the window of its parent: it is no desktop, and the walk goes on behind it.
            if is_starter(program) and basename(program).casefold() != "conhost.exe":
                continue
            if not _spared(process):  # a part of Windows is left alone, but not a way out
                found.append(process)
        # A number is given out again: a "child" that is older than its parent is none.
        waiting += [
            p for p in children.get(process.pid, []) if p.ref.started >= process.ref.started
        ]
    return found


def plan_suspend_tree(ctx: Context, alert: Alert, id_: str, _expires: datetime) -> Plan:
    entry = resolve_process(ctx.machine, alert, ctx.own_pids)
    listing = join(ctx.snapshot_dir, id_, "frozen.json")

    def run() -> None:
        # The one that writes stands still first. Finding the others takes up to some seconds.
        # Windows counts: what stands still already would need to be let go twice.
        if not entry.suspended:
            ctx.machine.suspend_process(entry.ref)
        others: list[ProcessEntry] = []
        for look in range(MAX_LOOKS):  # one that was starting meanwhile shows in the next
            known = {p.ref for p in others}
            new = []
            for process in tree_of(entry, ctx.machine.processes(), ctx.machine.process):
                try:
                    check_process(process, ctx.own_pids)
                except RefusedError:
                    continue
                if not process.suspended and process.ref not in known:
                    new.append(process)
            if not new and look:
                break
            others += new
            ctx.machine.write_text(
                listing, _json({"processes": [_ref(p.pid, p.ref.started) for p in others]})
            )
            for process in new:
                try:
                    ctx.machine.suspend_process(process.ref)
                except (ProcessNotFoundError, ProcessChangedError, NotPermittedError):
                    continue

    return Plan(
        f"{_describe(entry.name, entry.pid)} and what belongs to it",
        {
            "kind": "resume_tree",
            "processes": [_ref(entry.pid, entry.ref.started)],
            "list": listing,
        },
        run,
    )


def plan_kill(ctx: Context, alert: Alert, _id: str, _expires: datetime) -> Plan:
    entry = resolve_process(ctx.machine, alert, ctx.own_pids)
    return Plan(_describe(entry.name, entry.pid), None, lambda: ctx.machine.kill_process(entry.ref))


def plan_lower_priority(ctx: Context, alert: Alert, _id: str, _expires: datetime) -> Plan:
    entry = resolve_process(ctx.machine, alert, ctx.own_pids)
    return Plan(
        _describe(entry.name, entry.pid),
        {
            "kind": "priority",
            **_ref(entry.pid, entry.ref.started),
            "priority": entry.priority.value,
        },
        lambda: ctx.machine.set_priority(entry.ref, Priority.IDLE),
    )


def undo_resume(ctx: Context, undo: dict[str, Any]) -> str:
    try:
        ctx.machine.resume_process(_ref_from(undo))
    except (ProcessNotFoundError, ProcessChangedError):
        return "the process has ended; nothing to resume"
    return "resumed"


def undo_priority(ctx: Context, undo: dict[str, Any]) -> str:
    try:
        ctx.machine.set_priority(_ref_from(undo), Priority(undo["priority"]))
    except (ProcessNotFoundError, ProcessChangedError):
        return "the process has ended; nothing to restore"
    return f"priority back to {undo['priority']}"


# ---------------------------------------------------------------------- network


def _add_rules(ctx: Context, rules: list[FirewallRule]) -> None:
    for rule in rules:
        ctx.machine.add_firewall_rule(rule)


def _firewall_plan(ctx: Context, target: str, rules: list[FirewallRule]) -> Plan:
    return Plan(
        target,
        {"kind": "firewall", "rules": [r.name for r in rules]},
        lambda: _add_rules(ctx, rules),
    )


def _pair(
    id_: str, expires: datetime, *, program: str | None = None, remote_address: str | None = None
) -> list[FirewallRule]:
    """An outbound and an inbound block, named after the journal id."""
    return [
        FirewallRule(
            f"Prohori {id_} {d.value}", d, expires, program=program, remote_address=remote_address
        )
        for d in (Direction.OUTBOUND, Direction.INBOUND)
    ]


def plan_block_process_network(ctx: Context, alert: Alert, id_: str, expires: datetime) -> Plan:
    if alert.entities.get("process.pid", "").strip():
        entry = resolve_process(ctx.machine, alert, ctx.own_pids)
        program = entry.executable
    else:
        program = alert.entities.get("process.executable", "").strip() or None
    if not program:
        msg = "the alert names no executable to block"
        raise RefusedError(msg)
    reason = never_touch_reason({"process.executable": program})
    if reason is not None:
        raise RefusedError(f"{reason}; Prohori never acts on it")
    return _firewall_plan(ctx, program, _pair(id_, expires, program=program))


def plan_block_address(ctx: Context, alert: Alert, id_: str, expires: datetime) -> Plan:
    address = resolve_address(ctx.machine, alert)
    return _firewall_plan(ctx, address, _pair(id_, expires, remote_address=address))


def plan_isolate(ctx: Context, _alert: Alert, id_: str, expires: datetime) -> Plan:
    rules = _pair(id_, expires, remote_address=NOT_LOOPBACK)
    return _firewall_plan(ctx, "all traffic except loopback", rules)


def undo_firewall(ctx: Context, undo: dict[str, Any]) -> str:
    names = [str(n) for n in undo["rules"]]
    for name in names:
        ctx.machine.remove_firewall_rule(name)
    return f"removed {len(names)} firewall rules"


# ---------------------------------------------------------------------- files


def _json(data: dict[str, Any]) -> str:
    return json.dumps(data, indent=2, sort_keys=True) + "\n"


def _quarantine_plan(ctx: Context, alert: Alert, id_: str, path: str) -> Plan:
    folder = protected_by(ctx.machine, path, ctx.policy.protected_paths)
    if folder is not None:
        msg = f"{path} is in the protected folder {folder}; Prohori does not move files there"
        raise RefusedError(msg)
    if not ctx.machine.file_exists(path):
        msg = f"{path} does not exist"
        raise RefusedError(msg)
    if behind_link(ctx.machine, path):
        msg = f"a folder on the way to {path} is a link; Prohori does not move files through links"
        raise RefusedError(msg)
    sha256 = ctx.machine.file_sha256(path)
    folder_path = join(ctx.quarantine_dir, id_)
    quarantined = join(folder_path, basename(path) + ".quarantine")
    record_file = join(folder_path, "record.json")
    record = {
        "format": "prohori.quarantine/1",
        "id": id_,
        "original": path,
        "quarantined": quarantined,
        "sha256": sha256,
        "alert": alert.id,
        "rule": alert.detector_id,
        "time": ctx.machine.now().isoformat(),
    }

    def run() -> None:
        # The record goes first, so a person (or the recovery script) can always tell where a
        # file in the quarantine came from.
        ctx.machine.write_text(record_file, _json(record))
        if behind_link(ctx.machine, path):
            msg = f"a folder on the way to {path} became a link"
            raise NotPermittedError(msg)
        ctx.machine.move_file(path, quarantined)
        ctx.machine.set_execute_denied(quarantined, denied=True)

    undo = {
        "kind": "restore",
        "original": path,
        "quarantined": quarantined,
        "sha256": sha256,
        "record": record_file,
    }
    return Plan(path, undo, run)


def plan_quarantine(ctx: Context, alert: Alert, id_: str, _expires: datetime) -> Plan:
    path = alert.entities.get("file.path", "").strip()
    if not path:
        msg = "the alert names no file (file.path)"
        raise RefusedError(msg)
    return _quarantine_plan(ctx, alert, id_, path)


def undo_restore(ctx: Context, undo: dict[str, Any]) -> str:
    original, quarantined = str(undo["original"]), str(undo["quarantined"])
    machine = ctx.machine
    if not machine.file_exists(quarantined):
        if machine.file_exists(original):
            return "the file was never moved; nothing to restore"
        msg = f"{quarantined} is missing; the file cannot be restored"
        raise PathError(msg)
    if machine.file_exists(original):
        msg = f"{original} exists again; move it away, then undo"
        raise PathError(msg)
    if machine.file_sha256(quarantined) != undo["sha256"]:
        msg = f"{quarantined} changed while in quarantine; it is left there"
        raise PathError(msg)
    if behind_link(machine, original):
        msg = (
            f"a folder on the way to {original} is a link now, so the file would land somewhere "
            f"else; it stays in {quarantined}"
        )
        raise NotPermittedError(msg)
    machine.set_execute_denied(quarantined, denied=False)
    machine.move_file(quarantined, original)
    record = {k: undo[k] for k in ("original", "quarantined", "sha256")}
    record |= {"format": "prohori.quarantine/1", "restored": machine.now().isoformat()}
    machine.write_text(str(undo["record"]), _json(record))
    return f"restored to {original}"


# ---------------------------------------------------------------------- persistence


def plan_disable_persistence(ctx: Context, alert: Alert, id_: str, _expires: datetime) -> Plan:
    registry = alert.entities.get("registry.path", "").strip()
    path = alert.entities.get("file.path", "").strip()
    command = alert.entities.get("extra.startup_command", "")
    found = startup.switch_off(ctx.machine, registry, path, command)
    if found is None and is_posix(path):
        found = startup_linux.switch_off(
            ctx.machine, path, lambda name: join(ctx.snapshot_dir, id_, name)
        )
    if found is not None:
        run = found.run
        if registry:  # a copy to read, should the journal ever be lost
            backup = join(ctx.snapshot_dir, id_, "run-key.reg.txt")
            text = ctx.machine.registry_export(registry.rsplit("\\", 1)[0])

            def run() -> None:
                ctx.machine.write_text(backup, text)
                found.run()

        return Plan(found.target, found.undo, run)
    pattern = _AUTOSTART_ITEM if is_posix(path) else _STARTUP_ITEM
    if path and pattern.fullmatch(path_key(path)):
        return _quarantine_plan(ctx, alert, id_, path)
    msg = "the alert names nothing that starts by itself (a registry value, service, task or file)"
    raise RefusedError(msg)


def undo_registry(ctx: Context, undo: dict[str, Any]) -> str:
    return startup.undo_registry(ctx.machine, undo)


def undo_service(ctx: Context, undo: dict[str, Any]) -> str:
    return startup.undo_service(ctx.machine, undo)


def undo_line(ctx: Context, undo: dict[str, Any]) -> str:
    return startup_linux.undo_line(ctx.machine, undo)


def undo_moved(ctx: Context, undo: dict[str, Any]) -> str:
    return startup_linux.undo_moved(ctx.machine, undo)


def undo_task(ctx: Context, undo: dict[str, Any]) -> str:
    return startup.undo_task(ctx.machine, undo)


# ---------------------------------------------------------------------- an agent's tree


#: At most this many files are put back by one action.
MAX_RESTORE = 20_000


def _agent_root(ctx: Context, alert: Alert) -> tuple[Attribution, Root]:
    if ctx.attribution is None:
        msg = "process attribution is off, so the agent's processes are not known"
        raise RefusedError(msg)
    key = alert.entities.get(f"extra.{ROOT_FIELD}", "").strip()
    root = ctx.attribution.root_named(key) if key else None
    if root is None:
        msg = f"no agent process tree named {key!r} is tracked (the service restarted?)"
        raise RefusedError(msg)
    return ctx.attribution, root


def plan_suspend_agent_tree(ctx: Context, alert: Alert, id_: str, _expires: datetime) -> Plan:
    attribution, root = _agent_root(ctx, alert)
    targets: list[ProcessRef] = []
    names: list[str] = []
    for entry in attribution.tree(root):
        try:
            check_process(entry, ctx.own_pids)
        except RefusedError:
            continue  # never touched; the rest of the tree is still frozen
        targets.append(entry.ref)
        names.append(_describe(entry.name, entry.pid))
    if not targets:
        msg = f"no process of {root.agent.label}'s tree (pid {root.ref.pid}) is running"
        raise RefusedError(msg)

    listing = join(ctx.snapshot_dir, id_, "frozen.json")

    def run() -> None:
        for ref in targets:
            try:
                ctx.machine.suspend_process(ref)
            except (ProcessNotFoundError, ProcessChangedError):
                continue  # it ended in the meantime
        # One that started since, or that Windows left out of the first list.
        late = [e for e in attribution.tree(root) if e.ref not in targets and not e.suspended]
        frozen = []
        for entry in late:
            try:
                check_process(entry, ctx.own_pids)
                ctx.machine.suspend_process(entry.ref)
            except (RefusedError, ProcessNotFoundError, ProcessChangedError, NotPermittedError):
                continue
            frozen.append(_ref(entry.pid, entry.ref.started))
        if frozen:
            ctx.machine.write_text(listing, _json({"processes": frozen}))

    more = f" and {len(names) - 1} more" if len(names) > 1 else ""
    return Plan(
        f"{root.agent.label}: {names[0]}{more}",
        {
            "kind": "resume_tree",
            "processes": [_ref(r.pid, r.started) for r in targets],
            "list": listing,
        },
        run,
    )


def frozen_refs(ctx: Context, undo: dict[str, Any]) -> list[dict[str, Any]]:
    """The processes a tree freeze holds, as its undo names them."""
    items = list(undo.get("processes", ()))
    if "list" in undo:
        # It stopped before the others were looked for, or the file is damaged: go on with the rest.
        with contextlib.suppress(PathError, ValueError, KeyError, TypeError):
            items += json.loads(ctx.machine.read_text(str(undo["list"])))["processes"]
    return items


def undo_resume_tree(ctx: Context, undo: dict[str, Any]) -> str:
    resumed = 0
    items = frozen_refs(ctx, undo)
    refs = [_ref_from(item) for item in items]
    refused = 0
    for ref in refs:
        try:
            ctx.machine.resume_process(ref)
        except (ProcessNotFoundError, ProcessChangedError):
            continue
        except NotPermittedError:  # it was never frozen either; the others must not wait for it
            refused += 1
            continue
        resumed += 1
    more = f"; {refused} could not be opened" if refused else ""
    return f"resumed {resumed} of {len(refs)} processes (the others have ended{more})"


def plan_restore_agent_files(ctx: Context, alert: Alert, id_: str, _expires: datetime) -> Plan:
    _attribution, root = _agent_root(ctx, alert)
    snapshot = root.snapshot
    if snapshot is None:
        msg = f"there is no copy of {root.agent.label}'s working folder ({root.snapshot_note})"
        raise RefusedError(msg)
    machine = ctx.machine
    chosen: dict[str, tuple[str, str, str]] = {}
    for path in root.deleted:
        copied = snapshot.find(path)
        if copied is None or path.casefold() in chosen or len(chosen) >= MAX_RESTORE:
            continue
        if machine.file_exists(path) or machine.crosses_link(snapshot.folder, path):
            continue
        chosen[path.casefold()] = (copied.path, copied.copy, copied.sha256)
    if not chosen:
        msg = (
            f"none of the {root.deleted_total} files {root.agent.label}'s processes deleted can "
            f"be put back from the copy of {snapshot.folder} (not in it, or back already)"
        )
        raise RefusedError(msg)
    items = list(chosen.values())
    listing = join(ctx.snapshot_dir, id_, "restored.json")

    def run() -> None:
        restored = [{"path": p, "sha256": h} for p, _, h in items]
        machine.write_text(listing, _json({"folder": snapshot.folder, "files": restored}))
        for path, copy, _sha in items:
            if machine.file_exists(path):
                continue
            try:
                # Opened first, its real place checked: a junction swapped in is not followed.
                machine.copy_into(copy, path, snapshot.folder)
            except NotPermittedError:
                continue

    return Plan(
        f"{len(items)} files back into {snapshot.folder}",
        {"kind": "remove_restored", "list": listing},
        run,
    )


def undo_remove_restored(ctx: Context, undo: dict[str, Any]) -> str:
    machine = ctx.machine
    try:
        data = json.loads(machine.read_text(str(undo["list"])))
    except PathError:
        return "no files were put back; nothing to remove"
    folder = str(data["folder"])
    removed = kept = linked = 0
    for item in data["files"]:
        path = str(item["path"])
        if not machine.file_exists(path) or machine.crosses_link(folder, path):
            continue
        if machine.file_sha256(path) != item["sha256"]:
            kept += 1  # changed since it was put back: someone's work, left alone
            continue
        try:
            machine.remove_within(path, folder)
        except NotPermittedError:
            linked += 1
            continue
        removed += 1
    detail = f"removed {removed} files put back"
    if kept:
        detail += f"; {kept} changed since, left as they are"
    if linked:
        detail += f"; {linked} now behind a link, left as they are"
    return detail


# ---------------------------------------------------------------------- snapshot and screen


def plan_snapshot(ctx: Context, alert: Alert, id_: str, _expires: datetime) -> Plan:
    machine = ctx.machine
    folder = join(ctx.snapshot_dir, id_)
    files = [
        path
        for field in ("file.path", "process.executable")
        if (path := alert.entities.get(field, "").strip()) and machine.file_exists(path)
    ]
    registry = alert.entities.get("registry.path", "").strip()
    keys = [registry.rsplit("\\", 1)[0]] if "\\" in registry else []
    if not files and not keys:
        msg = "the alert names no existing file and no registry key to copy"
        raise RefusedError(msg)
    copies = [(p, join(folder, f"{n:02d}-{basename(p)}")) for n, p in enumerate(files, 1)]
    exports = [(k, join(folder, f"registry-{n:02d}.reg.txt")) for n, k in enumerate(keys, 1)]

    def run() -> None:
        manifest: dict[str, Any] = {"format": "prohori.snapshot/1", "id": id_, "alert": alert.id}
        manifest["files"] = []
        for source, copy in copies:
            machine.copy_file(source, copy)
            manifest["files"].append(
                {"source": source, "copy": copy, "sha256": machine.file_sha256(copy)}
            )
        manifest["registry"] = []
        for key, file in exports:
            machine.write_text(file, machine.registry_export(key))
            manifest["registry"].append({"key": key, "file": file})
        machine.write_text(join(folder, "manifest.json"), _json(manifest))

    return Plan(f"{len(copies)} files, {len(exports)} registry keys -> {folder}", None, run)


def plan_lock_screen(ctx: Context, _alert: Alert, _id: str, _expires: datetime) -> Plan:
    return Plan("the screen", None, ctx.machine.lock_screen)


def plan_alert(_ctx: Context, _alert: Alert, _id: str, _expires: datetime) -> Plan:
    msg = "alert is not carried out by the response engine"  # the engine skips it
    raise RefusedError(msg)


#: How to plan each action. Every policy action has one (a test checks it).
PLANS: dict[Action, PlanFunction] = {
    Action.ALERT: plan_alert,
    Action.SUSPEND_PROCESS: plan_suspend,
    Action.SUSPEND_PROCESS_TREE: plan_suspend_tree,
    Action.KILL_PROCESS: plan_kill,
    Action.LOWER_PRIORITY: plan_lower_priority,
    Action.BLOCK_PROCESS_NETWORK: plan_block_process_network,
    Action.SNAPSHOT_TARGETS: plan_snapshot,
    Action.BLOCK_ADDRESS: plan_block_address,
    Action.QUARANTINE_FILE: plan_quarantine,
    Action.DISABLE_PERSISTENCE: plan_disable_persistence,
    Action.ISOLATE_HOST: plan_isolate,
    Action.LOCK_SCREEN: plan_lock_screen,
    Action.SUSPEND_AGENT_TREE: plan_suspend_agent_tree,
    Action.RESTORE_AGENT_FILES: plan_restore_agent_files,
}

#: How to undo, by the ``kind`` of a plan's undo.
UNDO: dict[str, Callable[[Context, dict[str, Any]], str]] = {
    "resume": undo_resume,
    "priority": undo_priority,
    "firewall": undo_firewall,
    "restore": undo_restore,
    "registry": undo_registry,
    "service": undo_service,
    "task": undo_task,
    "line": undo_line,
    "moved": undo_moved,
    "resume_tree": undo_resume_tree,
    "remove_restored": undo_remove_restored,
}
