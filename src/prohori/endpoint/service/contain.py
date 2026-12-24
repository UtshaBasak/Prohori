# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""What the user has Prohori do at once, in ``prohori help-me`` (step 61b, ADR-0115).

Three things, through the response engine, so each is checked, journaled with its undo first, and
can be taken back:

- **cut off:** all traffic but the PC's own is blocked for one hour. Only the running service ends
  that by itself, so nothing else may start it;
- **freeze:** programs are stopped where they are, not ended;
- **set aside:** programs are frozen and their files moved to the quarantine.

A request names processes by their id and the moment they started, never a file: the service looks
up the program of each by itself, so a client cannot point it (running as SYSTEM) at a path.
"""

import ntpath
from collections.abc import Sequence
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Any

from prohori.endpoint.os import ProcessEntry, ProcessRef
from prohori.endpoint.policy import Action
from prohori.endpoint.response import ResponseEngine
from prohori.endpoint.response.engine import Result, Status
from prohori.schema import Alert, Severity

#: How long the PC stays cut off. The user cannot change it: a longer one could lock them out.
CUT_OFF = timedelta(hours=1)
MAX_PROCESSES = 16
#: The rule id of an action the user asked for, in the journal.
USER_RULE = "PRH-USER-001"


class Contain(StrEnum):
    CUT_OFF = "cut-off"
    FREEZE = "freeze"
    SET_ASIDE = "set-aside"


def parse_refs(items: object) -> list[ProcessRef]:
    """The processes a request names; ``ValueError`` when it does not name them properly."""
    if not isinstance(items, list) or len(items) > MAX_PROCESSES:
        msg = f"processes must be a list of at most {MAX_PROCESSES}"
        raise ValueError(msg)
    refs = []
    for item in items:
        pid = item.get("pid") if isinstance(item, dict) else None
        started = item.get("started") if isinstance(item, dict) else None
        if type(pid) is not int or not isinstance(started, str):
            msg = "each process needs a pid and the time it started"
            raise ValueError(msg)
        moment = datetime.fromisoformat(started)
        if moment.tzinfo is None:
            msg = "the time a process started needs a time zone"
            raise ValueError(msg)
        refs.append(ProcessRef(pid, moment))
    return refs


def contain(
    engine: ResponseEngine, what: Contain, refs: Sequence[ProcessRef]
) -> list[dict[str, Any]]:
    """Do it now; one entry for each action, with ``ok``, its journal ``id`` and ``detail``."""
    if what is Contain.CUT_OFF:
        if refs:
            msg = "cutting the PC off names no process"
            raise ValueError(msg)
        return [_cut_off(engine)]
    if not refs:
        msg = f"{what.value} needs a process"
        raise ValueError(msg)
    results = []
    programs: dict[str, ProcessEntry] = {}
    frozen: dict[str, bool] = {}
    for ref in refs:
        entry = engine.machine.process(ref.pid)
        if entry is None or entry.ref != ref:
            results.append(_told(Action.SUSPEND_PROCESS, f"process {ref.pid} has ended"))
            continue
        result = _freeze(engine, entry)
        results.append(result)
        if entry.executable:
            key = entry.executable.casefold()
            programs[key] = entry
            frozen[key] = frozen.get(key, True) and bool(result["ok"])
    if what is Contain.SET_ASIDE:
        # A file is moved only when all of its processes named here stand still.
        results += [_set_aside(engine, programs[key]) for key, still in frozen.items() if still]
    return results


def _cut_off(engine: ResponseEngine) -> dict[str, Any]:
    for record in engine.in_effect():
        if record.action == Action.ISOLATE_HOST.value:
            return _told(Action.ISOLATE_HOST, "the PC is cut off already", record.id)
    return _done(engine.act_now(user_alert(engine, {}), Action.ISOLATE_HOST, CUT_OFF))


def _freeze(engine: ResponseEngine, entry: ProcessEntry) -> dict[str, Any]:
    if entry.suspended:
        return _told(Action.SUSPEND_PROCESS, f"{entry.name} stands still already", "")
    return _done(engine.act_now(user_alert(engine, _names(entry)), Action.SUSPEND_PROCESS, CUT_OFF))


def _set_aside(engine: ResponseEngine, entry: ProcessEntry) -> dict[str, Any]:
    path = entry.executable or ""
    # Within one drive a running program's file can be moved; to another it would be copied, and
    # the original could not be removed.
    here, there = (
        ntpath.splitdrive(p)[0].casefold() for p in (path, engine.context.quarantine_dir)
    )
    if here != there:
        return _told(Action.QUARANTINE_FILE, f"{path} is on another drive; it was only frozen")
    alert = user_alert(engine, _names(entry) | {"file.path": path})
    return _done(engine.act_now(alert, Action.QUARANTINE_FILE, CUT_OFF))


def _names(entry: ProcessEntry) -> dict[str, str]:
    named = {"process.pid": str(entry.pid), "process.name": entry.name}
    if entry.executable:
        named["process.executable"] = entry.executable
    return named


def user_alert(engine: ResponseEngine, entities: dict[str, str]) -> Alert:
    """What the journal says the action was for: the user asked."""
    now = engine.machine.now()
    return Alert(
        detector_id=USER_RULE,
        title="You asked Prohori to act",
        severity=Severity.HIGH,
        event_ids=(f"user-{engine.audit.seq + 1}",),
        entities=entities,
        first_seen=now,
        last_seen=now,
    )


def _done(result: Result) -> dict[str, Any]:
    return {
        "action": result.action.value,
        "ok": result.status is Status.DONE,
        "id": result.id,
        "detail": result.detail,
    }


def _told(action: Action, detail: str, id_: str | None = None) -> dict[str, Any]:
    """Nothing was done. That is all right when it was so already (``id_`` is given)."""
    return {"action": action.value, "ok": id_ is not None, "id": id_ or "", "detail": detail}
