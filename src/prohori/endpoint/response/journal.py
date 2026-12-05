# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The undo journal: what Prohori did and how to undo it, kept in the audit log.

Every action is written **before** it is carried out, with everything needed to undo it:

1. ``action`` with ``phase: intent``: the action, its target, its undo and its expiry;
2. the action is carried out;
3. ``action`` with ``phase: done`` or ``phase: failed``.

An undo is written the same way (``undo`` records with ``phase`` ``intent``, then ``done`` or
``failed``). A safety check that stops an action writes one ``action`` record with
``phase: refused``. When the self-limit (R5) trips or is reset, a ``breaker`` record says so.

An ``intent`` with no outcome means Prohori stopped part-way, so the action may or may not have
happened. Every undo is safe to run either way (resuming a running process, removing a missing
firewall rule and restoring a file that was never moved change nothing), so such actions are
simply undone at the next start.

The journal is replayed from the audit log, so it is only as trustworthy as the log: check the log
with :func:`~prohori.endpoint.audit.verify` before acting on what the journal says.
"""

from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from pathlib import Path
from typing import Any

from prohori.endpoint.audit import read_records


class Phase(StrEnum):
    INTENT = "intent"
    DONE = "done"
    FAILED = "failed"
    REFUSED = "refused"


class State(StrEnum):
    """Where an action stands."""

    #: Written, but Prohori stopped before recording the outcome; it may be in effect.
    PENDING = "pending"
    #: In effect, and can be undone.
    ACTIVE = "active"
    #: Done, and there is nothing to undo (ending a process, locking the screen, a snapshot).
    PERMANENT = "permanent"
    UNDONE = "undone"
    FAILED = "failed"
    REFUSED = "refused"


class UndoReason(StrEnum):
    USER = "user"
    EXPIRED = "expired"
    RELEASE = "release"
    RECOVERY = "recovery"


@dataclass
class ActionRecord:
    """One action, as the journal tells it."""

    id: str
    action: str
    alert: str
    rule: str
    target: str
    time: str
    expires: datetime | None
    undo: dict[str, Any] | None
    state: State
    approved: bool = False
    error: str | None = None
    history: list[str] = field(default_factory=list)

    @property
    def in_effect(self) -> bool:
        """Whether something may still need undoing."""
        return self.state in {State.PENDING, State.ACTIVE}

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "action": self.action,
            "state": self.state.value,
            "alert": self.alert,
            "rule": self.rule,
            "target": self.target,
            "time": self.time,
            "expires": format_time(self.expires),
            "approved": self.approved,
            "error": self.error,
        }


def format_time(when: datetime | None) -> str | None:
    if when is None:
        return None
    return when.isoformat().replace("+00:00", "Z")


def _parse_time(text: object) -> datetime | None:
    if not isinstance(text, str):
        return None
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


@dataclass
class JournalState:
    """The journal replayed: every action by id, in the order they were taken."""

    actions: dict[str, ActionRecord] = field(default_factory=dict)
    breaker_tripped: bool = False

    def in_effect(self) -> list[ActionRecord]:
        return [a for a in self.actions.values() if a.in_effect]


def _new(data: dict[str, Any], time: str, state: State) -> ActionRecord:
    undo = data.get("undo")
    return ActionRecord(
        id=str(data["id"]),
        action=str(data.get("action", "")),
        alert=str(data.get("alert", "")),
        rule=str(data.get("rule", "")),
        target=str(data.get("target", "")),
        time=time,
        expires=_parse_time(data.get("expires")),
        undo=undo if isinstance(undo, dict) else None,
        state=state,
        approved=bool(data.get("approved", False)),
        error=data.get("error"),
    )


def replay(records: Iterable[dict[str, Any]]) -> JournalState:
    """Rebuild the journal from audit records (oldest first). Other kinds are skipped."""
    state = JournalState()
    for record in records:
        kind, data, time = record.get("kind"), record.get("data"), str(record.get("time", ""))
        if not isinstance(data, dict):
            continue
        if kind == "breaker":
            state.breaker_tripped = data.get("phase") == "tripped"
            continue
        if kind not in {"action", "undo"} or "id" not in data:
            continue
        phase = data.get("phase")
        found = state.actions.get(str(data["id"]))
        if kind == "action":
            if phase == Phase.INTENT:
                state.actions[str(data["id"])] = _new(data, time, State.PENDING)
            elif phase == Phase.REFUSED:
                state.actions[str(data["id"])] = _new(data, time, State.REFUSED)
            elif found is not None and phase == Phase.DONE:
                found.state = State.ACTIVE if found.undo is not None else State.PERMANENT
            elif found is not None and phase == Phase.FAILED:
                # A failed action is cleaned up at once; if that failed too, part of it may
                # still be in effect, so it stays pending and is undone at the next start.
                found.state = State.PENDING if data.get("cleanup") == "failed" else State.FAILED
                found.error = data.get("error")
        elif found is not None:
            found.history.append(f"{time} undo {phase} ({data.get('reason')})")
            if phase == Phase.DONE:
                found.state = State.UNDONE
                found.error = None
            elif phase == Phase.FAILED:
                found.error = data.get("error")
    return state


def load_journal(directory: Path) -> JournalState:
    """The journal of an audit folder, read without checking the log (see the module note)."""
    return replay(read_records(directory))
