# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""What the app can do about the user's own files and AI agents, without an administrator: put
deleted files back, change an agent's setting, take back a session (ADR-0199).

All of it can be undone. What cannot, deleting for good, and what lets a paused agent go on, are not
here: they are answered at a terminal, where no AI agent can press the button.
"""

import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from prohori.cli import agents as agents_cli
from prohori.desktop.plans import ActError, Planned
from prohori.endpoint.agents import fixes, inventory
from prohori.endpoint.guard import registry, sessions, undo
from prohori.endpoint.guard.snapshot import SnapshotStore
from prohori.endpoint.guard.staging import Staging, StagingError, Store
from prohori.reports import clean

RESTORE, FIX, UNFIX, ROLLBACK = "restore", "agent-fix", "agent-unfix", "rollback"
MAX_LINES = 30


def _snapshots() -> SnapshotStore:
    return SnapshotStore(registry=registry.system_registry())


@dataclass
class Own:
    store: Callable[[], Store] = Store
    snapshots: Callable[[], SnapshotStore] = _snapshots
    places: Callable[[], inventory.Places] = inventory.Places.here
    fixer: Callable[[], fixes.Fixer] = field(default=agents_cli.make_fixer)
    clock: Callable[[], float] = time.time

    # ------------------------------------------------------------------ what there is

    def stagings(self) -> list[dict[str, Any]]:
        """Files an AI agent deleted and the guard kept, the newest first."""
        return [
            {
                "id": s.id,
                "when": clean(s.created, 40)[:16].replace("T", " "),
                "files": s.files,
                "items": [clean(i.original, 200) for i in s.items if i.state == "staged"][:5],
                "more": max(0, sum(i.state == "staged" for i in s.items) - 5),
            }
            for s in reversed(self.store().stagings())
            if s.files or any(i.state == "staged" for i in s.items)
        ]

    def findings(self) -> dict[str, Any]:
        """The AI agents of this PC and what is risky in their settings, the worst first."""
        found = inventory.check(self.places())
        order = {"high": 0, "medium": 1, "low": 2}
        return {
            "agents": [clean(a.name, 60) for a in found.agents],
            "findings": [
                {
                    "id": f.id,
                    "risk": f.risk.value,
                    "title": clean(f.title),
                    "path": clean(f.path, 200),
                    "why": clean(f.why),
                    "fix": clean(f.fix),
                    "can": bool(f.fix_kind),
                }
                for f in sorted(found.findings, key=lambda f: order[f.risk.value])
            ],
        }

    def made(self) -> list[dict[str, Any]]:
        """The changes Prohori made to agents and that still hold."""
        return [
            {"id": a.id, "target": clean(a.target, 200), "time": clean(a.time, 40)[:16]}
            for a in self.fixer().fixes()
            if a.in_effect
        ]

    def history(self, limit: int = 20) -> list[dict[str, Any]]:
        return [
            {"id": clean(s.id, 120), "what": clean(sessions.headline(s)), "can": s.one_session}
            for s in agents_cli._sessions(None)[:limit]
        ]

    # ------------------------------------------------------------------ what can be done

    def plan(self, act: str, about: str) -> Planned:
        try:
            if act == RESTORE:
                return self._restore(about)
            if act == FIX:
                return self._fix(about)
            if act == UNFIX:
                return self._unfix(about)
            return self._rollback(about)
        except (StagingError, fixes.FixError, sessions.SessionError, undo.UndoError) as error:
            raise ActError(clean(error, 400)) from None

    def _restore(self, about: str) -> Planned:
        waiting = [i for i in self.store().get(about).items if i.state == "staged"]
        if not waiting:
            raise ActError("Nothing of that is kept any more.")
        lines = [clean(i.original, 300) for i in waiting]
        what = "These files and folders go back to where they were. Nothing is replaced:"
        risk = "If you wanted them deleted, they are there again."
        return Planned(
            RESTORE,
            about,
            "Put these back?",
            what,
            risk,
            "Put them back",
            "/files",
            lines=_short(lines),
            admin=False,
        )

    def _fix(self, about: str) -> Planned:
        places = self.places()
        finding = next((f for f in inventory.check(places).findings if f.id == about), None)
        if finding is None:
            raise ActError("That is not so any more; look at the list again.")
        plan = self.fixer().plan(finding, places, None)
        what = f"{clean(finding.title)}. Prohori changes {clean(plan.target, 300)}:"
        risk = f"The agent may ask you more often, or miss something. You can undo it. {plan.after}"
        return Planned(
            FIX,
            about,
            "Change this setting?",
            what,
            clean(risk),
            "Change it",
            "/agents",
            lines=_short([clean(x) for x in plan.lines]),
            admin=False,
        )

    def _unfix(self, about: str) -> Planned:
        made = next((a for a in self.fixer().fixes() if a.id == about and a.in_effect), None)
        if made is None:
            raise ActError("There is no such change of Prohori's any more.")
        what = f"What was in {clean(made.target, 300)} before Prohori's change comes back."
        risk = "The setting is as risky as before."
        return Planned(
            UNFIX, about, "Undo this change?", what, risk, "Undo it", "/agents", admin=False
        )

    def _todo(self, about: str) -> tuple[sessions.Session, undo.Plan]:
        session = sessions.find(agents_cli._sessions(None), about)
        return session, undo.plan(session, self.snapshots(), self.store().stagings())

    def _rollback(self, about: str) -> Planned:
        session, todo = self._todo(about)
        if todo.empty:
            raise ActError("There is nothing Prohori can put back for this session.")
        if self.clock() - session.end < agents_cli.STILL_ACTIVE_SECONDS:
            raise ActError("This session was active a moment ago. End the agent first.")
        lines = [f"{op.words}: {op.target}" for op in todo.ops]
        lines += [f"put back: {move.target}" for move in todo.moves]
        lines += [f"make again: {folder}" for folder in todo.bare]
        lines += [f"remove, it is empty then: {folder}" for folder in todo.made]
        lines += [f"left as it is, {left.why}: {left.target}" for left in todo.left]
        lines += [f"not possible: {words}" for words in todo.by_hand]
        what = f"{clean(sessions.headline(session))} This is what happens:"
        risk = "Good work of that session is taken back as well. This, too, can be undone later."
        return Planned(
            ROLLBACK,
            session.id,
            "Take back this session?",
            what,
            risk,
            "Take it back",
            "/agents",
            lines=_short([clean(x, 300) for x in lines]),
            admin=False,
        )

    # ------------------------------------------------------------------ doing it

    def do(self, planned: Planned) -> None:
        about = planned.about
        try:
            if planned.act == RESTORE:
                self._told(self.store().restore(about))
            elif planned.act == FIX:
                places = self.places()
                finding = next(f for f in inventory.check(places).findings if f.id == about)
                fixer = self.fixer()
                fixer.apply(fixer.plan(finding, places, None))
            elif planned.act == UNFIX:
                self.fixer().undo(about)
            else:
                session, todo = self._todo(about)
                done = undo.apply(todo, self.snapshots(), self.store())
                agents_cli._record_rollback(session, done)
                if not done.complete:
                    raise ActError(
                        "Not everything could be put back. `prohori agents rollback` "
                        "tells what was left."
                    )
        except (StagingError, fixes.FixError, sessions.SessionError, undo.UndoError) as error:
            raise ActError(clean(error, 400)) from None
        except (OSError, StopIteration) as error:
            raise ActError(f"It was not done: {type(error).__name__}.") from None

    @staticmethod
    def _told(staging: Staging) -> None:
        left = [i for i in staging.items if i.state == "staged"]
        if left:
            raise ActError(f"{len(left)} could not be put back: {clean(left[0].error, 200)}.")


def _short(lines: list[str]) -> tuple[str, ...]:
    if len(lines) <= MAX_LINES:
        return tuple(lines)
    return (*lines[:MAX_LINES], f"and {len(lines) - MAX_LINES} more")
