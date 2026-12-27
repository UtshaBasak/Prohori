# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""What the app can do about this PC: answer a question, take something back, make a fix, choose how
far Prohori may go. Nothing else can be asked for (ADR-0198).

Each goes the way the command line goes: the installed service's own program is started behind the
administrator prompt of the system, with one of the actions it knows. The app itself never gets
such rights. What an action is about is looked up at the service first; a name it does not know is
refused.
"""

import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path

import typer

from prohori.endpoint.checkup.fixes import FIXES
from prohori.endpoint.policy.templates import WHAT, Level
from prohori.endpoint.service import admin
from prohori.reports import clean
from prohori.ui.pc import NotAnsweredError, NotRunningError, ThisPc


class Act(StrEnum):
    APPROVE = "approve"
    DECLINE = "decline"
    UNDO = "undo"
    FIX = "fix"
    UNFIX = "unfix"
    LEVEL = "level"
    #: Everything at once, for when something on the PC no longer works.
    RELEASE = "release"


class ActError(Exception):
    """It was not done; the message says why."""


@dataclass(frozen=True)
class Planned:
    """One thing somebody is about to do, in words for them to read first."""

    act: Act
    about: str
    title: str
    what: str
    risk: str
    button: str
    back: str


@dataclass
class Acts:
    pc: ThisPc
    #: The installed service's program, and the way to start it as administrator.
    executable: Callable[[], Path]
    run_admin: Callable[[Path, list[str]], int]
    _one: threading.Lock = field(default_factory=threading.Lock)

    def plan(self, act: str, about: str) -> Planned:
        """What ``act`` would do to ``about``.

        Raises:
            ActError: if there is no such act, or the service knows nothing of that name.
        """
        if act not in set(Act):
            raise ActError("There is no such thing to do.")
        chosen = Act(act)
        try:
            if chosen in (Act.APPROVE, Act.DECLINE):
                return self._answer(chosen, about)
            if chosen is Act.UNDO:
                return self._undo(about)
            if chosen is Act.LEVEL:
                return self._level(about)
            if chosen is Act.RELEASE:
                return self._release()
        except NotRunningError:
            raise ActError("Prohori's service does not run, so nothing can be done here.") from None
        except NotAnsweredError as error:
            raise ActError(str(error)) from None
        return self._fix(chosen, about)

    def _answer(self, act: Act, about: str) -> Planned:
        ask = next((p for p in self.pc.status()["waiting"] if p["id"] == about), None)
        if ask is None:
            raise ActError("That question is no longer open.")
        whom = f": {ask['target']}" if ask["target"] else ""
        if act is Act.DECLINE:
            what = f"Prohori will not {ask['wants']}{whom}. It goes on watching."
            risk = "If the program is harmful, it goes on, and may start again without a question."
            return Planned(act, about, "Leave it alone?", what, risk, "Leave it alone", "/pc")
        what = f"Prohori will {ask['wants']}{whom}. The reason: {ask['title']}."
        risk = "If the program is honest, it stops working until you take this back here."
        return Planned(act, about, "Do what Prohori asks?", what, risk, "Yes, do it", "/pc")

    def _undo(self, about: str) -> Planned:
        done = next((a for a in self.pc.actions() if a["id"] == about and a["undoable"]), None)
        if done is None:
            raise ActError("That is not in effect any more, so there is nothing to take back.")
        what = f"Prohori {done['did']}: {done['target']}. That is taken back."
        risk = "If it was harmful, it goes on. Do this only if you know that it is honest."
        return Planned(Act.UNDO, about, "Take it back?", what, risk, "Take it back", "/pc/actions")

    def _release(self) -> Planned:
        number = sum(a["undoable"] for a in self.pc.actions())
        if not number:
            raise ActError("Nothing that Prohori did is in effect, so there is nothing to undo.")
        actions = "one action" if number == 1 else f"{number} actions"
        what = f"Everything Prohori did and that is still in effect is taken back: {actions}."
        risk = "If something harmful was stopped, it goes on. Files that were put aside come back."
        return Planned(
            Act.RELEASE, "all", "Undo everything?", what, risk, "Undo everything", "/pc/actions"
        )

    def _fix(self, act: Act, about: str) -> Planned:
        fix = FIXES.get(about)
        if fix is None:
            raise ActError("Prohori cannot do that by itself. The checkup says how you can.")
        changes = "; ".join(s.label for s in fix.settings)
        later = " It takes effect after a restart." if fix.restart else ""
        if act is Act.UNFIX:
            what = f"What was set before Prohori's fix is put back: {changes}.{later}"
            risk = "The protection is as weak as before."
            return Planned(act, about, "Undo this fix?", what, risk, "Undo the fix", "/pc/checkup")
        risk = fix.warning or "None that is known. You can undo it here."
        what = f"{fix.summary} It changes: {changes}.{later}"
        return Planned(act, about, "Make this fix?", what, risk, "Make the fix", "/pc/checkup")

    def _level(self, about: str) -> Planned:
        if about not in set(Level):
            raise ActError("There is no such level.")
        self.pc.status()  # there is a service to tell
        level = Level(about)
        risk = {
            Level.WATCH: "Prohori stops nothing, whatever it sees.",
            Level.ASK: "What Prohori asks about goes on until you answer.",
            Level.PROTECT: "Now and then an honest program is stopped. You can take that back.",
        }[level]
        title = f"Use the level “{LEVEL_NAMES[level]}”?"
        return Planned(Act.LEVEL, about, title, WHAT[level], risk, "Use it", "/settings")

    # ------------------------------------------------------------------ doing it

    def do(self, planned: Planned) -> None:
        """Do it behind the system's prompt, one at a time.

        Raises:
            ActError: if the user said no there, or it did not work.
        """
        if not self._one.acquire(blocking=False):
            raise ActError("Another question of the system is still open. Answer that one first.")
        try:
            code = self.run_admin(self.executable(), self._words(planned))
        except typer.Exit:
            msg = (
                "This needs an administrator, and the app cannot ask for one here. In a terminal: "
                f"sudo {self.command(planned)}"
            )
            raise ActError(msg) from None
        except OSError as error:
            raise ActError(f"It could not be started: {clean(error)}") from None
        finally:
            self._one.release()
        if code == admin.AdminExit.DECLINED:
            raise ActError("You said no to the system's question, so nothing was changed.")
        if planned.act is Act.LEVEL and code == admin.AdminExit.NOT_CONTAINED:
            raise ActError(
                "The level was not changed. If Prohori follows a policy that you wrote yourself, "
                "it is not replaced from here; `prohori policy init --replace` puts it aside."
            )
        if code != admin.AdminExit.OK:
            raise ActError(f"It was not done: {admin.message(code)}.")

    @staticmethod
    def _words(planned: Planned) -> list[str]:
        if planned.act in (Act.FIX, Act.UNFIX):
            undo = planned.act is Act.UNFIX
            return admin.admin_arguments("checkup-fix", fix=planned.about, undo=undo)
        if planned.act is Act.LEVEL:
            return admin.admin_arguments("policy-level", level=planned.about)
        if planned.act is Act.RELEASE:
            return admin.admin_arguments("release-all")
        return admin.admin_arguments(planned.act.value, action_id=planned.about)

    @staticmethod
    def command(planned: Planned) -> str:
        """The same on the command line."""
        about = planned.about
        return {
            Act.APPROVE: f"prohori respond approve {about}",
            Act.DECLINE: f"prohori respond decline {about}",
            Act.UNDO: f"prohori respond undo {about}",
            Act.FIX: f"prohori checkup fix {about}",
            Act.UNFIX: f"prohori checkup fix {about} --undo",
            Act.RELEASE: "prohori respond release --all",
            Act.LEVEL: f"prohori policy init --level {about}",
        }[planned.act]


LEVEL_NAMES = {
    Level.WATCH: "Watch only",
    Level.ASK: "Ask me",
    Level.PROTECT: "Protect by itself",
}
